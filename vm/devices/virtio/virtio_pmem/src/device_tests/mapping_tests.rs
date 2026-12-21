// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for virtio-pmem shared memory mapping and resource resolution.

use super::*;
use crate::resolver::VirtioPmemResolver;
use sparse_mmap::AsMappableRef;
use sparse_mmap::SparseMapping;
use sparse_mmap::SparseMappingError;
use std::io;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use test_with_tracing::test;
use virtio::resolve::VirtioResolveInput;
use virtio_resources::pmem::VirtioPmemHandle;
use vm_resource::ResolveResource;

type MapCall = (usize, u64, usize, bool);

struct Region {
    mapping: SparseMapping,
    calls_tx: mpsc::Sender<MapCall>,
    call_count: AtomicUsize,
    fail_on: Option<usize>,
}

impl Region {
    fn new(fail_on: Option<usize>) -> (Arc<Self>, mpsc::Receiver<MapCall>) {
        let (calls_tx, calls_rx) = mpsc::channel();
        let region = Arc::new(Self {
            mapping: SparseMapping::new(PMEM_ALIGN as usize).unwrap(),
            calls_tx,
            call_count: AtomicUsize::new(0),
            fail_on,
        });
        (region, calls_rx)
    }

    fn map_into(device: &mut Device, fail_on: Option<usize>) -> (Arc<Self>, Vec<MapCall>) {
        let (region, rx) = Self::new(fail_on);
        let iface: Arc<dyn guestmem::MappedMemoryRegion> = region.clone();
        device.set_shared_memory_region(&iface).unwrap();
        (region, rx.try_iter().collect())
    }
}

impl guestmem::MappedMemoryRegion for Region {
    fn map(
        &self,
        offset: usize,
        section: &dyn AsMappableRef,
        file_offset: u64,
        len: usize,
        writable: bool,
    ) -> io::Result<()> {
        let index = self.call_count.fetch_add(1, Ordering::SeqCst);
        let _ = self.calls_tx.send((offset, file_offset, len, writable));
        if self.fail_on == Some(index) {
            return Err(io::Error::other("injected mapping failure"));
        }
        self.mapping
            .map_file(offset, len, section, file_offset, writable)
    }

    fn unmap(&self, offset: usize, len: usize) -> io::Result<()> {
        self.mapping.unmap(offset, len)
    }
}

// Test: Map a short writable backing file into shared memory.
// Expected: Single writable 2-MiB mapping exposes file data and zero tail,
// and writes through the mapping persist to the backing file.
#[async_test]
async fn writable_shared_memory_maps_full_extent_and_persists_writes(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let mut file = new_backing_file(4096, Some(0x91));
    let mut device = Device::new(&source, file.try_clone().unwrap(), true).unwrap();
    let (region, calls) = Region::map_into(&mut device, None);
    assert_eq!(calls, [(0, 0, PMEM_ALIGN as usize, true)]);
    let mut bytes = [0; 64];
    region.mapping.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, [0x91; 64]);
    region.mapping.read_at(4096, &mut bytes).unwrap();
    assert_eq!(bytes, [0; 64]);
    region.mapping.write_at(0, &[0x27; 64]).unwrap();
    region.mapping.write_at(4096, &[0x72; 64]).unwrap();
    assert_eq!(read_prefix(&mut file, 0), [0x27; 64]);
    assert_eq!(read_prefix(&mut file, 4096), [0x72; 64]);
    assert_eq!(file.metadata().unwrap().len(), PMEM_ALIGN);
}

// Test: Map a short read-only backing file with zero padding tail.
// Expected: File prefix and zero tail map read-only, writes fail with
// SparseMappingError::Memory, and backing file length stays 4 KiB.
#[async_test]
async fn readonly_shared_memory_maps_zero_padding_and_rejects_writes(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let mut file = new_backing_file(4096, Some(0x91));
    let mut device = Device::new(&source, file.try_clone().unwrap(), false).unwrap();
    let (region, calls) = Region::map_into(&mut device, None);
    let pad_len = PMEM_ALIGN as usize - 4096;
    assert_eq!(calls, [(0, 0, 4096, false), (4096, 0, pad_len, false)]);
    let mut bytes = [0; 64];
    region.mapping.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, [0x91; 64]);
    assert!(matches!(
        region.mapping.write_at(0, &[0x27; 64]),
        Err(SparseMappingError::Memory(_))
    ));
    assert!(matches!(
        region.mapping.write_at(4096, &[0x72; 64]),
        Err(SparseMappingError::Memory(_))
    ));
    let mut padding = vec![0xff; pad_len];
    region.mapping.read_at(4096, &mut padding).unwrap();
    assert_eq!(padding, vec![0; pad_len]);
    assert_eq!(read_prefix(&mut file, 0), [0x91; 64]);
    assert_eq!(file.metadata().unwrap().len(), 4096);
}

// Test: Fail mapping the file or read-only padding, then retry cleanly.
// Expected: Stage and root cause are reported; retry maps zero padding
// without extending the read-only backing file.
#[async_test]
async fn shared_memory_mapping_errors_identify_stage_and_allow_retry(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    for (index, expected) in [
        (0, "failed to map persistent memory file"),
        (1, "failed to map persistent memory padding"),
    ] {
        let file = new_backing_file(4096, None);
        let mut device = Device::new(&source, file.try_clone().unwrap(), false).unwrap();
        let (failed, _) = Region::new(Some(index));
        let iface: Arc<dyn guestmem::MappedMemoryRegion> = failed;
        let error = device.set_shared_memory_region(&iface).unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert_eq!(error.root_cause().to_string(), "injected mapping failure");
        let (retry, _) = Region::map_into(&mut device, None);
        let mut bytes = [0xff; 64];
        retry.mapping.read_at(4096, &mut bytes).unwrap();
        assert_eq!(bytes, [0; 64]);
        assert_eq!(file.metadata().unwrap().len(), 4096);
    }
}

fn map_full_file(
    source: &VmTaskDriverSource,
    data: &[u8],
    writable: bool,
) -> (Device, fs::File, Arc<Region>) {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(data).unwrap();
    let mut device = Device::new(source, file.try_clone().unwrap(), writable).unwrap();
    let (region, _) = Region::map_into(&mut device, None);
    (device, file, region)
}

fn resolve_handle(
    source: &VmTaskDriverSource,
    control: &virtio::VirtioDeviceControl,
    file: fs::File,
    read_only: bool,
) -> Result<virtio::resolve::ResolvedVirtioDevice, anyhow::Error> {
    let handle = VirtioPmemHandle { file, read_only };
    let input = VirtioResolveInput {
        driver_source: source,
        control,
    };
    VirtioPmemResolver.resolve(handle, input)
}

// Test: Resolve read-only, writable, and empty handles via VirtioPmemResolver.
// Expected: Resolved devices enforce access policy and reject empty files.
#[async_test]
async fn resolver_enforces_backing_policy_and_rejects_empty_files(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let control = virtio::VirtioDeviceControl::new();
    for read_only in [true, false] {
        let mut file = new_backing_file(4096, Some(0x91));
        let mut dev =
            resolve_handle(&source, &control, file.try_clone().unwrap(), read_only).unwrap();
        let (region, rx) = Region::new(None);
        let iface: Arc<dyn guestmem::MappedMemoryRegion> = region.clone();
        dev.0.set_shared_memory_region(&iface).unwrap();
        assert!(rx.try_iter().all(|call| call.3 != read_only));
        assert_eq!(region.mapping.write_at(0, &[0x27; 64]).is_ok(), !read_only);
        assert_eq!(
            read_prefix(&mut file, 0),
            [if read_only { 0x91 } else { 0x27 }; 64]
        );
    }
    let err = resolve_handle(&source, &control, tempfile::tempfile().unwrap(), true)
        .err()
        .unwrap();
    assert_eq!(err.to_string(), "persistent memory file must not be empty");
}

// Test: Map two full-size files, overwrite one, and drop devices/handles.
// Expected: Peer stays unmodified, OOB reads/writes return OutOfBounds, and
// retained mappings keep their bytes valid after device and handle drop.
#[async_test]
async fn full_extent_mapping_preserves_peer_bytes_bounds_and_ownership(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let len = PMEM_ALIGN as usize;
    let original: Vec<u8> = (0..len).map(|off| (off % 251) as u8).collect();
    let replacement: Vec<u8> = original.iter().map(|b| b ^ 0xa5).collect();
    let peer_data = vec![0x6d; len];
    let (dev, file, region) = map_full_file(&source, &original, true);
    let (peer_dev, peer_file, peer_reg) = map_full_file(&source, &peer_data, false);
    let mut bytes = vec![0; len];
    region.mapping.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, original);
    region.mapping.write_at(0, &replacement).unwrap();
    let oob_w = region.mapping.write_at(len, &[0xff]);
    let oob_r = region.mapping.read_at(len, &mut [0]);
    let ro_w = peer_reg.mapping.write_at(len - 1, &[0xff]);
    assert!(matches!(oob_w, Err(SparseMappingError::OutOfBounds)));
    assert!(matches!(oob_r, Err(SparseMappingError::OutOfBounds)));
    assert!(matches!(ro_w, Err(SparseMappingError::Memory(_))));
    drop((dev, peer_dev, file, peer_file));
    region.mapping.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, replacement);
    peer_reg.mapping.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, peer_data);
}
