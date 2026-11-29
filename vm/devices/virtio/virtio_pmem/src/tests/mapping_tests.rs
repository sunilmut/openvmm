// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use parking_lot::Mutex;
use sparse_mmap::AsMappableRef;
use sparse_mmap::SparseMapping;
use std::io;
use test_with_tracing::test;

struct Region {
    mapping: SparseMapping,
    calls: Mutex<Vec<(usize, u64, usize, bool)>>,
    fail_on: Option<usize>,
}

impl Region {
    fn new(fail_on: Option<usize>) -> Arc<Self> {
        Arc::new(Self {
            mapping: SparseMapping::new(0x20_0000).unwrap(),
            calls: Mutex::new(Vec::new()),
            fail_on,
        })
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
        let mut calls = self.calls.lock();
        let index = calls.len();
        calls.push((offset, file_offset, len, writable));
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

// Test: Map short files and access their file-backed prefixes and aligned tails.
// Expected: Extents, permissions, data and zero padding match the public contract.
//       Writes reach writable backing; read-only mappings reject both writes.
#[async_test]
async fn shared_memory_maps_real_file_bytes_padding_and_permissions(driver: DefaultDriver) {
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    for writable in [false, true] {
        let mut file = tempfile::tempfile_in(".").unwrap();
        file.set_len(4096).unwrap();
        file.write_all(&[0x91; 64]).unwrap();
        let mut device = Device::new(&driver_source, file.try_clone().unwrap(), writable).unwrap();
        let region = Region::new(None);
        let interface: Arc<dyn guestmem::MappedMemoryRegion> = region.clone();
        device.set_shared_memory_region(&interface).unwrap();
        let expected = if writable {
            vec![(0, 0, 0x20_0000, true)]
        } else {
            vec![(0, 0, 4096, false), (4096, 0, 0x20_0000 - 4096, false)]
        };
        assert_eq!(*region.calls.lock(), expected);
        let mut bytes = [0; 64];
        region.mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, [0x91; 64]);
        region.mapping.read_at(4096, &mut bytes).unwrap();
        assert_eq!(bytes, [0; 64]);
        if writable {
            region.mapping.write_at(0, &[0x27; 64]).unwrap();
            region.mapping.write_at(4096, &[0x72; 64]).unwrap();
        } else {
            assert!(region.mapping.write_at(0, &[0x27; 64]).is_err());
            assert!(region.mapping.write_at(4096, &[0x72; 64]).is_err());
        }
        file.seek(SeekFrom::Start(0)).unwrap();
        file.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, [if writable { 0x27 } else { 0x91 }; 64]);
        if writable {
            file.seek(SeekFrom::Start(4096)).unwrap();
            file.read_exact(&mut bytes).unwrap();
            assert_eq!(bytes, [0x72; 64]);
        } else {
            let mut padding = vec![0xff; 0x20_0000 - 4096];
            region.mapping.read_at(4096, &mut padding).unwrap();
            assert_eq!(padding, vec![0; padding.len()]);
        }
        assert_eq!(
            file.metadata().unwrap().len(),
            if writable { 0x20_0000 } else { 4096 }
        );
    }
}

// Test: Fail mapping the file or read-only padding, then retry in a fresh region.
// Expected: Errors identify their stage and cause; retry maps readable zero
//       padding without extending the backing file.
#[async_test]
async fn shared_memory_mapping_errors_identify_stage_and_allow_retry(driver: DefaultDriver) {
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    for (index, expected) in [
        (0, "failed to map persistent memory file"),
        (1, "failed to map persistent memory padding"),
    ] {
        let file = tempfile::tempfile_in(".").unwrap();
        file.set_len(4096).unwrap();
        let mut device = Device::new(&driver_source, file.try_clone().unwrap(), false).unwrap();
        let failed = Region::new(Some(index));
        let interface: Arc<dyn guestmem::MappedMemoryRegion> = failed;
        let error = device.set_shared_memory_region(&interface).unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert_eq!(error.root_cause().to_string(), "injected mapping failure");
        let retry = Region::new(None);
        let interface: Arc<dyn guestmem::MappedMemoryRegion> = retry.clone();
        device.set_shared_memory_region(&interface).unwrap();
        let mut bytes = [0xff; 64];
        retry.mapping.read_at(4096, &mut bytes).unwrap();
        assert_eq!(bytes, [0; 64]);
        assert_eq!(file.metadata().unwrap().len(), 4096);
    }
}

// Test: Resolve read-only/writable, missing and empty PMEM backing paths.
// Expected: Dynamic mappings preserve data and policy, writable extents align,
//       and invalid sources fail without implicit creation.
#[async_test]
async fn resolver_backing_path_policy_reaches_a_working_mapped_device(driver: DefaultDriver) {
    use crate::resolver::VirtioPmemResolver;
    use virtio::resolve::VirtioResolveInput;
    use virtio_resources::pmem::VirtioPmemHandle;
    use vm_resource::ResolveResource;

    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    for read_only in [true, false] {
        let mut file = tempfile::NamedTempFile::new_in(".").unwrap();
        file.as_file().set_len(4096).unwrap();
        file.write_all(&[0x91; 64]).unwrap();
        let mut device = VirtioPmemResolver
            .resolve(
                VirtioPmemHandle {
                    path: file.path().to_str().unwrap().into(),
                    read_only,
                },
                VirtioResolveInput {
                    driver_source: &driver_source,
                },
            )
            .unwrap();
        assert_eq!(device.0.traits().shared_memory.size, 0x20_0000);
        let region = Region::new(None);
        let interface: Arc<dyn guestmem::MappedMemoryRegion> = region.clone();
        device.0.set_shared_memory_region(&interface).unwrap();
        let mut bytes = [0; 64];
        region.mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, [0x91; 64]);
        assert!(region.calls.lock().iter().all(|call| call.3 != read_only));
        assert_eq!(
            file.as_file().metadata().unwrap().len(),
            if read_only { 4096 } else { 0x20_0000 }
        );
        assert_eq!(region.mapping.write_at(0, &[0x27; 64]).is_ok(), !read_only);
        file.seek(SeekFrom::Start(0)).unwrap();
        file.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, [if read_only { 0x91 } else { 0x27 }; 64]);
    }
    let dir = tempfile::tempdir_in(".").unwrap();
    let missing = dir.path().join("missing.pmem");
    for read_only in [true, false] {
        assert!(
            VirtioPmemResolver
                .resolve(
                    VirtioPmemHandle {
                        path: missing.to_str().unwrap().into(),
                        read_only
                    },
                    VirtioResolveInput {
                        driver_source: &driver_source
                    },
                )
                .is_err()
        );
        assert!(!missing.exists());
    }
    let empty = tempfile::NamedTempFile::new_in(".").unwrap();
    let error = VirtioPmemResolver
        .resolve(
            VirtioPmemHandle {
                path: empty.path().to_str().unwrap().into(),
                read_only: true,
            },
            VirtioResolveInput {
                driver_source: &driver_source,
            },
        )
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "persistent memory file must not be empty"
    );
}

// Test: Map independent full-size files, overwrite one full extent and drop
//       their original handles and devices while retaining the mapped regions.
// Expected: Every mapped/backing byte matches its own model, the peer is
//       unchanged, out-of-range accesses fail, and mappings retain ownership.
#[async_test]
async fn full_extent_mapping_preserves_peer_bytes_bounds_and_ownership(driver: DefaultDriver) {
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let len = 0x20_0000;
    let original: Vec<u8> = (0..len).map(|offset| (offset % 251) as u8).collect();
    let replacement: Vec<u8> = original.iter().map(|byte| byte ^ 0xa5).collect();
    let peer = vec![0x6d; len];
    let mut backing = tempfile::tempfile_in(".").unwrap();
    let mut peer_backing = tempfile::tempfile_in(".").unwrap();
    backing.write_all(&original).unwrap();
    peer_backing.write_all(&peer).unwrap();
    let mut device = Device::new(&driver_source, backing.try_clone().unwrap(), true).unwrap();
    let mut peer_device =
        Device::new(&driver_source, peer_backing.try_clone().unwrap(), false).unwrap();
    let region = Region::new(None);
    let peer_region = Region::new(None);
    let interface: Arc<dyn guestmem::MappedMemoryRegion> = region.clone();
    let peer_interface: Arc<dyn guestmem::MappedMemoryRegion> = peer_region.clone();
    device.set_shared_memory_region(&interface).unwrap();
    peer_device
        .set_shared_memory_region(&peer_interface)
        .unwrap();
    let mut bytes = vec![0; len];
    region.mapping.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, original);
    region.mapping.write_at(0, &replacement).unwrap();
    assert!(region.mapping.write_at(len, &[0xff]).is_err());
    assert!(region.mapping.read_at(len, &mut [0]).is_err());
    assert!(peer_region.mapping.write_at(len - 1, &[0xff]).is_err());
    backing.seek(SeekFrom::Start(0)).unwrap();
    backing.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, replacement);
    peer_backing.seek(SeekFrom::Start(0)).unwrap();
    peer_backing.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, peer);
    assert_eq!(backing.metadata().unwrap().len(), len as u64);
    assert_eq!(peer_backing.metadata().unwrap().len(), len as u64);
    drop((device, peer_device, backing, peer_backing));
    region.mapping.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, replacement);
    peer_region.mapping.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, peer);
}
