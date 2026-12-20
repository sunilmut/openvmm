// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use disk_backend::Disk;
use disk_backend::resolve::ResolveDiskParameters;
use guestmem::GuestMemory;
use pal_async::DefaultDriver;
use pal_async::async_test;
use scsi_buffers::OwnedRequestBuffers;
use std::path::Path;
use std::path::PathBuf;
use test_with_tracing::test;
use vm_resource::Resource;
use vm_resource::ResourceResolver;
use vm_resource::kind::DiskHandleKind;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;

const DISK_SIZE_BYTES: u64 = 2 * 1024 * 1024;
const SECTOR_LEN: usize = 512;
const GUEST_MEM_LEN: usize = 4096;
const START_SECTOR: u64 = 7;
const OVERWRITE_SECTOR: u64 = 8;
const THREE_SECTORS_LEN: usize = SECTOR_LEN * 3;
const PARENT_SECTOR_BYTES: [u8; 3] = [0x12, 0x34, 0x56];
const CHILD_OVERLAY_BYTE: u8 = 0xa9;
const OVERLAID_SECTOR_BYTES: [u8; 3] = [0x12, CHILD_OVERLAY_BYTE, 0x56];
const BLOCKING_FILE_BYTES: [u8; 4] = [0x14, 0x25, 0x36, 0x47];
const BLOCKING_REJECT_BYTE: u8 = 0xee;
const BLOCKING_RESIZE_LEN: u64 = 32;

async fn write_vhdx_payload(
    file: &BlockingFile,
    driver: &DefaultDriver,
    guest_offset: u64,
    data: &[u8],
) {
    let opened = VhdxFile::open(file.clone()).writable(driver).await.unwrap();
    let mut ranges = Vec::new();
    let guard = opened
        .resolve_write(guest_offset, data.len() as u32, &mut ranges)
        .await
        .unwrap();
    for range in ranges {
        match range {
            WriteRange::Data {
                guest_offset: range_offset,
                length,
                file_offset,
            } => {
                let start = (range_offset - guest_offset) as usize;
                file.write_from(file_offset, data[start..start + length as usize].to_vec())
                    .await
                    .unwrap();
            }
            WriteRange::Zero {
                file_offset,
                length,
            } => {
                file.zero_range(file_offset, u64::from(length))
                    .await
                    .unwrap();
            }
        }
    }
    guard.complete().await.unwrap();
    opened.close().await.unwrap();
}

async fn create_parent_and_child_vhdx(
    dir: &Path,
    driver: &DefaultDriver,
    disk_size: u64,
    guest_offset: u64,
    payload: &[u8],
) -> (PathBuf, PathBuf, Vec<u8>) {
    let parent_path = dir.join("parent.vhdx");
    let child_path = dir.join("child.vhdx");
    let file = BlockingFile::open(&parent_path, false).unwrap();
    let mut params = vhdx::CreateParams {
        disk_size,
        ..Default::default()
    };
    vhdx::create(&file, &mut params).await.unwrap();
    write_vhdx_payload(&file, driver, guest_offset, payload).await;
    let opened = VhdxFile::open(file).read_only().await.unwrap();
    let parent = vhdx::VhdxParent::new(opened.data_write_guid())
        .with_relative_path(r".\parent.vhdx")
        .unwrap();
    drop(opened);
    let parent_before = std::fs::read(&parent_path).unwrap();
    let child_file = BlockingFile::open(&child_path, false).unwrap();
    let mut child_params = vhdx::CreateParams {
        disk_size,
        disk_type: vhdx::DiskType::Differencing(parent),
        ..Default::default()
    };
    vhdx::create(&child_file, &mut child_params).await.unwrap();
    drop(child_file);
    (parent_path, child_path, parent_before)
}

fn build_vhdx_resolver() -> ResourceResolver {
    let mut resolver = ResourceResolver::new();
    resolver
        .add_async_resolver::<DiskHandleKind, _, _, _>(disk_layered::resolver::LayeredDiskResolver);
    resolver.add_async_resolver(resolver::VhdxDiskLayerResolver);
    resolver
}

async fn resolve_disk_resource(
    resolver: &ResourceResolver,
    source: &VmTaskDriverSource,
    resource: Resource<DiskHandleKind>,
    read_only: bool,
) -> Disk {
    resolver
        .resolve(
            resource,
            ResolveDiskParameters {
                read_only,
                driver_source: source,
            },
        )
        .await
        .unwrap()
        .0
}

async fn read_disk_range(disk: &Disk, mem: &GuestMemory, start_sector: u64, len: usize) -> Vec<u8> {
    let bufs = OwnedRequestBuffers::linear(0, len, true);
    disk.read_vectored(&bufs.buffer(mem), start_sector)
        .await
        .unwrap();
    let mut out = vec![0u8; len];
    mem.read_at(0, &mut out).unwrap();
    out
}

async fn write_disk_range(
    disk: &Disk,
    mem: &GuestMemory,
    start_sector: u64,
    data: &[u8],
    fua: bool,
) -> Result<(), DiskError> {
    mem.write_at(0, data).unwrap();
    let bufs = OwnedRequestBuffers::linear(0, data.len(), false);
    disk.write_vectored(&bufs.buffer(mem), start_sector, fua)
        .await
}

fn build_sector_pattern(sector_bytes: &[u8], sector_len: usize) -> Vec<u8> {
    sector_bytes
        .iter()
        .flat_map(|&byte| std::iter::repeat_n(byte, sector_len))
        .collect()
}

async fn resolve_vhdx_chain(driver: DefaultDriver, child_path: &Path, read_only: bool) -> Disk {
    let resolver = build_vhdx_resolver();
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let resource = chain::open_vhdx_chain(child_path, read_only).await.unwrap();
    resolve_disk_resource(&resolver, &source, resource, read_only).await
}

// Test: Resolve a differencing chain, overwrite a middle sector, and trim.
// Expected: Unmapped sectors read from the parent, sparse writes keep both
//           neighbors, trim reveals parent data, and the parent is untouched.
#[async_test]
async fn resolved_differencing_reads_writes_and_trim_preserve_parent(driver: DefaultDriver) {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let expected = build_sector_pattern(&PARENT_SECTOR_BYTES, SECTOR_LEN);
    let offset = START_SECTOR * SECTOR_LEN as u64;
    let (parent_path, child_path, parent_before) =
        create_parent_and_child_vhdx(dir.path(), &driver, DISK_SIZE_BYTES, offset, &expected).await;
    let disk = resolve_vhdx_chain(driver, &child_path, false).await;
    let mem = GuestMemory::allocate(GUEST_MEM_LEN);
    let initial = read_disk_range(&disk, &mem, START_SECTOR, THREE_SECTORS_LEN).await;
    assert_eq!(initial, expected);

    let overlay = [CHILD_OVERLAY_BYTE; SECTOR_LEN];
    write_disk_range(&disk, &mem, OVERWRITE_SECTOR, &overlay, true)
        .await
        .unwrap();
    let overlaid = build_sector_pattern(&OVERLAID_SECTOR_BYTES, SECTOR_LEN);
    let after_write = read_disk_range(&disk, &mem, START_SECTOR, THREE_SECTORS_LEN).await;
    assert_eq!(after_write, overlaid);

    disk.unmap(0, disk.sector_count(), false).await.unwrap();
    let after_trim = read_disk_range(&disk, &mem, START_SECTOR, THREE_SECTORS_LEN).await;
    assert_eq!(after_trim, expected);
    disk.sync_cache().await.unwrap();
    drop(disk);
    assert_eq!(std::fs::read(&parent_path).unwrap(), parent_before);
}

// Test: Resolve a single parent VHDX in read-only mode and attempt a write.
// Expected: The write fails with DiskError::ReadOnly and leaves the file
//           unchanged.
#[async_test]
async fn resolved_read_only_single_vhdx_rejects_writes(driver: DefaultDriver) {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let parent_path = dir.path().join("single.vhdx");
    let file = BlockingFile::open(&parent_path, false).unwrap();
    let mut params = vhdx::CreateParams {
        disk_size: DISK_SIZE_BYTES,
        ..Default::default()
    };
    vhdx::create(&file, &mut params).await.unwrap();
    drop(file);
    let before = std::fs::read(&parent_path).unwrap();

    let resolver = build_vhdx_resolver();
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let resource = chain::open_vhdx_single(&parent_path, true).unwrap();
    let disk = resolve_disk_resource(&resolver, &source, resource, true).await;
    let mem = GuestMemory::allocate(GUEST_MEM_LEN);
    let err = write_disk_range(
        &disk,
        &mem,
        OVERWRITE_SECTOR,
        &[CHILD_OVERLAY_BYTE; SECTOR_LEN],
        false,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, DiskError::ReadOnly));
    assert_eq!(std::fs::read(&parent_path).unwrap(), before);
}

// Test: Read beyond EOF and attempt writes through a read-only cloned file.
// Expected: Errors keep their I/O kind, failed writes preserve all bytes, and
//           cloning does not couple reads to shared seek state.
#[async_test]
async fn blocking_file_clones_preserve_position_and_error_semantics() {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = dir.path().join("io.bin");
    std::fs::write(&path, BLOCKING_FILE_BYTES).unwrap();
    let file = BlockingFile::open(&path, true).unwrap();
    let clone = file.clone();
    assert_eq!(
        clone.read_into(1, vec![0; 2]).await.unwrap(),
        BLOCKING_FILE_BYTES[1..3]
    );
    assert_eq!(
        file.read_into(0, vec![0; 1]).await.unwrap(),
        BLOCKING_FILE_BYTES[..1]
    );
    assert_eq!(
        clone.read_into(3, vec![0; 2]).await.unwrap_err().kind(),
        std::io::ErrorKind::UnexpectedEof
    );
    assert!(
        file.write_from(0, vec![BLOCKING_REJECT_BYTE; BLOCKING_FILE_BYTES.len()])
            .await
            .is_err()
    );
    assert!(clone.set_file_size(BLOCKING_RESIZE_LEN).await.is_err());
    assert_eq!(std::fs::read(&path).unwrap(), BLOCKING_FILE_BYTES);
}
