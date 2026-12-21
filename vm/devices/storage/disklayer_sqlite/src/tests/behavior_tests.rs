// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral unit tests for `disklayer_sqlite` covering sparse reads, unmap
//! modes, rollback on interior write faults, malformed reads, and cancellation.

use crate::FormatParams;
use crate::SqliteDiskLayer;
use disk_backend::Disk;
use disk_backend::DiskError;
use disk_backend::UnmapBehavior;
use disk_layered::DiskLayer;
use disk_layered::DiskLayerMetadata;
use disk_layered::LayerConfiguration;
use disk_layered::LayerIo;
use disk_layered::LayeredDisk;
use disk_layered::WriteNoOverwrite;
use guestmem::GuestMemory;
use pal_async::async_test;
use rusqlite::Connection;
use scsi_buffers::OwnedRequestBuffers;
use std::path::Path;

mod cache_tests;
mod format_tests;
mod resolver_tests;

fn metadata() -> DiskLayerMetadata {
    DiskLayerMetadata {
        disk_id: Some([0x12; 16]),
        sector_size: 512,
        sector_count: 8,
        physical_sector_size: 512,
        unmap_behavior: UnmapBehavior::Zeroes,
        optimal_unmap_sectors: 1,
        read_only: true,
        can_read_cache: true,
        is_fua_respected: false,
    }
}

async fn cache_fill(layer: &SqliteDiskLayer, sector: u64, bytes: &[u8]) -> Result<(), DiskError> {
    let memory = GuestMemory::allocate(bytes.len());
    memory.write_at(0, bytes).unwrap();
    WriteNoOverwrite::write_no_overwrite(
        layer,
        &OwnedRequestBuffers::linear(0, bytes.len(), false).buffer(&memory),
        sector,
    )
    .await
}

fn format(path: &Path, logically_read_only: bool) -> SqliteDiskLayer {
    SqliteDiskLayer::new(
        path,
        false,
        Some(FormatParams {
            logically_read_only,
            len: 8 * 512,
            sector_size: 512,
        }),
    )
    .unwrap()
}

async fn write(layer: &SqliteDiskLayer, sector: u64, bytes: &[u8]) {
    let memory = GuestMemory::allocate(bytes.len());
    memory.write_at(0, bytes).unwrap();
    layer
        .write(
            &OwnedRequestBuffers::linear(0, bytes.len(), false).buffer(&memory),
            sector,
            false,
        )
        .await
        .unwrap();
}

async fn disk_from_layer(layer: DiskLayer, read_only: bool) -> Disk {
    let config = LayerConfiguration {
        layer,
        write_through: false,
        read_cache: false,
    };
    Disk::new(LayeredDisk::new(read_only, vec![config]).await.unwrap()).unwrap()
}

async fn read_layers(paths: &[&Path], sector: u64, count: usize) -> Vec<u8> {
    let mut layers = Vec::new();
    for path in paths {
        layers.push(LayerConfiguration {
            layer: DiskLayer::new(SqliteDiskLayer::new(path, true, None).unwrap()),
            write_through: false,
            read_cache: false,
        });
    }
    let disk = Disk::new(LayeredDisk::new(true, layers).await.unwrap()).unwrap();
    let memory = GuestMemory::allocate(count * 512);
    memory.write_at(0, &vec![0xcc; count * 512]).unwrap();
    disk.read_vectored(
        &OwnedRequestBuffers::linear(0, count * 512, true).buffer(&memory),
        sector,
    )
    .await
    .unwrap();
    let mut bytes = vec![0; count * 512];
    memory.read_at(0, &mut bytes).unwrap();
    bytes
}

fn tagged_sectors(count: u8) -> Vec<u8> {
    (0..count).flat_map(|sector| [0x20 + sector; 512]).collect()
}

fn pattern_sectors(count: u64) -> Vec<u8> {
    (0..count)
        .flat_map(|s| (0..512).map(move |o| (s * 37 + o) as u8))
        .collect()
}

fn read_mem(memory: &GuestMemory, len: usize) -> Vec<u8> {
    let mut actual = vec![0; len];
    memory.read_at(0, &mut actual).unwrap();
    actual
}

fn install_fail_trigger(path: &Path) -> Connection {
    let faults = Connection::open(path).unwrap();
    let sql = "CREATE TRIGGER fail_sector BEFORE INSERT ON sectors \
               WHEN NEW.sector = 4 BEGIN SELECT RAISE(ABORT, 'injected sector failure'); END;";
    faults.execute_batch(sql).unwrap();
    faults
}

// Test: Stack sparse SQLite sectors over lower data and unmap above nonzero
// data and a known-zero successor.
// Expected: Holes fall through, explicit zeroes suppress lower data, unmapping
// preserves neighbors, and discarded allocations can be refilled.
#[async_test]
async fn sparse_reads_and_both_unmap_modes_preserve_layered_data() {
    let dir = tempfile::tempdir().unwrap();
    let (lower_path, upper_path) = (dir.path().join("lower.dbhd"), dir.path().join("upper.dbhd"));
    let stack = [upper_path.as_path(), lower_path.as_path()];
    let (lower, upper) = (format(&lower_path, false), format(&upper_path, false));
    write(&lower, 0, &vec![0x44; 4 * 512]).await;
    write(&upper, 1, &vec![0xa1; 512]).await;
    write(&upper, 2, &vec![0; 512]).await;
    let mut expected = vec![0x44; 4 * 512];
    expected[512..1024].fill(0xa1);
    expected[1024..1536].fill(0);
    assert_eq!(read_layers(&stack, 0, 4).await, expected);
    upper.unmap(1, 1, false, false).await.unwrap();
    write(&lower, 2, &vec![0; 512]).await;
    upper.unmap(2, 1, false, true).await.unwrap();
    expected[512..1536].fill(0);
    assert_eq!(read_layers(&stack, 0, 4).await, expected);
    cache_fill(&upper, 2, &vec![0xb2; 512]).await.unwrap();
    expected[1024..1536].fill(0xb2);
    assert_eq!(read_layers(&stack, 0, 4).await, expected);
    upper.sync_cache().await.unwrap();
    drop((upper, lower));
    assert_eq!(read_layers(&stack, 0, 4).await, expected);
}

// Test: Abort the third statement of a four-sector write after replacing zero
// and nonzero data, then remove the fault and retry.
// Expected: Failure preserves every original sector; retry commits the full
// replacement durably across reopen.
#[async_test]
async fn interior_sector_failure_rolls_back_whole_write_and_allows_durable_retry() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rollback.dbhd");
    let layer = format(&path, false);
    let original = tagged_sectors(8);
    write(&layer, 0, &original).await;
    let faults = install_fail_trigger(&path);
    let mut replacement = vec![0; 4 * 512];
    replacement[512..1024].fill(0x81);
    replacement[1536..].fill(0xff);
    let memory = GuestMemory::allocate(replacement.len());
    memory.write_at(0, &replacement).unwrap();
    let req = OwnedRequestBuffers::linear(0, replacement.len(), false);
    let err = layer
        .write(&req.buffer(&memory), 2, false)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, DiskError::Io(s) if s.to_string().contains("injected sector failure")),
        "{err:?}"
    );
    assert_eq!(read_layers(&[&path], 0, 8).await, original);
    faults.execute_batch("DROP TRIGGER fail_sector;").unwrap();
    layer.write(&req.buffer(&memory), 2, false).await.unwrap();
    let mut expected = original;
    expected[2 * 512..6 * 512].copy_from_slice(&replacement);
    layer.sync_cache().await.unwrap();
    drop((faults, layer));
    assert_eq!(read_layers(&[&path], 0, 8).await, expected);
}

fn corrupt_sector(path: &Path, sector: u64) -> Connection {
    let fixture = Connection::open(path).unwrap();
    fixture
        .execute(
            "UPDATE sectors SET data = x'01' WHERE sector = ?1",
            [sector],
        )
        .unwrap();
    fixture
}

// Test: Read a disk with a malformed interior sector, then repair and retry.
// Expected: Size-specific DiskError::Io leaves destination guards untouched;
// repair restores exact reads without disturbing peer sectors.
#[async_test]
async fn malformed_sector_read_preserves_destination_and_allows_repair() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("malformed.dbhd");
    let layer = format(&path, false);
    let expected = pattern_sectors(8);
    write(&layer, 0, &expected).await;
    let fixture = corrupt_sector(&path, 3);
    let ro = DiskLayer::new(SqliteDiskLayer::new(&path, true, None).unwrap());
    let disk = disk_from_layer(ro, true).await;
    let memory = GuestMemory::allocate(6 * 512);
    let sentinel = vec![0xcc; 6 * 512];
    memory.write_at(0, &sentinel).unwrap();
    let req = OwnedRequestBuffers::linear(512, 4 * 512, true);
    let err = disk
        .read_vectored(&req.buffer(&memory), 1)
        .await
        .unwrap_err();
    let want = "db contained sector with unexpected size (expected=512, found=1, sector=0x3)";
    assert!(matches!(&err, DiskError::Io(s) if s.to_string().contains(want)));
    assert_eq!(read_mem(&memory, sentinel.len()), sentinel);
    write(&layer, 3, &expected[3 * 512..4 * 512]).await;
    disk.read_vectored(&req.buffer(&memory), 1).await.unwrap();
    let mut dest = sentinel;
    dest[512..5 * 512].copy_from_slice(&expected[512..5 * 512]);
    assert_eq!(read_mem(&memory, dest.len()), dest);
    drop((disk, fixture, layer));
    assert_eq!(read_layers(&[&path], 0, 8).await, expected);
}

// Test: Cancel a disk write while its SQLite connection is locked, then release
// the lock, perform a new write, and reopen the disk.
// Expected: Abandoned write modifies no sectors; follow-up I/O persists.
#[async_test]
async fn cancelled_waiting_write_preserves_data_and_connection_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cancelled.dbhd");
    let layer = format(&path, false);
    let original = tagged_sectors(8);
    write(&layer, 0, &original).await;
    let connection = layer.conn.clone();
    let disk = disk_from_layer(DiskLayer::new(layer), false).await;
    let memory = GuestMemory::allocate(2 * 512);
    memory.write_at(0, &vec![0xee; 2 * 512]).unwrap();
    let request = OwnedRequestBuffers::linear(0, 2 * 512, false);
    let buffers = request.buffer(&memory);
    // Holding the fixture connection makes the pending point deterministic:
    // no SQLite write has been dispatched to the blocking worker.
    let guard = connection.lock().await;
    let mut pending = Box::pin(disk.write_vectored(&buffers, 2, false));
    assert!(futures::poll!(pending.as_mut()).is_pending());
    drop((pending, guard));
    disk.sync_cache().await.unwrap();
    assert_eq!(read_layers(&[&path], 0, 8).await, original);
    let replacement = vec![0x81; 2 * 512];
    memory.write_at(0, &replacement).unwrap();
    disk.write_vectored(&buffers, 2, false).await.unwrap();
    disk.sync_cache().await.unwrap();
    drop((disk, connection));
    let mut expected = original;
    expected[2 * 512..4 * 512].copy_from_slice(&replacement);
    assert_eq!(read_layers(&[&path], 0, 8).await, expected);
}
