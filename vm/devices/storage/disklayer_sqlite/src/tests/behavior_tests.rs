// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::*;
use guestmem::GuestMemory;
use scsi_buffers::OwnedRequestBuffers;
use test_with_tracing::test;

mod cache_tests;
mod format_tests;
mod resolver_tests;

fn metadata() -> disk_layered::DiskLayerMetadata {
    disk_layered::DiskLayerMetadata {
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

// Test: Stack sparse SQLite sectors over lower data and unmap above nonzero
//       data and a known-zero successor.
// Expected: Holes fall through, explicit zeroes suppress lower data, unmapping
//       preserves adjacent sectors, and discarded allocations can be filled.
#[async_test]
async fn sparse_reads_and_both_unmap_modes_preserve_layered_data() {
    let dir = tempfile::tempdir().unwrap();
    let lower_path = dir.path().join("lower.dbhd");
    let upper_path = dir.path().join("upper.dbhd");
    let lower = format(&lower_path, false);
    let upper = format(&upper_path, false);
    write(&lower, 0, &vec![0x44; 4 * 512]).await;
    write(&upper, 1, &vec![0xa1; 512]).await;
    write(&upper, 2, &vec![0; 512]).await;
    let mut expected = vec![0x44; 4 * 512];
    expected[512..1024].fill(0xa1);
    expected[1024..1536].fill(0);
    assert_eq!(
        read_layers(&[&upper_path, &lower_path], 0, 4).await,
        expected
    );
    upper.unmap(1, 1, false, false).await.unwrap();
    write(&lower, 2, &vec![0; 512]).await;
    upper.unmap(2, 1, false, true).await.unwrap();
    expected[512..1536].fill(0);
    assert_eq!(
        read_layers(&[&upper_path, &lower_path], 0, 4).await,
        expected
    );
    cache_fill(&upper, 2, &vec![0xb2; 512]).await.unwrap();
    expected[1024..1536].fill(0xb2);
    assert_eq!(
        read_layers(&[&upper_path, &lower_path], 0, 4).await,
        expected
    );
    upper.sync_cache().await.unwrap();
    drop(upper);
    drop(lower);
    assert_eq!(
        read_layers(&[&upper_path, &lower_path], 0, 4).await,
        expected
    );
}

// Test: Abort the third statement of a four-sector write after replacing zero
//       and nonzero data, then remove the fault and retry.
// Expected: Failure preserves every original sector; retry commits the full
//       replacement without changing guards, and the result survives reopen.
#[async_test]
async fn interior_sector_failure_rolls_back_whole_write_and_allows_durable_retry() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rollback.dbhd");
    let layer = format(&path, false);
    let original: Vec<u8> = (0..8).flat_map(|sector| [0x20 + sector; 512]).collect();
    write(&layer, 0, &original).await;
    let faults = Connection::open(&path).unwrap();
    faults.execute_batch("CREATE TRIGGER fail_sector BEFORE INSERT ON sectors WHEN NEW.sector = 4 BEGIN SELECT RAISE(ABORT, 'injected sector failure'); END;").unwrap();
    let mut replacement = vec![0; 4 * 512];
    replacement[512..1024].fill(0x81);
    replacement[1536..].fill(0xff);
    let memory = GuestMemory::allocate(replacement.len());
    memory.write_at(0, &replacement).unwrap();
    let request = OwnedRequestBuffers::linear(0, replacement.len(), false);
    let error = layer
        .write(&request.buffer(&memory), 2, false)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, DiskError::Io(source) if source.to_string().contains("injected sector failure")),
        "{error:?}"
    );
    assert_eq!(read_layers(&[&path], 0, 8).await, original);
    faults.execute_batch("DROP TRIGGER fail_sector;").unwrap();
    layer
        .write(&request.buffer(&memory), 2, false)
        .await
        .unwrap();
    let mut expected = original;
    expected[2 * 512..6 * 512].copy_from_slice(&replacement);
    assert_eq!(read_layers(&[&path], 0, 8).await, expected);
    layer.sync_cache().await.unwrap();
    drop(faults);
    drop(layer);
    assert_eq!(read_layers(&[&path], 0, 8).await, expected);
}

// Test: Read a disk with a malformed interior sector, then repair it and retry.
// Expected: The size-specific I/O error leaves the entire destination and its
//       guards untouched; repair restores exact reads without changing peers.
#[async_test]
async fn malformed_sector_read_preserves_destination_and_allows_repair() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("malformed.dbhd");
    let layer = format(&path, false);
    let expected: Vec<u8> = (0..8)
        .flat_map(|sector| (0..512).map(move |offset| (sector * 37 + offset) as u8))
        .collect();
    write(&layer, 0, &expected).await;
    let fixture = Connection::open(&path).unwrap();
    fixture
        .execute("UPDATE sectors SET data = x'01' WHERE sector = 3", [])
        .unwrap();
    let disk = Disk::new(
        LayeredDisk::new(
            true,
            vec![LayerConfiguration {
                layer: DiskLayer::new(SqliteDiskLayer::new(&path, true, None).unwrap()),
                write_through: false,
                read_cache: false,
            }],
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let memory = GuestMemory::allocate(6 * 512);
    let sentinel = vec![0xcc; 6 * 512];
    memory.write_at(0, &sentinel).unwrap();
    let request = OwnedRequestBuffers::linear(512, 4 * 512, true);
    let error = disk
        .read_vectored(&request.buffer(&memory), 1)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, DiskError::Io(source)
        if source.to_string().contains(
            "db contained sector with unexpected size (expected=512, found=1, sector=0x3)"
        )),
        "{error:?}"
    );
    let mut actual = vec![0; sentinel.len()];
    memory.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, sentinel);
    write(&layer, 3, &expected[3 * 512..4 * 512]).await;
    disk.read_vectored(&request.buffer(&memory), 1)
        .await
        .unwrap();
    let mut destination = sentinel;
    destination[512..5 * 512].copy_from_slice(&expected[512..5 * 512]);
    memory.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, destination);
    layer.sync_cache().await.unwrap();
    drop(disk);
    drop(fixture);
    drop(layer);
    assert_eq!(read_layers(&[&path], 0, 8).await, expected);
}

// Test: Cancel a public disk write while its SQLite connection is locked,
//       release the lock, then issue a new write and reopen the disk.
// Expected: The abandoned write changes no sectors; subsequent I/O remains
//       usable and persists exactly, including untouched neighboring sectors.
#[async_test]
async fn cancelled_waiting_write_preserves_data_and_connection_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cancelled.dbhd");
    let layer = format(&path, false);
    let original: Vec<u8> = (0..8).flat_map(|sector| [0x20 + sector; 512]).collect();
    write(&layer, 0, &original).await;
    let connection = layer.conn.clone();
    let disk = Disk::new(
        LayeredDisk::new(
            false,
            vec![LayerConfiguration {
                layer: DiskLayer::new(layer),
                write_through: false,
                read_cache: false,
            }],
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let memory = GuestMemory::allocate(2 * 512);
    memory.write_at(0, &vec![0xee; 2 * 512]).unwrap();
    let request = OwnedRequestBuffers::linear(0, 2 * 512, false);
    let buffers = request.buffer(&memory);
    // Holding the fixture connection makes the first pending point deterministic:
    // no SQLite write has been dispatched to the blocking worker.
    let guard = connection.lock().await;
    let mut pending = Box::pin(disk.write_vectored(&buffers, 2, false));
    assert!(futures::poll!(pending.as_mut()).is_pending());
    drop(pending);
    drop(guard);
    disk.sync_cache().await.unwrap();
    assert_eq!(read_layers(&[&path], 0, 8).await, original);
    let replacement = vec![0x81; 2 * 512];
    memory.write_at(0, &replacement).unwrap();
    disk.write_vectored(&buffers, 2, false).await.unwrap();
    disk.sync_cache().await.unwrap();
    drop(disk);
    drop(connection);
    let mut expected = original;
    expected[2 * 512..4 * 512].copy_from_slice(&replacement);
    assert_eq!(read_layers(&[&path], 0, 8).await, expected);
}
