// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for `Disk`, `ResolvedDisk`, and `BlockingDisk` contracts.

use super::Disk;
use super::DiskError;
use super::DiskIo;
use super::InvalidDisk;
use super::UnmapBehavior;
use crate::resolve::ResolvedDisk;
use crate::sync_wrapper::BlockingDisk;
use futures::FutureExt;
use futures::executor::block_on;
use guestmem::GuestMemory;
use guestmem::MemoryRead;
use guestmem::MemoryWrite;
use parking_lot::Mutex;
use scsi_buffers::OwnedRequestBuffers;
use scsi_buffers::RequestBuffers;
use std::io::ErrorKind;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

struct State {
    bytes: Mutex<Vec<u8>>,
    reads: Mutex<Vec<u64>>,
    write_attempts: Mutex<Vec<(u64, bool)>>,
    writes: Mutex<Vec<(u64, bool)>>,
    unmaps: Mutex<Vec<(u64, u64, bool)>>,
    flushes: AtomicU64,
    sectors: AtomicU64,
    fail_reads: AtomicBool,
    fail_writes: AtomicBool,
}

#[derive(Clone)]
struct Backend {
    state: Arc<State>,
    sector_size: u32,
    physical_size: u32,
    read_only: bool,
    behavior: UnmapBehavior,
}

impl Backend {
    fn new() -> Self {
        Self {
            state: Arc::new(State {
                bytes: Mutex::new((0..2048).map(|i| (i / 512) as u8).collect()),
                reads: Mutex::default(),
                write_attempts: Mutex::default(),
                writes: Mutex::default(),
                unmaps: Mutex::default(),
                flushes: AtomicU64::new(0),
                sectors: AtomicU64::new(4),
                fail_reads: AtomicBool::new(false),
                fail_writes: AtomicBool::new(false),
            }),
            sector_size: 512,
            physical_size: 4096,
            read_only: false,
            behavior: UnmapBehavior::Zeroes,
        }
    }
}

impl inspect::Inspect for Backend {
    fn inspect(&self, req: inspect::Request<'_>) {
        req.ignore();
    }
}

impl DiskIo for Backend {
    fn disk_type(&self) -> &str {
        "test"
    }
    fn sector_count(&self) -> u64 {
        self.state.sectors.load(Ordering::SeqCst)
    }
    fn sector_size(&self) -> u32 {
        self.sector_size
    }
    fn physical_sector_size(&self) -> u32 {
        self.physical_size
    }
    fn disk_id(&self) -> Option<[u8; 16]> {
        Some([0x42; 16])
    }
    fn is_fua_respected(&self) -> bool {
        true
    }
    fn is_read_only(&self) -> bool {
        self.read_only
    }
    fn unmap_behavior(&self) -> UnmapBehavior {
        self.behavior
    }
    async fn read_vectored(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
    ) -> Result<(), DiskError> {
        self.state.reads.lock().push(sector);
        if self.state.fail_reads.load(Ordering::SeqCst) {
            return Err(DiskError::IllegalBlock);
        }
        let start = usize::try_from(sector)
            .ok()
            .and_then(|v| v.checked_mul(self.sector_size as usize))
            .ok_or(DiskError::IllegalBlock)?;
        let bytes = self.state.bytes.lock();
        let source = bytes
            .get(
                start
                    ..start
                        .checked_add(buffers.len())
                        .ok_or(DiskError::IllegalBlock)?,
            )
            .ok_or(DiskError::IllegalBlock)?;
        buffers.writer().write(source)?;
        Ok(())
    }
    async fn write_vectored(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
        fua: bool,
    ) -> Result<(), DiskError> {
        self.state.write_attempts.lock().push((sector, fua));
        if self.read_only {
            return Err(DiskError::ReadOnly);
        }
        if self.state.fail_writes.load(Ordering::SeqCst) {
            return Err(DiskError::IllegalBlock);
        }
        let start = usize::try_from(sector)
            .ok()
            .and_then(|v| v.checked_mul(self.sector_size as usize))
            .ok_or(DiskError::IllegalBlock)?;
        let mut bytes = self.state.bytes.lock();
        let target = bytes
            .get_mut(
                start
                    ..start
                        .checked_add(buffers.len())
                        .ok_or(DiskError::IllegalBlock)?,
            )
            .ok_or(DiskError::IllegalBlock)?;
        buffers.reader().read(target)?;
        self.state.writes.lock().push((sector, fua));
        Ok(())
    }
    async fn sync_cache(&self) -> Result<(), DiskError> {
        self.state.flushes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn unmap(
        &self,
        sector: u64,
        count: u64,
        block_level_only: bool,
    ) -> Result<(), DiskError> {
        self.state
            .unmaps
            .lock()
            .push((sector, count, block_level_only));
        Ok(())
    }
}

fn initial_disk_bytes() -> Vec<u8> {
    (0..2048).map(|i| (i / 512) as u8).collect()
}

fn read_all_sectors(disk: &Disk) -> [u8; 2048] {
    let gm = GuestMemory::allocate(2048);
    let buffers = OwnedRequestBuffers::linear(0, 2048, true);
    block_on(disk.read_vectored(&buffers.buffer(&gm), 0)).unwrap();
    gm.read_plain::<[u8; 2048]>(0).unwrap()
}

// Test: Construct disks with invalid logical and physical sector sizes.
// Expected: Construction rejects sizes violating the disk alignment contract.
#[test]
fn disk_construction_rejects_invalid_sector_geometries() {
    for sector_size in [0, 256, 513] {
        let b = Backend {
            sector_size,
            ..Backend::new()
        };
        assert!(matches!(
            Disk::new(b),
            Err(InvalidDisk::InvalidSectorSize(a)) if a == sector_size
        ));
    }
    for physical_size in [0, 256, 513] {
        let b = Backend {
            physical_size,
            ..Backend::new()
        };
        assert!(matches!(
            Disk::new(b),
            Err(InvalidDisk::InvalidPhysicalSectorSize(a)) if a == physical_size
        ));
    }
}

// Test: Clone and resolve a disk while the backend changes its capacity.
// Expected: Handles share live capacity and preserve immutable disk geometry.
#[test]
fn disk_handles_share_live_capacity_and_validated_metadata() {
    let backend = Backend::new();
    let state = backend.state.clone();
    let disk = ResolvedDisk::new(backend).unwrap().0;
    let clone = disk.clone();
    assert_eq!(disk.sector_size(), 512);
    assert_eq!(disk.sector_shift(), 9);
    assert_eq!(disk.physical_sector_size(), 4096);
    assert_eq!(disk.disk_id(), Some([0x42; 16]));
    assert!(disk.is_fua_respected());
    assert!(!disk.is_read_only());
    assert_eq!(disk.optimal_unmap_sectors(), 1);
    assert_eq!(disk.unmap_behavior(), UnmapBehavior::Zeroes);
    state.sectors.store(8, Ordering::SeqCst);
    assert_eq!(clone.sector_count(), 8);
    assert_eq!(format!("{disk:?}"), "Disk(..)");
    assert!(disk.pr().is_none());
    assert!(matches!(
        block_on(disk.eject()),
        Err(DiskError::UnsupportedEject)
    ));
    assert!(disk.wait_resize(8).now_or_never().is_none());
}

// Test: Submit vectored reads, writes, flushes, and unmaps through a disk.
// Expected: Buffer bytes, FUA, ranges, and results reach the backend.
#[test]
fn disk_operations_forward_data_and_request_parameters() {
    let backend = Backend::new();
    let state = backend.state.clone();
    let disk = Disk::new(backend).unwrap();
    let gm = GuestMemory::allocate(512);
    let read_buf = OwnedRequestBuffers::linear(0, 512, true);
    let write_buf = OwnedRequestBuffers::linear(0, 512, false);
    block_on(disk.read_vectored(&read_buf.buffer(&gm), 1)).unwrap();
    assert_eq!(gm.read_plain::<[u8; 512]>(0).unwrap(), [1; 512]);
    gm.write_at(0, &[7; 512]).unwrap();
    block_on(disk.write_vectored(&write_buf.buffer(&gm), 2, true)).unwrap();
    assert_eq!(&state.bytes.lock()[1024..1536], &[7; 512]);
    assert_eq!(*state.writes.lock(), [(2, true)]);
    block_on(disk.sync_cache()).unwrap();
    assert_eq!(state.flushes.load(Ordering::SeqCst), 1);
    block_on(disk.unmap(1, 2, true)).unwrap();
    assert_eq!(*state.unmaps.lock(), [(1, 2, true)]);
}

// Test: Submit offsets whose end cannot be represented by signed host IO APIs.
// Expected: Reads, writes, and unmaps fail before reaching the backend.
#[test]
fn unrepresentable_requests_are_rejected() {
    let backend = Backend::new();
    let state = backend.state.clone();
    let disk = Disk::new(backend).unwrap();
    let gm = GuestMemory::allocate(512);
    let read_buf = OwnedRequestBuffers::linear(0, 512, true);
    let write_buf = OwnedRequestBuffers::linear(0, 512, false);
    for sector in [u64::MAX, (i64::MAX as u64) / 512] {
        let r = block_on(disk.read_vectored(&read_buf.buffer(&gm), sector));
        let w = block_on(disk.write_vectored(&write_buf.buffer(&gm), sector, false));
        let u = block_on(disk.unmap(sector, 1, false));
        assert!(matches!(r, Err(DiskError::IllegalBlock)));
        assert!(matches!(w, Err(DiskError::IllegalBlock)));
        assert!(matches!(u, Err(DiskError::IllegalBlock)));
    }
    assert!(state.writes.lock().is_empty());
    assert!(state.reads.lock().is_empty());
    assert!(state.write_attempts.lock().is_empty());
    assert!(state.unmaps.lock().is_empty());
}

// Test: Unmap ignored, out-of-range, and read-only disk regions.
// Expected: Ignored unmaps skip the backend, while invalid requests fail.
#[test]
fn ignored_unmaps_still_validate_ranges_and_read_only_media() {
    for read_only in [false, true] {
        let backend = Backend {
            behavior: UnmapBehavior::Ignored,
            read_only,
            ..Backend::new()
        };
        let state = backend.state.clone();
        let disk = Disk::new(backend).unwrap();
        let result = block_on(disk.unmap(0, 1, false));
        if read_only {
            assert!(matches!(result, Err(DiskError::ReadOnly)));
        } else {
            result.unwrap();
        }
        assert!(matches!(
            block_on(disk.unmap(4, 1, false)),
            Err(DiskError::IllegalBlock)
        ));
        assert!(state.unmaps.lock().is_empty());
    }
}

// Test: Read and write whole sectors through the synchronous IO adapter.
// Expected: Data and cursor match standard Read, Write, and Seek behavior.
#[test]
fn blocking_disk_transfers_aligned_sectors() {
    let backend = Backend::new();
    let state = backend.state.clone();
    let mut disk = BlockingDisk::new(Disk::new(backend).unwrap());
    disk.seek(SeekFrom::Start(512)).unwrap();
    let mut bytes = [0; 512];
    assert_eq!(disk.read(&mut bytes).unwrap(), 512);
    assert_eq!(bytes, [1; 512]);
    assert_eq!(disk.stream_position().unwrap(), 1024);
    assert_eq!(disk.write(&[9; 512]).unwrap(), 512);
    disk.flush().unwrap();
    assert_eq!(&state.bytes.lock()[1024..1536], &[9; 512]);
    assert_eq!(*state.writes.lock(), [(2, true)]);
}

// Test: Read an unaligned buffer across a sector boundary.
// Expected: Bytes from both sectors return in order and the cursor advances.
#[test]
fn blocking_disk_reads_partial_sectors_across_a_boundary() {
    let mut disk = BlockingDisk::new(Disk::new(Backend::new()).unwrap());
    disk.seek(SeekFrom::Start(509)).unwrap();
    let mut bytes = [0xff; 7];
    disk.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, [0, 0, 0, 1, 1, 1, 1]);
    assert_eq!(disk.stream_position().unwrap(), 516);
}

// Test: Write partial sectors across a boundary and flush the trailing bytes.
// Expected: Only the requested span changes; neighboring bytes remain intact.
#[test]
fn blocking_disk_partial_writes_preserve_neighboring_bytes() {
    let observer = Disk::new(Backend::new()).unwrap();
    let mut disk = BlockingDisk::new(observer.clone());
    disk.seek(SeekFrom::Start(509)).unwrap();
    disk.write_all(&[7; 7]).unwrap();
    disk.flush().unwrap();
    let bytes = read_all_sectors(&observer);
    assert_eq!(&bytes[506..509], &[0; 3]);
    assert_eq!(&bytes[509..516], &[7; 7]);
    assert_eq!(&bytes[516..519], &[1; 3]);
    let mut expected = initial_disk_bytes();
    expected[509..516].fill(7);
    assert_eq!(bytes.as_slice(), expected);
}

// Test: Write twice within one sector, then seek and read the changed bytes.
// Expected: Buffered writes are flushed without losing either update.
#[test]
fn blocking_disk_flushes_pending_data_before_reuse() {
    let backend = Backend::new();
    let state = backend.state.clone();
    let mut disk = BlockingDisk::new(Disk::new(backend).unwrap());
    disk.write_all(&[7; 3]).unwrap();
    disk.write_all(&[8; 3]).unwrap();
    disk.seek(SeekFrom::Start(0)).unwrap();
    let mut bytes = [0; 7];
    disk.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, [7, 7, 7, 8, 8, 8, 0]);
    assert_eq!(&state.bytes.lock()[..7], &bytes);
}

// Test: Read immediately after writing a partial sector.
// Expected: The write commits and subsequent reads start at the next byte.
#[test]
fn blocking_disk_reads_after_a_buffered_write() {
    let observer = Disk::new(Backend::new()).unwrap();
    let mut disk = BlockingDisk::new(observer.clone());
    disk.write_all(&[7; 3]).unwrap();
    let mut bytes = [0xff; 2];
    disk.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, [0; 2]);
    assert_eq!(disk.stream_position().unwrap(), 5);
    let mut expected = initial_disk_bytes();
    expected[..3].fill(7);
    assert_eq!(read_all_sectors(&observer).as_slice(), expected);
}

// Test: Seek relative to the current position and the end of the disk.
// Expected: Valid positive and negative offsets produce the requested position.
#[test]
fn blocking_disk_supports_relative_and_end_seeks() {
    let mut disk = BlockingDisk::new(Disk::new(Backend::new()).unwrap());
    assert_eq!(disk.seek(SeekFrom::End(-10)).unwrap(), 2038);
    assert_eq!(disk.seek(SeekFrom::Current(-8)).unwrap(), 2030);
    assert_eq!(disk.seek(SeekFrom::Current(3)).unwrap(), 2033);
}

// Test: Inject backend read failures into aligned and partial blocking IO.
// Expected: IO errors leave buffers and cursor unchanged, then reads recover.
#[test]
fn blocking_disk_propagates_backend_read_errors_and_recovers() {
    let backend = Backend::new();
    let state = backend.state.clone();
    let mut disk = BlockingDisk::new(Disk::new(backend).unwrap());
    state.fail_reads.store(true, Ordering::SeqCst);
    let mut aligned = [0xa5; 512];
    let mut partial = [0xa5; 3];
    assert_eq!(
        disk.read(&mut aligned).unwrap_err().kind(),
        ErrorKind::Other
    );
    assert_eq!(
        disk.read(&mut partial).unwrap_err().kind(),
        ErrorKind::Other
    );
    assert_eq!(aligned, [0xa5; 512]);
    assert_eq!(partial, [0xa5; 3]);
    assert_eq!(disk.write(&[1; 3]).unwrap_err().kind(), ErrorKind::Other);
    assert_eq!(disk.stream_position().unwrap(), 0);
    state.fail_reads.store(false, Ordering::SeqCst);
    let mut recovered = [0xa5; 512];
    assert_eq!(disk.read(&mut recovered).unwrap(), 512);
    assert_eq!(recovered, [0; 512]);
    assert_eq!(disk.stream_position().unwrap(), 512);
}

// Test: Inject backend write failures into aligned writes and buffered flushes.
// Expected: Failed writes leave cursor and disk intact; recovery succeeds.
#[test]
fn blocking_disk_propagates_backend_write_errors_and_recovers() {
    let backend = Backend::new();
    let state = backend.state.clone();
    let observer = Disk::new(backend).unwrap();
    let mut disk = BlockingDisk::new(observer.clone());
    state.fail_writes.store(true, Ordering::SeqCst);
    assert_eq!(disk.write(&[1; 512]).unwrap_err().kind(), ErrorKind::Other);
    assert_eq!(disk.stream_position().unwrap(), 0);
    assert!(state.writes.lock().is_empty());
    state.fail_writes.store(false, Ordering::SeqCst);
    assert_eq!(disk.write(&[9; 512]).unwrap(), 512);
    assert_eq!(disk.stream_position().unwrap(), 512);
    let mut expected = initial_disk_bytes();
    expected[..512].fill(9);
    assert_eq!(read_all_sectors(&observer).as_slice(), expected);
    disk.seek(SeekFrom::Start(0)).unwrap();
    state.fail_writes.store(true, Ordering::SeqCst);
    disk.write_all(&[1; 3]).unwrap();
    assert_eq!(disk.flush().unwrap_err().kind(), ErrorKind::Other);
}

// IGNORED: BlockingDisk selects its whole-sector path by buffer length alone,
//       rounding an unaligned byte position down to the sector boundary.
//
// Test: Read a sector-sized buffer from an unaligned byte position.
// Expected: The read begins at that byte position, not at the sector boundary.
#[test]
#[ignore = "product bug: whole-sector reads discard an unaligned cursor offset"]
fn blocking_disk_full_length_reads_honor_unaligned_positions() {
    let mut disk = BlockingDisk::new(Disk::new(Backend::new()).unwrap());
    disk.seek(SeekFrom::Start(1)).unwrap();
    let mut bytes = [0xff; 512];
    disk.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes[511], 1);
    let mut expected = [0; 512];
    expected[511] = 1;
    assert_eq!(bytes, expected);
}

// Test: Write two sectors from offset, discontiguous guest pages.
// Expected: Logical byte order reaches the disk without altering guest memory.
#[test]
fn disk_writes_preserve_scatter_gather_order_and_neighboring_bytes() {
    let backend = Backend::new();
    let state = backend.state.clone();
    let disk = Disk::new(backend).unwrap();
    let gm = GuestMemory::allocate(0x4000);
    let payload: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
    let mut expected_guest = vec![0xa5; 0x4000];
    expected_guest[0x3ffd..0x4000].copy_from_slice(&payload[..3]);
    expected_guest[0x1000..0x13fd].copy_from_slice(&payload[3..]);
    gm.write_at(0, &expected_guest).unwrap();

    let source = OwnedRequestBuffers::new_unaligned(&[3, 1], 4093, 1024);
    block_on(disk.write_vectored(&source.buffer(&gm), 1, false)).unwrap();
    assert_eq!(*state.writes.lock(), [(1, false)]);

    let mut actual_guest = vec![0; 0x4000];
    gm.read_at(0, &mut actual_guest).unwrap();
    assert_eq!(actual_guest, expected_guest);
    let mut expected_disk = initial_disk_bytes();
    expected_disk[512..1536].copy_from_slice(&payload);
    assert_eq!(read_all_sectors(&disk).as_slice(), expected_disk);
}

// Test: Read two sectors into offset, discontiguous guest pages.
// Expected: Logical byte order fills target spans without changing neighbors.
#[test]
fn disk_reads_preserve_scatter_gather_order_and_neighboring_bytes() {
    let backend = Backend::new();
    let payload: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
    backend.state.bytes.lock()[512..1536].copy_from_slice(&payload);
    let disk = Disk::new(backend).unwrap();

    let dst_mem = GuestMemory::allocate(0x4000);
    let mut expected = vec![0x5a; 0x4000];
    dst_mem.write_at(0, &expected).unwrap();
    let dst = OwnedRequestBuffers::new_unaligned(&[2, 0], 4091, 1024);
    block_on(disk.read_vectored(&dst.buffer(&dst_mem), 1)).unwrap();

    expected[0x2ffb..0x3000].copy_from_slice(&payload[..5]);
    expected[..1019].copy_from_slice(&payload[5..]);
    let mut actual = vec![0; 0x4000];
    dst_mem.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, expected);
}

// IGNORED: A failed buffered flush clears the pending-write flag, so retrying
//       reports success without sending the already accepted bytes again.
//
// Test: Retry a buffered flush after a transient backend write failure.
// Expected: A successful retry preserves all bytes accepted by write_all.
#[test]
#[ignore = "product bug: failed buffered flush loses pending data on retry"]
fn blocking_disk_retries_failed_flush_without_losing_accepted_bytes() {
    let backend = Backend::new();
    let state = backend.state.clone();
    let observer = Disk::new(backend).unwrap();
    let mut disk = BlockingDisk::new(observer.clone());
    disk.write_all(&[7; 3]).unwrap();
    state.fail_writes.store(true, Ordering::SeqCst);
    assert_eq!(disk.flush().unwrap_err().kind(), ErrorKind::Other);
    state.fail_writes.store(false, Ordering::SeqCst);

    disk.flush().unwrap();
    disk.seek(SeekFrom::Start(0)).unwrap();
    let mut bytes = [0; 3];
    disk.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, [7; 3]);
    let mut expected = initial_disk_bytes();
    expected[..3].fill(7);
    assert_eq!(read_all_sectors(&observer).as_slice(), expected);
}

// Test: Submit two-sector reads and writes at the signed byte-offset limit
//       with both 512-byte and 4096-byte logical sectors.
// Expected: The last representable request reaches backend validation;
//       advancing one sector rejects both directions before the backend.
#[test]
fn disk_range_validation_uses_logical_sector_width() {
    for (sector_size, shift) in [(512, 9), (4096, 12)] {
        let backend = Backend {
            sector_size,
            ..Backend::new()
        };
        let state = backend.state.clone();
        let disk = Disk::new(backend).unwrap();
        assert_eq!(disk.sector_shift(), shift);
        let len = 2 * sector_size as usize;
        let gm = GuestMemory::allocate(len);
        let read_buf = OwnedRequestBuffers::linear(0, len, true);
        let write_buf = OwnedRequestBuffers::linear(0, len, false);
        let last_start = (1_u64 << 63) / u64::from(sector_size) - 3;
        for sector in [last_start, last_start + 1, u64::MAX] {
            let r = block_on(disk.read_vectored(&read_buf.buffer(&gm), sector));
            let w = block_on(disk.write_vectored(&write_buf.buffer(&gm), sector, false));
            assert!(matches!(r, Err(DiskError::IllegalBlock)));
            assert!(matches!(w, Err(DiskError::IllegalBlock)));
        }
        assert_eq!(*state.reads.lock(), [last_start]);
        assert_eq!(*state.write_attempts.lock(), [(last_start, false)]);
        assert!(state.writes.lock().is_empty());
    }
}

// Test: Read and write through invalid guest addresses, then recover via a
//       cloned handle with valid guest buffers.
// Expected: MemoryAccess errors preserve memory and disk contents, and
//       subsequent transfers complete across handles.
#[test]
fn disk_guest_buffer_errors_preserve_data_and_allow_recovery() {
    let disk = Disk::new(Backend::new()).unwrap();
    let peer = disk.clone();
    let gm = GuestMemory::allocate(4096);
    gm.write_at(0, &[0xa5; 4096]).unwrap();
    let bad_r = OwnedRequestBuffers::linear(8192, 512, true);
    let bad_w = OwnedRequestBuffers::linear(8192, 512, false);
    assert!(matches!(
        block_on(disk.read_vectored(&bad_r.buffer(&gm), 1)),
        Err(DiskError::MemoryAccess(_))
    ));
    assert!(matches!(
        block_on(disk.write_vectored(&bad_w.buffer(&gm), 1, false)),
        Err(DiskError::MemoryAccess(_))
    ));
    assert_eq!(gm.read_plain::<[u8; 4096]>(0).unwrap(), [0xa5; 4096]);
    assert_eq!(read_all_sectors(&peer).as_slice(), initial_disk_bytes());

    let payload: Vec<u8> = (0..512).map(|i| (i % 251) as u8).collect();
    gm.write_at(512, &payload).unwrap();
    let src = OwnedRequestBuffers::linear(512, 512, false);
    block_on(peer.write_vectored(&src.buffer(&gm), 1, false)).unwrap();
    let mut expected = initial_disk_bytes();
    expected[512..1024].copy_from_slice(&payload);
    assert_eq!(read_all_sectors(&disk).as_slice(), expected);
}

// Test: Drop a disk handle while its clone is the sole remaining owner.
// Expected: The clone completes reads, and dropping the last handle frees the
//       backend and its resources.
#[test]
fn disk_clones_keep_backend_alive_until_the_last_handle_drops() {
    let backend = Backend::new();
    let lifetime = Arc::downgrade(&backend.state);
    let disk = Disk::new(backend).unwrap();
    let peer = disk.clone();
    drop(disk);
    assert!(lifetime.upgrade().is_some());
    let gm = GuestMemory::allocate(512);
    let buffers = OwnedRequestBuffers::linear(0, 512, true);
    block_on(peer.read_vectored(&buffers.buffer(&gm), 2)).unwrap();
    assert_eq!(gm.read_plain::<[u8; 512]>(0).unwrap(), [2; 512]);
    drop(peer);
    assert!(lifetime.upgrade().is_none());
}
