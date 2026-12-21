// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for FUSE session lifecycle, interrupts, and DAX mapping batches.

use super::*;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use test_with_tracing::test;

#[derive(Default)]
struct LifecycleFs(Arc<Mutex<Vec<(u32, u64, u64)>>>);

impl Fuse for LifecycleFs {
    fn init(&self, _: &mut SessionInfo) {
        self.0.lock().push((FUSE_INIT, 0, 0));
    }
    fn destroy(&self) {
        self.0.lock().push((FUSE_DESTROY, 0, 0));
    }
    fn forget(&self, node: u64, count: u64) {
        self.0.lock().push((FUSE_FORGET, node, count));
    }
    fn open(&self, _: &Request, _: u32) -> lx::Result<fuse_open_out> {
        Ok(fuse_open_out::new(42, 0))
    }
    fn open_dir(&self, _: &Request, _: u32) -> lx::Result<fuse_open_out> {
        Ok(fuse_open_out::new(43, 0))
    }
    fn create(&self, _: &Request, _: &LxStr, _: &fuse_create_in) -> lx::Result<CreateOut> {
        Ok(CreateOut {
            entry: fuse_entry_out::new_zeroed(),
            open: fuse_open_out::new(44, 0),
        })
    }
    fn release(&self, _: &Request, arg: &fuse_release_in) -> lx::Result<()> {
        assert_eq!((arg.release_flags, arg.lock_owner), (0, 0));
        self.0.lock().push((FUSE_RELEASE, arg.fh, arg.flags.into()));
        Ok(())
    }
    fn release_dir(&self, _: &Request, arg: &fuse_release_in) -> lx::Result<()> {
        assert_eq!((arg.release_flags, arg.lock_owner), (0, 0));
        self.0
            .lock()
            .push((FUSE_RELEASEDIR, arg.fh, arg.flags.into()));
        Ok(())
    }
    fn setup_mapping(
        &self,
        _: &Request,
        _: &dyn Mapper,
        _: &fuse_setupmapping_in,
    ) -> lx::Result<()> {
        panic!("DAX callback invoked without a mapper")
    }
    fn remove_mapping(&self, _: &Request, _: &dyn Mapper, _: u64, _: u64) -> lx::Result<()> {
        panic!("DAX callback invoked without a mapper")
    }
}

#[derive(Default)]
struct ClearMapper(AtomicUsize);
impl Mapper for ClearMapper {
    fn map(&self, _: u64, _: FileRef<'_>, _: u64, _: u64, _: bool) -> lx::Result<()> {
        panic!("unexpected map")
    }
    fn unmap(&self, _: u64, _: u64) -> lx::Result<()> {
        panic!("unexpected unmap")
    }
    fn clear(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn initialized_lifecycle_session() -> (Session, Arc<Mutex<Vec<(u32, u64, u64)>>>) {
    let fs = LifecycleFs::default();
    let calls = fs.0.clone();
    let session = Session::new(fs);
    initialize(&session);
    calls.lock().clear();
    (session, calls)
}

// Test: Destroy a session with mappings, destroy again, and remount cleanly.
// Expected: Mappings clear, destroy runs once per mount, and remount works.
#[test]
fn destroy_clears_mappings_and_allows_a_clean_remount() {
    let fs = LifecycleFs::default();
    let calls = fs.0.clone();
    let session = Session::new(fs);
    let mapper = ClearMapper::default();
    initialize(&session);
    let mut capture = Capture::default();
    session.dispatch(request(FUSE_DESTROY, b""), &mut capture, Some(&mapper));
    assert!(capture.check(0).is_empty());
    assert!(!session.is_initialized());
    assert_eq!(mapper.0.load(Ordering::SeqCst), 1);
    session.destroy();
    assert_eq!(
        calls.lock().as_slice(),
        &[(FUSE_INIT, 0, 0), (FUSE_DESTROY, 0, 0)]
    );
    initialize(&session);
    session.destroy();
    assert_eq!(
        calls.lock().as_slice(),
        &[
            (FUSE_INIT, 0, 0),
            (FUSE_DESTROY, 0, 0),
            (FUSE_INIT, 0, 0),
            (FUSE_DESTROY, 0, 0)
        ]
    );
}

fn forget_batch(entries: &[(u64, u64)], advertised_count: u32) -> Vec<u8> {
    let records: Vec<u8> = entries
        .iter()
        .flat_map(|&(nodeid, nlookup)| fuse_forget_one { nodeid, nlookup }.as_bytes().to_vec())
        .collect();
    args(
        fuse_batch_forget_in {
            count: advertised_count,
            dummy: 0,
        },
        &records,
    )
}

// Test: Deliver single forget and a batch whose count exceeds its records.
// Expected: Complete records reach the filesystem in order without replies.
#[test]
fn forget_messages_preserve_complete_records_without_sending_replies() {
    let (session, calls) = initialized_lifecycle_session();
    let mut capture = Capture::default();
    let single = fuse_forget_in { nlookup: 5 };
    session.dispatch(request(FUSE_FORGET, single.as_bytes()), &mut capture, None);
    let batch = forget_batch(&[(71, 2), (73, 3)], 3);
    session.dispatch(request(FUSE_BATCH_FORGET, &batch), &mut capture, None);
    assert!(capture.messages.is_empty());
    assert_eq!(
        calls.lock().as_slice(),
        &[
            (FUSE_FORGET, 27, 5),
            (FUSE_FORGET, 71, 2),
            (FUSE_FORGET, 73, 3)
        ]
    );
}

fn interrupt_cases() -> [(u32, Vec<u8>, (u32, u64, u64)); 3] {
    let open = args(
        fuse_open_in {
            flags: 2,
            unused: 0,
        },
        b"",
    );
    let opendir = args(
        fuse_open_in {
            flags: 0x10000,
            unused: 0,
        },
        b"",
    );
    let create = args(
        fuse_create_in {
            flags: 2,
            ..FromZeros::new_zeroed()
        },
        b"entry\0",
    );
    [
        (FUSE_OPEN, open, (FUSE_RELEASE, 42, 2)),
        (FUSE_OPENDIR, opendir, (FUSE_RELEASEDIR, 43, 0x10000)),
        (FUSE_CREATE, create, (FUSE_RELEASE, 44, 2)),
    ]
}

// Test: Interrupt open, opendir, and create while delivering their replies.
// Expected: Each handle is released once with its flags and no extra reply.
#[test]
fn interrupted_handle_replies_release_the_corresponding_file_or_directory() {
    let (session, calls) = initialized_lifecycle_session();
    for (opcode, payload, expected) in interrupt_cases() {
        let mut capture = Capture {
            error: Some(io::ErrorKind::NotFound),
            ..Default::default()
        };
        session.dispatch(request(opcode, &payload), &mut capture, None);
        assert_eq!(capture.messages.len(), 1);
        assert_eq!(calls.lock().pop(), Some(expected));
        assert!(calls.lock().is_empty());
    }
}

fn dispatch_with_send_error(
    session: &Session,
    opcode: u32,
    payload: &[u8],
    kind: io::ErrorKind,
) -> usize {
    let mut capture = Capture {
        error: Some(kind),
        ..Default::default()
    };
    session.dispatch(request(opcode, payload), &mut capture, None);
    capture.messages.len()
}

// Test: Fail ordinary, error, and open replies for non-interruption errors.
// Expected: Sends are not retried, opens stay unreleased, next op succeeds.
#[test]
fn transport_errors_do_not_retry_requests_or_release_noninterrupted_handles() {
    let (session, calls) = initialized_lifecycle_session();
    let syncfs = fuse_syncfs_in::new_zeroed();
    for kind in [io::ErrorKind::NotFound, io::ErrorKind::BrokenPipe] {
        assert_eq!(
            dispatch_with_send_error(&session, FUSE_SYNCFS, syncfs.as_bytes(), kind),
            1
        );
        assert_eq!(
            dispatch_with_send_error(&session, FUSE_LOOKUP, b"entry\0", kind),
            1
        );
    }
    let open = fuse_open_in::new_zeroed();
    dispatch_with_send_error(
        &session,
        FUSE_OPEN,
        open.as_bytes(),
        io::ErrorKind::BrokenPipe,
    );
    assert!(calls.lock().is_empty());
    let mut capture = Capture::default();
    session.dispatch(request(FUSE_SYNCFS, syncfs.as_bytes()), &mut capture, None);
    assert!(capture.check(0).is_empty());
}

// Test: Request DAX setup and removal without a mapper.
// Expected: Both operations return ENOSYS without invoking a DAX callback.
#[test]
fn dax_operations_require_a_mapper() {
    let session = Session::new(LifecycleFs::default());
    initialize(&session);
    for (opcode, payload) in operations()
        .into_iter()
        .filter(|(opcode, _)| [FUSE_SETUPMAPPING, FUSE_REMOVEMAPPING].contains(opcode))
    {
        let mut capture = Capture::default();
        session.dispatch(request(opcode, &payload), &mut capture, None);
        assert!(capture.check(lx::Error::ENOSYS.value()).is_empty());
    }
}

fn dispatch_init(session: &Session, bytes: &[u8]) -> fuse_init_out {
    let mut capture = Capture::default();
    session.dispatch(request(FUSE_INIT, bytes), &mut capture, None);
    fuse_init_out::read_from_bytes(capture.check(0)).unwrap()
}

fn high_major_probe() -> fuse_init_in {
    fuse_init_in {
        major: 8,
        max_readahead: 131072,
        flags: u32::MAX,
        flags2: u32::MAX,
        ..FromZeros::new_zeroed()
    }
}

fn legacy_retry_bytes() -> Vec<u8> {
    let retry = fuse_init_in {
        major: 7,
        minor: 27,
        max_readahead: 4096,
        ..FromZeros::new_zeroed()
    };
    retry.as_bytes()[..FUSE_COMPAT_INIT_IN_SIZE as usize].to_vec()
}

// Test: Retry a higher-major INIT probe using the 16-byte legacy INIT format.
// Expected: Ops stay blocked until retry; only retry capabilities apply.
#[test]
fn init_version_retry_accepts_legacy_payload_without_reusing_probe_capabilities() {
    let fs = LifecycleFs::default();
    let calls = fs.0.clone();
    let session = Session::new(fs);
    let ver = dispatch_init(&session, high_major_probe().as_bytes());
    assert_eq!(
        (ver.major, ver.minor),
        (FUSE_KERNEL_VERSION, FUSE_KERNEL_MINOR_VERSION)
    );
    assert!(!session.is_initialized());
    let syncfs = fuse_syncfs_in::new_zeroed();
    dispatch_expect(
        &session,
        request(FUSE_SYNCFS, syncfs.as_bytes()),
        lx::Error::EIO.value(),
    );
    assert!(calls.lock().is_empty());
    let out = dispatch_init(&session, &legacy_retry_bytes());
    assert_eq!((out.max_readahead, out.flags, out.flags2), (4096, 0, 0));
    assert!(session.is_initialized());
    session.destroy();
    assert_eq!(
        calls.lock().as_slice(),
        &[(FUSE_INIT, 0, 0), (FUSE_DESTROY, 0, 0)]
    );
}

struct MappingFs;
impl Fuse for MappingFs {
    fn remove_mapping(
        &self,
        request: &Request,
        mapper: &dyn Mapper,
        offset: u64,
        len: u64,
    ) -> lx::Result<()> {
        assert_eq!(
            (request.opcode(), request.node_id()),
            (FUSE_REMOVEMAPPING, 27)
        );
        mapper.unmap(offset, len)
    }
}

struct RangeMapper {
    live: Mutex<Vec<(u64, u64)>>,
    calls: Mutex<Vec<(u64, u64)>>,
    fail_at: Option<u64>,
}

impl Mapper for RangeMapper {
    fn map(&self, _: u64, _: FileRef<'_>, _: u64, _: u64, _: bool) -> lx::Result<()> {
        panic!("this protocol fixture must not map host files")
    }
    fn unmap(&self, offset: u64, len: u64) -> lx::Result<()> {
        self.calls.lock().push((offset, len));
        if self.fail_at == Some(offset) {
            return Err(lx::Error::EACCES);
        }
        let mut live = self.live.lock();
        let index = live
            .iter()
            .position(|&range| range == (offset, len))
            .unwrap();
        live.remove(index);
        Ok(())
    }
    fn clear(&self) {
        panic!("batch removal must not clear untargeted mappings")
    }
}

fn run_mapping_batch_case(
    initial: &[(u64, u64)],
    count: u32,
    bytes: &[u8],
    fail_at: Option<u64>,
    error: i32,
    expected_calls: &[(u64, u64)],
    remaining: &[(u64, u64)],
) {
    let mapper = RangeMapper {
        live: Mutex::new(initial.to_vec()),
        calls: Mutex::new(Vec::new()),
        fail_at,
    };
    let session = Session::new(MappingFs);
    initialize(&session);
    let mut capture = Capture::default();
    let payload = args(fuse_removemapping_in { count }, bytes);
    session.dispatch(
        request(FUSE_REMOVEMAPPING, &payload),
        &mut capture,
        Some(&mapper),
    );
    assert!(capture.check(error).is_empty());
    assert_eq!(capture.messages.len(), 1);
    assert_eq!(mapper.calls.lock().as_slice(), expected_calls);
    assert_eq!(mapper.live.lock().as_slice(), remaining);
    assert!(session.is_initialized());
    let syncfs = fuse_syncfs_in::new_zeroed();
    session.dispatch(
        request(FUSE_SYNCFS, syncfs.as_bytes()),
        &mut capture,
        Some(&mapper),
    );
    assert!(capture.check(0).is_empty());
    assert_eq!(capture.messages.len(), 2);
    assert_eq!(mapper.live.lock().as_slice(), remaining);
}

// Test: Remove a DAX batch, fail a callback, or truncate a trailing record.
// Expected: Completed prefix is removed, error stops batch, peers survive.
#[test]
fn mapping_batches_preserve_completed_prefix_and_untargeted_peers() {
    let first = (0x1_0000_1000, 4096);
    let second = (0x2_0000_3000, 8192);
    let peer = (0x3_0000_6000, 4096);
    let initial = [first, second, peer];
    let records: Vec<u8> = initial
        .into_iter()
        .flat_map(|(moffset, len)| fuse_removemapping_one { moffset, len }.as_bytes().to_vec())
        .collect();
    let trunc = &records[..size_of::<fuse_removemapping_one>() + 7];
    let rest = [second, peer];
    run_mapping_batch_case(&initial, 1, &records, None, 0, &[first], &rest);
    let eacces = lx::Error::EACCES.value();
    run_mapping_batch_case(
        &initial,
        3,
        &records,
        Some(second.0),
        eacces,
        &[first, second],
        &rest,
    );
    let einval = lx::Error::EINVAL.value();
    run_mapping_batch_case(&initial, 2, trunc, None, einval, &[first], &rest);
}
