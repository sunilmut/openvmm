// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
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

// Test: Destroy a session with mappings, destroy it again, and initialize it for a second mount.
// Expected: Mappings are cleared, destroy is called once per initialized lifetime, and remount succeeds.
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

// Test: Deliver ordinary forget and a batch whose advertised count exceeds its complete records.
// Expected: Complete records reach the filesystem in order and neither operation sends a reply.
#[test]
fn forget_messages_preserve_complete_records_without_sending_replies() {
    let fs = LifecycleFs::default();
    let calls = fs.0.clone();
    let session = Session::new(fs);
    initialize(&session);
    calls.lock().clear();
    let mut capture = Capture::default();
    session.dispatch(
        request(FUSE_FORGET, fuse_forget_in { nlookup: 5 }.as_bytes()),
        &mut capture,
        None,
    );
    let records = [
        fuse_forget_one {
            nodeid: 71,
            nlookup: 2,
        }
        .as_bytes(),
        fuse_forget_one {
            nodeid: 73,
            nlookup: 3,
        }
        .as_bytes(),
    ]
    .concat();
    let batch = args(fuse_batch_forget_in { count: 3, dummy: 0 }, &records);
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

// Test: Interrupt open, opendir and create while delivering their replies.
// Expected: Each acquired handle is released once with its original flags and no duplicate reply.
#[test]
fn interrupted_handle_replies_release_the_corresponding_file_or_directory() {
    let fs = LifecycleFs::default();
    let calls = fs.0.clone();
    let session = Session::new(fs);
    initialize(&session);
    calls.lock().clear();
    for (opcode, payload, expected) in [
        (
            FUSE_OPEN,
            args(
                fuse_open_in {
                    flags: 2,
                    unused: 0,
                },
                b"",
            ),
            (FUSE_RELEASE, 42, 2),
        ),
        (
            FUSE_OPENDIR,
            args(
                fuse_open_in {
                    flags: 0x10000,
                    unused: 0,
                },
                b"",
            ),
            (FUSE_RELEASEDIR, 43, 0x10000),
        ),
        (
            FUSE_CREATE,
            args(
                fuse_create_in {
                    flags: 2,
                    ..FromZeros::new_zeroed()
                },
                b"entry\0",
            ),
            (FUSE_RELEASE, 44, 2),
        ),
    ] {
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

// Test: Fail an ordinary reply, an error reply, and an open reply for reasons other than interruption.
// Expected: Ordinary/error sends are not retried, failed opens are not released, and later requests still work.
#[test]
fn transport_errors_do_not_retry_requests_or_release_noninterrupted_handles() {
    let fs = LifecycleFs::default();
    let calls = fs.0.clone();
    let session = Session::new(fs);
    initialize(&session);
    calls.lock().clear();
    for kind in [io::ErrorKind::NotFound, io::ErrorKind::BrokenPipe] {
        for (opcode, payload) in [
            (FUSE_SYNCFS, args(fuse_syncfs_in::new_zeroed(), b"")),
            (FUSE_LOOKUP, b"entry\0".to_vec()),
        ] {
            let mut capture = Capture {
                error: Some(kind),
                ..Default::default()
            };
            session.dispatch(request(opcode, &payload), &mut capture, None);
            assert_eq!(capture.messages.len(), 1);
        }
    }
    let mut failed = Capture {
        error: Some(io::ErrorKind::BrokenPipe),
        ..Default::default()
    };
    session.dispatch(
        request(FUSE_OPEN, fuse_open_in::new_zeroed().as_bytes()),
        &mut failed,
        None,
    );
    assert!(calls.lock().is_empty());
    let mut capture = Capture::default();
    session.dispatch(
        request(FUSE_SYNCFS, fuse_syncfs_in::new_zeroed().as_bytes()),
        &mut capture,
        None,
    );
    assert!(capture.check(0).is_empty());
}

// Test: Request DAX setup and removal without a mapper.
// Expected: Both operations return ENOSYS without invoking a filesystem mapping callback.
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

// Test: Retry a higher-major INIT probe using the 16-byte legacy INIT format.
// Expected: Operations stay blocked until the retry; only its capabilities and
//       readahead are used, with one filesystem init/destroy callback pair.
#[test]
fn init_version_retry_accepts_legacy_payload_without_reusing_probe_capabilities() {
    let fs = LifecycleFs::default();
    let calls = fs.0.clone();
    let session = Session::new(fs);
    let probe = fuse_init_in {
        major: 8,
        max_readahead: 131072,
        flags: u32::MAX,
        flags2: u32::MAX,
        ..FromZeros::new_zeroed()
    };
    let mut capture = Capture::default();
    session.dispatch(request(FUSE_INIT, probe.as_bytes()), &mut capture, None);
    let version = fuse_init_out::read_from_bytes(capture.check(0)).unwrap();
    assert_eq!(
        (version.major, version.minor),
        (FUSE_KERNEL_VERSION, FUSE_KERNEL_MINOR_VERSION)
    );
    assert!(!session.is_initialized());
    session.dispatch(
        request(FUSE_SYNCFS, fuse_syncfs_in::new_zeroed().as_bytes()),
        &mut capture,
        None,
    );
    assert!(capture.check(lx::Error::EIO.value()).is_empty());
    assert!(calls.lock().is_empty());

    let retry = fuse_init_in {
        major: 7,
        minor: 27,
        max_readahead: 4096,
        ..FromZeros::new_zeroed()
    };
    session.dispatch(
        request(
            FUSE_INIT,
            &retry.as_bytes()[..FUSE_COMPAT_INIT_IN_SIZE as usize],
        ),
        &mut capture,
        None,
    );
    let negotiated = fuse_init_out::read_from_bytes(capture.check(0)).unwrap();
    assert_eq!(negotiated.max_readahead, 4096);
    assert_eq!((negotiated.flags, negotiated.flags2), (0, 0));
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

// Test: Remove a counted DAX batch, fail its second callback, or truncate its
//       second record, with full-width offsets and untargeted peer mappings.
// Expected: Only completed prefix ranges disappear, processing stops on error,
//       peers survive and the initialized session can serve the next request.
#[test]
fn mapping_batches_preserve_completed_prefix_and_untargeted_peers() {
    let first = (0x1_0000_1000, 4096);
    let second = (0x2_0000_3000, 8192);
    let peer = (0x3_0000_6000, 4096);
    let records = [first, second, peer]
        .into_iter()
        .flat_map(|(moffset, len)| fuse_removemapping_one { moffset, len }.as_bytes().to_vec())
        .collect::<Vec<_>>();
    for (count, bytes, fail_at, error, expected_calls, remaining) in [
        (
            1,
            records.as_slice(),
            None,
            0,
            vec![first],
            vec![second, peer],
        ),
        (
            3,
            records.as_slice(),
            Some(second.0),
            lx::Error::EACCES.value(),
            vec![first, second],
            vec![second, peer],
        ),
        (
            2,
            &records[..size_of::<fuse_removemapping_one>() + 7],
            None,
            lx::Error::EINVAL.value(),
            vec![first],
            vec![second, peer],
        ),
    ] {
        let mapper = RangeMapper {
            live: Mutex::new(vec![first, second, peer]),
            calls: Mutex::new(Vec::new()),
            fail_at,
        };
        let session = Session::new(MappingFs);
        initialize(&session);
        let mut capture = Capture::default();
        session.dispatch(
            request(
                FUSE_REMOVEMAPPING,
                &args(fuse_removemapping_in { count }, bytes),
            ),
            &mut capture,
            Some(&mapper),
        );
        assert!(capture.check(error).is_empty());
        assert_eq!(capture.messages.len(), 1);
        assert_eq!(*mapper.calls.lock(), expected_calls);
        assert_eq!(*mapper.live.lock(), remaining);
        assert!(session.is_initialized());
        session.dispatch(
            request(FUSE_SYNCFS, fuse_syncfs_in::new_zeroed().as_bytes()),
            &mut capture,
            Some(&mapper),
        );
        assert!(capture.check(0).is_empty());
        assert_eq!(capture.messages.len(), 2);
        assert_eq!(*mapper.live.lock(), remaining);
    }
}
