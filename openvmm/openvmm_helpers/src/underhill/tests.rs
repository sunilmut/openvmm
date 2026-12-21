// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for Underhill save/restore orchestration and error recovery.

use super::*;
use get_resources::ged::SaveRestoreError;
use get_resources::ged::Vtl0StartError;
use std::future::Future;
use std::io::Read;
use std::pin::Pin;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use test_with_tracing::test;

fn poll_once<F: Future>(fut: Pin<&mut F>) -> Option<F::Output> {
    let mut cx = Context::from_waker(Waker::noop());
    match fut.poll(&mut cx) {
        Poll::Ready(val) => Some(val),
        Poll::Pending => None,
    }
}

fn check_save_with_flags(nvme_keepalive: bool, mana_keepalive: bool) {
    let (vm_send, mut vm_recv) = mesh::channel();
    let (ged_send, mut ged_recv) = mesh::channel();
    let image = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(image.path(), b"new IGVM image").unwrap();
    let flags = GuestServicingFlags {
        nvme_keepalive,
        mana_keepalive,
    };
    let file = std::fs::File::open(image.path()).unwrap();
    let mut save = std::pin::pin!(save_underhill(&vm_send, &ged_send, flags, file));
    assert!(poll_once(save.as_mut()).is_none());
    assert!(matches!(
        ged_recv.try_recv(),
        Err(mesh::TryRecvError::Empty)
    ));
    let VmRpc::StartReloadIgvm(rpc) = vm_recv.try_recv().unwrap() else {
        panic!("expected image staging");
    };
    rpc.handle_sync(|mut file| {
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"new IGVM image");
        Ok(())
    });
    assert!(poll_once(save.as_mut()).is_none());
    let GuestEmulationRequest::SaveGuestVtl2State(rpc) = ged_recv.try_recv().unwrap() else {
        panic!("expected guest save request");
    };
    rpc.handle_sync(|got| {
        assert_eq!(
            (got.nvme_keepalive, got.mana_keepalive),
            (nvme_keepalive, mana_keepalive)
        );
        Ok(())
    });
    poll_once(save.as_mut()).unwrap().unwrap();
    assert!(matches!(vm_recv.try_recv(), Err(mesh::TryRecvError::Empty)));
}

fn check_save_failure_cleanup(cleanup_succeeds: bool) {
    let (vm_send, mut vm_recv) = mesh::channel();
    let (ged_send, mut ged_recv) = mesh::channel();
    let flags = GuestServicingFlags {
        nvme_keepalive: true,
        mana_keepalive: true,
    };
    let file = tempfile::tempfile().unwrap();
    let mut save = std::pin::pin!(save_underhill(&vm_send, &ged_send, flags, file));
    assert!(poll_once(save.as_mut()).is_none());
    let VmRpc::StartReloadIgvm(rpc) = vm_recv.try_recv().unwrap() else {
        panic!("expected image staging");
    };
    rpc.complete(Ok(()));
    assert!(poll_once(save.as_mut()).is_none());
    let GuestEmulationRequest::SaveGuestVtl2State(rpc) = ged_recv.try_recv().unwrap() else {
        panic!("expected guest save request");
    };
    rpc.complete(Err(SaveRestoreError::GuestError));
    assert!(poll_once(save.as_mut()).is_none());
    let VmRpc::CompleteReloadIgvm(rpc) = vm_recv.try_recv().unwrap() else {
        panic!("expected staged-image cancellation");
    };
    assert!(!rpc.input());
    if cleanup_succeeds {
        rpc.complete(Ok(()));
    } else {
        rpc.fail(std::io::Error::other("cleanup rejected"));
    }
    let error = poll_once(save.as_mut()).unwrap().unwrap_err();
    assert_eq!(error.to_string(), "failed to save VTL2 state");
    assert!(format!("{error:#}").contains("guest error"));
    assert!(!format!("{error:#}").contains("cleanup rejected"));
    assert!(matches!(
        ged_recv.try_recv(),
        Err(mesh::TryRecvError::Empty)
    ));
    assert!(matches!(vm_recv.try_recv(), Err(mesh::TryRecvError::Empty)));
}

// Test: Save Underhill with each servicing-flag combination and image file.
// Expected: Worker gets the image before GET receives unchanged flags.
#[test]
fn save_stages_image_before_requesting_guest_state() {
    for (nvme, mana) in [(false, false), (true, false), (false, true), (true, true)] {
        check_save_with_flags(nvme, mana);
    }
}

// Test: Reject the image while staging a new Underhill version.
// Expected: Staging error reaches caller with no guest-save or reload call.
#[test]
fn staging_failure_does_not_save_or_reload() {
    let (vm_send, mut vm_recv) = mesh::channel();
    let (ged_send, mut ged_recv) = mesh::channel();
    let flags = GuestServicingFlags {
        nvme_keepalive: false,
        mana_keepalive: false,
    };
    let file = tempfile::tempfile().unwrap();
    let mut save = std::pin::pin!(save_underhill(&vm_send, &ged_send, flags, file));
    assert!(poll_once(save.as_mut()).is_none());
    let VmRpc::StartReloadIgvm(rpc) = vm_recv.try_recv().unwrap() else {
        panic!("expected image staging");
    };
    rpc.fail(std::io::Error::other("staging rejected"));
    let error = poll_once(save.as_mut()).unwrap().unwrap_err();
    assert_eq!(error.to_string(), "failed to stage new IGVM file");
    assert!(format!("{error:#}").contains("staging rejected"));
    assert!(matches!(
        ged_recv.try_recv(),
        Err(mesh::TryRecvError::Empty)
    ));
    assert!(matches!(vm_recv.try_recv(), Err(mesh::TryRecvError::Empty)));
}

// Test: Fail guest-state saving and accept or reject staged-image cleanup.
// Expected: Cleanup requests cancellation and never masks the save error.
#[test]
fn save_failure_cancels_staged_image_and_preserves_guest_error() {
    for cleanup_succeeds in [false, true] {
        check_save_failure_cleanup(cleanup_succeeds);
    }
}

// Test: Restore Underhill and delay each worker/guest acknowledgement.
// Expected: Reload commits before GET waits, and success waits for VTL0 start.
#[test]
fn restore_commits_reload_before_waiting_for_vtl0() {
    let (vm_send, mut vm_recv) = mesh::channel();
    let (ged_send, mut ged_recv) = mesh::channel();
    let mut restore = std::pin::pin!(restore_underhill(&vm_send, &ged_send));
    assert!(poll_once(restore.as_mut()).is_none());
    assert!(matches!(
        ged_recv.try_recv(),
        Err(mesh::TryRecvError::Empty)
    ));
    let VmRpc::CompleteReloadIgvm(rpc) = vm_recv.try_recv().unwrap() else {
        panic!("expected reload commit");
    };
    assert!(*rpc.input());
    rpc.complete(Ok(()));
    assert!(poll_once(restore.as_mut()).is_none());
    let GuestEmulationRequest::WaitForVtl0Start(rpc) = ged_recv.try_recv().unwrap() else {
        panic!("expected VTL0 start wait");
    };
    rpc.complete(Ok(()));
    poll_once(restore.as_mut()).unwrap().unwrap();
    assert!(matches!(vm_recv.try_recv(), Err(mesh::TryRecvError::Empty)));
    assert!(matches!(
        ged_recv.try_recv(),
        Err(mesh::TryRecvError::Empty)
    ));
}

// Test: Reject a reload commit during Underhill restore.
// Expected: Contextual worker error is returned without waiting for VTL0.
#[test]
fn reload_failure_does_not_wait_for_vtl0() {
    let (vm_send, mut vm_recv) = mesh::channel();
    let (ged_send, mut ged_recv) = mesh::channel();
    let mut restore = std::pin::pin!(restore_underhill(&vm_send, &ged_send));
    assert!(poll_once(restore.as_mut()).is_none());
    let VmRpc::CompleteReloadIgvm(rpc) = vm_recv.try_recv().unwrap() else {
        panic!("expected reload commit");
    };
    rpc.fail(std::io::Error::other("reload rejected"));
    let error = poll_once(restore.as_mut()).unwrap().unwrap_err();
    assert_eq!(error.to_string(), "failed to reload VTL2 firmware");
    assert!(format!("{error:#}").contains("reload rejected"));
    assert!(matches!(
        ged_recv.try_recv(),
        Err(mesh::TryRecvError::Empty)
    ));
}

// Test: Reload successfully but fail while the guest starts VTL0.
// Expected: Start failure and its guest-provided reason reach the caller.
#[test]
fn vtl0_start_failure_retains_guest_reason() {
    let (vm_send, mut vm_recv) = mesh::channel();
    let (ged_send, mut ged_recv) = mesh::channel();
    let mut restore = std::pin::pin!(restore_underhill(&vm_send, &ged_send));
    assert!(poll_once(restore.as_mut()).is_none());
    let VmRpc::CompleteReloadIgvm(rpc) = vm_recv.try_recv().unwrap() else {
        panic!("expected reload commit");
    };
    rpc.complete(Ok(()));
    assert!(poll_once(restore.as_mut()).is_none());
    let GuestEmulationRequest::WaitForVtl0Start(rpc) = ged_recv.try_recv().unwrap() else {
        panic!("expected VTL0 start wait");
    };
    rpc.complete(Err(Vtl0StartError("guest startup rejected".into())));
    let error = poll_once(restore.as_mut()).unwrap().unwrap_err();
    assert_eq!(error.to_string(), "vtl0 start failed");
    assert!(format!("{error:#}").contains("guest startup rejected"));
    assert!(matches!(vm_recv.try_recv(), Err(mesh::TryRecvError::Empty)));
}
