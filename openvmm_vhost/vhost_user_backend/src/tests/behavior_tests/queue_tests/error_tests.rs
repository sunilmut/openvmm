// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Malformed memory tables, failed restarts, and invalid queue index tests.

use super::*;
use test_with_tracing::test;

async fn send_rejected_tables(frontend: &VhostUserSocket) {
    for payload in [
        [((VHOST_USER_MAX_FDS + 1) as u32).to_le_bytes(), [0; 4]].concat(),
        [1u32.to_le_bytes(), [0; 4]].concat(),
        mem_table_payload(0, 16384, 0x10000000),
    ] {
        assert_eq!(
            exchange(
                frontend,
                VhostUserRequestCode::SET_MEM_TABLE,
                &payload,
                true
            )
            .await,
            1u64.to_le_bytes()
        );
    }
    let replacement: std::fs::File = make_memfd(16384).into();
    replacement
        .write_all_at(&0xaabbccddu32.to_le_bytes(), 0x3000)
        .unwrap();
    let mut payload = mem_table_payload(0, 16384, 0x10000000);
    payload[..4].copy_from_slice(&2u32.to_le_bytes());
    payload.extend_from_slice(
        VhostUserMemoryRegion {
            guest_phys_addr: 16384,
            memory_size: 4096,
            userspace_addr: 0x10004000,
            mmap_offset: 0,
        }
        .as_bytes(),
    );
    let ro_file = tempfile::NamedTempFile::new().unwrap();
    ro_file.as_file().set_len(4096).unwrap();
    let read_only = std::fs::File::open(ro_file.path()).unwrap();
    assert_eq!(
        exchange_fds(
            frontend,
            VhostUserRequestCode::SET_MEM_TABLE,
            &payload,
            true,
            &[replacement.into(), read_only.into()],
        )
        .await,
        1u64.to_le_bytes()
    );
}

async fn run_rejected_table_and_retry_client(frontend: &VhostUserSocket, calls: &Mutex<Calls>) {
    enable_ack(frontend).await;
    set_features_ack(frontend, VirtioDeviceFeatures::new()).await;
    install_memory(frontend, 0x11223344).await;
    setup_and_enable_queue(frontend).await;
    set_vring_enable_ack(frontend, 0, 1).await;
    send_rejected_tables(frontend).await;
    assert!(
        calls.lock().active && calls.lock().starts.len() == 1 && calls.lock().stopped.is_empty()
    );
    set_vring_enable_ack(frontend, 0, 0).await;
    set_vring_enable_ack(frontend, 0, 1).await;
    assert_eq!(calls.lock().starts[1].marker, 0x11223344);
    calls.lock().fail_next_start = true;
    install_memory(frontend, 0x55667788).await;
    assert!(!calls.lock().active && calls.lock().starts.len() == 3);
    set_vring_enable_ack(frontend, 0, 1).await;
    assert!(calls.lock().active && calls.lock().starts.len() == 4);
    let query = VhostUserVringState { index: 0, num: 0 };
    let expected = VhostUserVringState {
        index: 0,
        num: 0x8023,
    };
    assert_eq!(
        exchange(
            frontend,
            VhostUserRequestCode::GET_VRING_BASE,
            query.as_bytes(),
            false
        )
        .await,
        expected.as_bytes()
    );
}

// Test: Reject bad memory tables and partial mmap, then fail and retry swap.
// Expected: Bad tables keep live backing intact; retry exposes new backing.
#[async_test]
async fn rejected_tables_and_failed_restart_preserve_recoverable_queue_state(
    driver: DefaultDriver,
) {
    let calls = Arc::new(Mutex::new(Calls::default()));
    let (front, back) = socket_pair();
    let frontend = VhostUserSocket::new(PolledSocket::new(&driver, front).unwrap());
    let backend = VhostUserSocket::new(PolledSocket::new(&driver, back).unwrap());
    let server =
        VhostUserDeviceServer::new(Box::new(Device(calls.clone())), VirtioDeviceControl::new())
            .unwrap();
    let client = async {
        run_rejected_table_and_retry_client(&frontend, &calls).await;
        drop(frontend);
    };
    let (result, ()) = futures::join!(server.serve_connection(&driver, backend), client);
    result.unwrap();
    let calls = calls.lock();
    assert_eq!(calls.resets, 1);
    assert_eq!(calls.stopped, [0, 0, 0]);
    let markers: Vec<_> = calls.starts.iter().map(|s| s.marker).collect();
    assert_eq!(markers, [0x11223344, 0x11223344, 0x55667788, 0x55667788]);
    assert_eq!(calls.starts[2].cursors, (0x8023, 0x8045));
    assert_eq!(calls.starts[3].cursors, (0, 0));
}

async fn send_out_of_range_queue_setup(frontend: &VhostUserSocket) {
    let invalid = VhostUserMsgHeader {
        request: VhostUserRequestCode::GET_FEATURES.0,
        flags: 2,
        size: 0,
    };
    frontend
        .send_message(&invalid, &[], &[] as &[OwnedFd])
        .await
        .unwrap();
    assert_eq!(
        exchange(frontend, VhostUserRequestCode::GET_QUEUE_NUM, &[], false).await,
        2u64.to_le_bytes()
    );
    let state = VhostUserVringState { index: 2, num: 1 };
    for code in [
        VhostUserRequestCode::SET_VRING_NUM,
        VhostUserRequestCode::SET_VRING_BASE,
        VhostUserRequestCode::SET_VRING_ENABLE,
    ] {
        assert_eq!(
            exchange(frontend, code, state.as_bytes(), true).await,
            0u64.to_le_bytes()
        );
    }
    let addr = VhostUserVringAddr {
        index: 2,
        flags: 0,
        desc_user_addr: 0,
        avail_user_addr: 0,
        used_user_addr: 0,
        log_guest_addr: 0,
    };
    assert_eq!(
        exchange(
            frontend,
            VhostUserRequestCode::SET_VRING_ADDR,
            addr.as_bytes(),
            true
        )
        .await,
        0u64.to_le_bytes()
    );
    let query = VhostUserVringState { index: 2, num: 0 };
    assert_eq!(
        exchange(
            frontend,
            VhostUserRequestCode::GET_VRING_BASE,
            query.as_bytes(),
            false
        )
        .await,
        query.as_bytes()
    );
}

// Test: Send an invalid protocol version and out-of-range queue indices.
// Expected: Bad version drops silently, bad indices start nothing, peer lives.
#[async_test]
async fn invalid_version_and_queue_indices_do_not_poison_connection(driver: DefaultDriver) {
    let calls = Arc::new(Mutex::new(Calls::default()));
    let (front, back) = socket_pair();
    let frontend = VhostUserSocket::new(PolledSocket::new(&driver, front).unwrap());
    let backend = VhostUserSocket::new(PolledSocket::new(&driver, back).unwrap());
    let server =
        VhostUserDeviceServer::new(Box::new(Device(calls.clone())), VirtioDeviceControl::new())
            .unwrap();
    let client = async {
        enable_ack(&frontend).await;
        send_out_of_range_queue_setup(&frontend).await;
        assert!(calls.lock().starts.is_empty());
        drop(frontend);
    };
    let (result, ()) = futures::join!(server.serve_connection(&driver, backend), client);
    result.unwrap();
    assert_eq!(calls.lock().resets, 1);
}
