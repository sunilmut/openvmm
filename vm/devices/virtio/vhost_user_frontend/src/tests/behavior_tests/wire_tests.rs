// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Scripted vhost-user wire protocol, config error, and FD ownership tests.

use super::*;
use pal_async::wait::PolledWait;
use std::os::unix::fs::FileExt;
use test_with_tracing::test;
use virtio::transport::DeviceControlRequest;
use virtio::transport::RemoteDeviceControl;

async fn reply(socket: &VhostUserSocket, code: VhostUserRequestCode, payload: &[u8]) {
    socket
        .send_message(
            &VhostUserMsgHeader {
                request: code.0,
                flags: VHOST_USER_FLAG_VERSION | VHOST_USER_FLAG_REPLY,
                size: payload.len() as u32,
            },
            payload,
            &[] as &[OwnedFd],
        )
        .await
        .unwrap();
}

async fn serve_config_probe(socket: &VhostUserSocket, receiver: &mut ScmReceiver, initial: &[u8]) {
    let mut lower = 0usize;
    let mut upper = MAX_BACKEND_CONFIG;
    let mut probe = upper;
    while probe > lower {
        let (header, payload, fds) = socket.recv_message(receiver).await.unwrap();
        assert_eq!(header.request, VhostUserRequestCode::GET_CONFIG.0);
        assert!(fds.is_empty());
        let (req, _) = VhostUserConfigHeader::read_from_prefix(&payload).unwrap();
        assert_eq!(req.offset, 0);
        assert_eq!(req.size as usize, probe);
        if probe <= initial.len() {
            let mut resp = req.as_bytes().to_vec();
            resp.extend_from_slice(&initial[..probe]);
            reply(socket, VhostUserRequestCode::GET_CONFIG, &resp).await;
            lower = probe;
        } else {
            reply(socket, VhostUserRequestCode::GET_CONFIG, &[]).await;
            upper = probe - 1;
        }
        probe = lower + (upper - lower).div_ceil(2);
    }
}

async fn scripted<F, Fut>(
    driver: &DefaultDriver,
    initial_config: Vec<u8>,
    config_patches: Vec<(u16, Vec<u8>)>,
    handler: F,
) -> (VhostUserFrontend, RemoteDeviceControl, Task<()>)
where
    F: FnOnce(VhostUserSocket) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (client, server) = socket_pair();
    let socket = VhostUserSocket::new(PolledSocket::new(driver, server).unwrap());
    let server = driver.spawn("scripted-config-peer", async move {
        let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
        let proto = VhostUserProtocolFeatures::new()
            .with_config(true)
            .with_reply_ack(true);
        for (code, response) in [
            (
                VhostUserRequestCode::GET_FEATURES,
                Some(
                    VirtioDeviceFeatures::new()
                        .with_vhost_user_protocol_features(true)
                        .with_ring_packed(true)
                        .into_bits(),
                ),
            ),
            (
                VhostUserRequestCode::GET_PROTOCOL_FEATURES,
                Some(proto.into_bits()),
            ),
            (VhostUserRequestCode::SET_PROTOCOL_FEATURES, None),
            (VhostUserRequestCode::SET_OWNER, None),
        ] {
            let (header, payload, fds) = socket.recv_message(&mut receiver).await.unwrap();
            assert_eq!(header.request, code.0);
            assert_eq!(header.flags, VHOST_USER_FLAG_VERSION);
            let expected = if code == VhostUserRequestCode::SET_PROTOCOL_FEATURES {
                proto.into_bits().to_le_bytes().to_vec()
            } else {
                Vec::new()
            };
            assert_eq!(header.size as usize, expected.len());
            assert_eq!(payload, expected);
            assert!(fds.is_empty());
            if let Some(value) = response {
                reply(&socket, code, VhostUserU64Msg { value }.as_bytes()).await;
            }
        }
        serve_config_probe(&socket, &mut receiver, &initial_config).await;
        handler(socket).await;
    });
    let socket = VhostUserSocket::new(PolledSocket::new(driver, client).unwrap());
    let vm_driver = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())).simple();
    let control = VirtioDeviceControl::new();
    let transport = RemoteDeviceControl::new(control.clone());
    let frontend = VhostUserFrontend::from_socket(
        vm_driver,
        socket,
        VhostUserConfig {
            device_id: VirtioDeviceType::BLK,
            use_backend_config: true,
            queue_sizes: vec![16],
            config_patches,
        },
        &control,
    )
    .await
    .unwrap();
    (frontend, transport, server)
}

async fn serve_bad_then_good_config_reads(socket: VhostUserSocket) {
    let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
    for index in 0..5 {
        let (header, payload, fds) = socket.recv_message(&mut receiver).await.unwrap();
        assert_eq!(header.request, VhostUserRequestCode::GET_CONFIG.0);
        assert_eq!(header.flags, VHOST_USER_FLAG_VERSION);
        assert!(fds.is_empty());
        let request = VhostUserConfigHeader {
            offset: 0,
            size: 8,
            flags: 0,
        };
        assert_eq!(payload, [request.as_bytes(), &[0; 8]].concat());
        let mut resp = request.as_bytes().to_vec();
        match index {
            0 => resp.clear(),
            1 => {}
            2 => resp.extend_from_slice(&[0x91; 7]),
            _ => resp.extend_from_slice(&[0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44]),
        }
        let code = if index == 3 {
            VhostUserRequestCode::GET_FEATURES
        } else {
            VhostUserRequestCode::GET_CONFIG
        };
        reply(&socket, code, &resp).await;
    }
}

// Test: Return empty, header-only, short, wrong-code, then valid replies.
// Expected: Failures keep the last complete image and request reset; a later
//       valid reply updates the image cleanly.
#[async_test]
async fn config_read_failures_retain_last_image_and_valid_reads_recover(driver: DefaultDriver) {
    let initial = vec![0xaa, 0xbb, 0xcc, 0xdd, 0x55, 0x66, 0x77, 0x88];
    let (mut frontend, transport, server) =
        scripted(&driver, initial, vec![], serve_bad_then_good_config_reads).await;
    for _ in 0..4 {
        assert_eq!(read_u32(&mut frontend, 4).await, 0x88776655);
    }
    assert!(matches!(
        std::future::poll_fn(|cx| transport.poll_request(cx)).await,
        DeviceControlRequest::NeedsReset
    ));
    assert_eq!(read_u32(&mut frontend, 4).await, 0x44332211);
    drop(frontend);
    server.await;
}

async fn serve_write_acks_then_read(socket: VhostUserSocket) {
    let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
    for index in 0..3 {
        let (header, payload, fds) = socket.recv_message(&mut receiver).await.unwrap();
        assert_eq!(header.request, VhostUserRequestCode::SET_CONFIG.0);
        assert_eq!(
            header.flags,
            VHOST_USER_FLAG_VERSION | VHOST_USER_FLAG_NEED_REPLY
        );
        assert!(fds.is_empty());
        let config = VhostUserConfigHeader {
            offset: 4,
            size: 4,
            flags: 0,
        };
        assert_eq!(
            payload,
            [config.as_bytes(), &0x91827364u32.to_le_bytes()].concat()
        );
        let ack = VhostUserU64Msg {
            value: u64::from(index == 1),
        };
        let bytes = if index == 0 {
            &[0; 7][..]
        } else {
            ack.as_bytes()
        };
        reply(&socket, VhostUserRequestCode::SET_CONFIG, bytes).await;
    }
    let (header, _, _) = socket.recv_message(&mut receiver).await.unwrap();
    assert_eq!(header.request, VhostUserRequestCode::GET_CONFIG.0);
    let config = VhostUserConfigHeader {
        offset: 0,
        size: 8,
        flags: 0,
    };
    reply(
        &socket,
        VhostUserRequestCode::GET_CONFIG,
        &[config.as_bytes(), &[0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44]].concat(),
    )
    .await;
}

// Test: Return truncated, error, and success write ACKs, then a config read.
// Expected: Writes carry NEED_REPLY and exact little-endian bytes; failures
//       request reset without desynchronizing the following read.
#[async_test]
async fn config_write_ack_failures_preserve_wire_order_and_recover(driver: DefaultDriver) {
    let initial = vec![0; 8];
    let (mut frontend, transport, server) =
        scripted(&driver, initial, vec![], serve_write_acks_then_read).await;
    for _ in 0..3 {
        frontend.write_registers_u32(4, 0x91827364).await;
    }
    assert!(matches!(
        std::future::poll_fn(|cx| transport.poll_request(cx)).await,
        DeviceControlRequest::NeedsReset
    ));
    assert_eq!(read_u32(&mut frontend, 4).await, 0x44332211);
    drop(frontend);
    server.await;
}

// Test: Overlay a cross-DWORD patch across a failed then valid config reply.
// Expected: Frontend-owned patched bytes stay intact across both failure and
//       recovery while unpatched bytes reflect the latest valid image.
#[async_test]
async fn config_patches_survive_backend_read_failure_and_recovery(driver: DefaultDriver) {
    let initial = vec![0; 8];
    let patches = vec![(3, vec![0xaa, 0xbb, 0xcc, 0xdd])];
    let (mut frontend, _, server) = scripted(&driver, initial, patches, |socket| async move {
        let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
        for fail in [true, false] {
            let (header, payload, fds) = socket.recv_message(&mut receiver).await.unwrap();
            assert_eq!(header.request, VhostUserRequestCode::GET_CONFIG.0);
            assert!(fds.is_empty());
            let cfg = VhostUserConfigHeader {
                offset: 0,
                size: 8,
                flags: 0,
            };
            assert_eq!(payload, [cfg.as_bytes(), &[0; 8]].concat());
            let resp = if fail {
                Vec::new()
            } else {
                [cfg.as_bytes(), &[0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44]].concat()
            };
            reply(&socket, VhostUserRequestCode::GET_CONFIG, &resp).await;
        }
    })
    .await;
    assert_eq!(read_u32(&mut frontend, 4).await, 0x00ddccbb);
    assert_eq!(read_u32(&mut frontend, 4).await, 0x44ddccbb);
    drop(frontend);
    server.await;
}

fn build_queue_requests(packed: bool, cycle: usize) -> Vec<(VhostUserRequestCode, Vec<u8>)> {
    let base = if packed { 0x0017_8025u32 } else { 0x8025 };
    let features = VirtioDeviceFeatures::new()
        .with_ring_packed(packed)
        .with_vhost_user_protocol_features(true)
        .into_bits();
    let mut mem_payload = [1u32.to_le_bytes(), 0u32.to_le_bytes()].concat();
    for v in [0u64, 65536, 0x0010_0000_0000_0000, 0] {
        mem_payload.extend_from_slice(&v.to_le_bytes());
    }
    let mut addrs = [0u32.to_le_bytes(), 0u32.to_le_bytes()].concat();
    for v in [
        0x0010_0000_0000_0000u64,
        0x0010_0000_0000_2000,
        0x0010_0000_0000_1000,
        0,
    ] {
        addrs.extend_from_slice(&v.to_le_bytes());
    }
    let mut reqs = vec![(
        VhostUserRequestCode::SET_FEATURES,
        features.to_le_bytes().to_vec(),
    )];
    if cycle == 0 {
        reqs.push((VhostUserRequestCode::SET_MEM_TABLE, mem_payload));
    }
    reqs.extend([
        (
            VhostUserRequestCode::SET_VRING_NUM,
            [0u32.to_le_bytes(), 16u32.to_le_bytes()].concat(),
        ),
        (VhostUserRequestCode::SET_VRING_ADDR, addrs),
        (
            VhostUserRequestCode::SET_VRING_BASE,
            [0u32.to_le_bytes(), base.to_le_bytes()].concat(),
        ),
        (
            VhostUserRequestCode::SET_VRING_KICK,
            0u64.to_le_bytes().to_vec(),
        ),
        (
            VhostUserRequestCode::SET_VRING_CALL,
            0u64.to_le_bytes().to_vec(),
        ),
        (
            VhostUserRequestCode::SET_VRING_ENABLE,
            [0u32.to_le_bytes(), 1u32.to_le_bytes()].concat(),
        ),
        (VhostUserRequestCode::SET_VRING_ENABLE, vec![0; 8]),
        (VhostUserRequestCode::GET_VRING_BASE, vec![0; 8]),
    ]);
    reqs
}

async fn serve_queue_cycles(socket: VhostUserSocket, packed: bool, peer_kick: Event) {
    let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
    for cycle in 0..2 {
        let mut retained_memory = None;
        let mut call_event = None;
        for (code, expected) in build_queue_requests(packed, cycle) {
            let (header, payload, mut fds) = socket.recv_message(&mut receiver).await.unwrap();
            assert_eq!(header.request, code.0);
            assert_eq!(header.size as usize, expected.len());
            assert_eq!(payload, expected);
            let need_reply = code != VhostUserRequestCode::GET_VRING_BASE;
            assert_eq!(
                header.flags,
                VHOST_USER_FLAG_VERSION
                    | if need_reply {
                        VHOST_USER_FLAG_NEED_REPLY
                    } else {
                        0
                    }
            );
            if code == VhostUserRequestCode::SET_MEM_TABLE {
                assert_eq!(fds.len(), 1);
                let file = std::fs::File::from(fds.pop().unwrap());
                let mut bytes = [0; 17];
                file.read_exact_at(&mut bytes, 0x3000).unwrap();
                assert_eq!(&bytes, b"peer-owned-memory");
                retained_memory = Some(file);
            } else if code == VhostUserRequestCode::SET_VRING_KICK {
                assert_eq!(fds.len(), 1);
                let event = Event::from(fds.pop().unwrap());
                peer_kick.signal();
                assert!(event.try_wait());
                assert!(!peer_kick.try_wait());
            } else if code == VhostUserRequestCode::SET_VRING_CALL {
                assert_eq!(fds.len(), 1);
                call_event = Some(Event::from(fds.pop().unwrap()));
            } else {
                assert!(fds.is_empty());
            }
            if code == VhostUserRequestCode::SET_VRING_ENABLE && payload[4] == 1 {
                call_event.as_ref().unwrap().signal();
            }
            if code == VhostUserRequestCode::GET_VRING_BASE {
                let stopped = [0u32.to_le_bytes(), 0x002f_8041u32.to_le_bytes()].concat();
                let resp = if !packed && cycle == 1 {
                    &stopped[..7]
                } else {
                    &stopped
                };
                reply(&socket, code, resp).await;
            } else {
                let fail_dis = !packed
                    && cycle == 1
                    && code == VhostUserRequestCode::SET_VRING_ENABLE
                    && payload[4] == 0;
                reply(&socket, code, &u64::from(fail_dis).to_le_bytes()).await;
            }
        }
        if !packed && cycle == 1 {
            // Failed GET_VRING_BASE leaves started=true, so reset retries stop.
            let (h, _, _) = socket.recv_message(&mut receiver).await.unwrap();
            assert_eq!(h.request, VhostUserRequestCode::SET_VRING_ENABLE.0);
            reply(&socket, VhostUserRequestCode::SET_VRING_ENABLE, &[0; 8]).await;
            let (h, _, _) = socket.recv_message(&mut receiver).await.unwrap();
            assert_eq!(h.request, VhostUserRequestCode::GET_VRING_BASE.0);
            reply(&socket, VhostUserRequestCode::GET_VRING_BASE, &[0; 8]).await;
        }
        if let Some(file) = retained_memory {
            file.write_all_at(b"peer-wrote-memory", 0x3000).unwrap();
        }
    }
}

async fn run_queue_restore_cycle(driver: &DefaultDriver, packed: bool) {
    let memory = ShareableGuestMemory::new(65536).into_guest_memory();
    memory.write_at(0x3000, b"peer-owned-memory").unwrap();
    memory.write_at(0x2002, &77u16.to_le_bytes()).unwrap();
    let kick = Event::new();
    let peer_kick = kick.clone();
    let (mut frontend, _, server) = scripted(driver, vec![0; 8], vec![], move |socket| {
        serve_queue_cycles(socket, packed, peer_kick)
    })
    .await;
    assert!(frontend.supports_save_restore());
    let features = VirtioDeviceFeatures::new()
        .with_ring_packed(packed)
        .with_version_1(true);
    for cycle in 0..2 {
        let delivered = Event::new();
        let completion = delivered.clone();
        let mut wait = PolledWait::new(driver, delivered).unwrap();
        let resources = dummy_queue_resources(
            Interrupt::from_fn(move || completion.signal()),
            memory.clone(),
        );
        frontend.accept_features(features).await.unwrap();
        frontend
            .start_queue(
                0,
                QueueResources {
                    event: kick.clone(),
                    ..resources
                },
                &features,
                Some(QueueState {
                    avail_index: 0x8025,
                    used_index: 0x0017,
                }),
            )
            .await
            .unwrap();
        wait.wait().await.unwrap();
        let state = frontend.stop_queue(0).await;
        if !packed && cycle == 1 {
            assert!(state.is_none());
        } else {
            let state = state.unwrap();
            assert_eq!(state.avail_index, 0x8041);
            assert_eq!(state.used_index, if packed { 0x002f } else { 77 });
            assert!(frontend.stop_queue(0).await.is_none());
        }
        assert!(frontend.stop_queue(u16::MAX).await.is_none());
        frontend.reset().await;
    }
    drop(frontend);
    server.await;
    let mut bytes = [0; 17];
    memory.read_at(0x3000, &mut bytes).unwrap();
    assert_eq!(&bytes, b"peer-wrote-memory");
}

// Test: Restore split and packed queues across reset with a scripted peer.
// Expected: Payloads preserve addresses, indices, and features; memory shares
//       once, kick/call FDs work independently, and reset retires failed stops.
#[async_test]
async fn queue_restore_reset_and_descriptor_ownership(driver: DefaultDriver) {
    run_queue_restore_cycle(&driver, false).await;
    run_queue_restore_cycle(&driver, true).await;
}

async fn run_malformed_handshake_case(
    driver: &DefaultDriver,
    flags: u32,
    code: VhostUserRequestCode,
    size: u32,
    expected_error: &str,
) {
    let (client, peer) = socket_pair();
    let socket = VhostUserSocket::new(PolledSocket::new(driver, peer).unwrap());
    let server = driver.spawn("bad-handshake", async move {
        let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
        let (header, payload, fds) = socket.recv_message(&mut receiver).await.unwrap();
        assert_eq!(header.request, VhostUserRequestCode::GET_FEATURES.0);
        assert_eq!(header.flags, VHOST_USER_FLAG_VERSION);
        assert_eq!(header.size, 0);
        assert!(payload.is_empty());
        assert!(fds.is_empty());
        socket
            .send_message(
                &VhostUserMsgHeader {
                    request: code.0,
                    flags,
                    size,
                },
                &vec![0; size as usize],
                &[] as &[OwnedFd],
            )
            .await
            .unwrap();
        assert!(socket.recv_message(&mut receiver).await.is_err());
    });
    let socket = VhostUserSocket::new(PolledSocket::new(driver, client).unwrap());
    let vm_driver = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())).simple();
    let result = VhostUserFrontend::from_socket(
        vm_driver,
        socket,
        VhostUserConfig {
            device_id: VirtioDeviceType::BLK,
            use_backend_config: true,
            queue_sizes: vec![16],
            config_patches: vec![],
        },
        &VirtioDeviceControl::new(),
    )
    .await;
    let msg = result.err().expect("bad handshake accepted").to_string();
    assert!(msg.contains(expected_error), "{msg}");
    server.await;
}

const MALFORMED_HANDSHAKE_CASES: [(u32, VhostUserRequestCode, u32, &str); 4] = [
    (
        VHOST_USER_FLAG_REPLY | 2,
        VhostUserRequestCode::GET_FEATURES,
        8,
        "invalid version",
    ),
    (
        VHOST_USER_FLAG_VERSION,
        VhostUserRequestCode::GET_FEATURES,
        8,
        "expected reply flag",
    ),
    (
        VHOST_USER_FLAG_VERSION | VHOST_USER_FLAG_REPLY,
        VhostUserRequestCode::GET_CONFIG,
        8,
        "does not match",
    ),
    (
        VHOST_USER_FLAG_VERSION | VHOST_USER_FLAG_REPLY,
        VhostUserRequestCode::GET_FEATURES,
        7,
        "too small for u64",
    ),
];

// Test: Reject malformed handshake replies from an isolated socket peer.
// Expected: Invalid version/flags/code and short u64 replies report precise
//       errors and close the endpoint without sending another request.
#[async_test]
async fn malformed_handshake_replies_release_the_connection(driver: DefaultDriver) {
    for (flags, code, size, expected) in MALFORMED_HANDSHAKE_CASES {
        run_malformed_handshake_case(&driver, flags, code, size, expected).await;
    }
}

async fn run_legacy_peer_case(driver: &DefaultDriver, count: usize) {
    let (client, peer) = socket_pair();
    let socket = VhostUserSocket::new(PolledSocket::new(driver, peer).unwrap());
    let server = driver.spawn("legacy-peer", async move {
        let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
        for code in [
            VhostUserRequestCode::GET_FEATURES,
            VhostUserRequestCode::SET_OWNER,
        ] {
            let (header, payload, fds) = socket.recv_message(&mut receiver).await.unwrap();
            assert_eq!(header.request, code.0);
            assert_eq!(header.flags, VHOST_USER_FLAG_VERSION);
            assert_eq!(header.size, 0);
            assert!(payload.is_empty());
            assert!(fds.is_empty());
            if code == VhostUserRequestCode::GET_FEATURES {
                let bits = VirtioDeviceFeatures::new().with_version_1(true).into_bits();
                reply(&socket, code, &bits.to_le_bytes()).await;
            }
        }
        assert!(socket.recv_message(&mut receiver).await.is_err());
    });
    let socket = VhostUserSocket::new(PolledSocket::new(driver, client).unwrap());
    let vm_driver = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())).simple();
    let result = VhostUserFrontend::from_socket(
        vm_driver,
        socket,
        VhostUserConfig {
            device_id: VirtioDeviceType::BLK,
            use_backend_config: true,
            queue_sizes: vec![128; count],
            config_patches: vec![(3, vec![0xaa, 0xbb])],
        },
        &VirtioDeviceControl::new(),
    )
    .await;
    if count == 1 {
        let mut frontend = result.expect("legacy peer should be accepted");
        let traits = frontend.traits();
        assert_eq!(traits.max_queues, 1);
        assert_eq!(frontend.queue_size(0), 128);
        assert_eq!(
            traits.device_features.into_bits(),
            VirtioDeviceFeatures::new().with_version_1(true).into_bits()
        );
        assert_eq!(traits.device_register_length, 5);
        assert_eq!(read_u32(&mut frontend, 0).await, 0xaa00_0000);
        assert_eq!(read_u32(&mut frontend, 4).await, 0xbb);
        frontend.write_registers_u32(0, u32::MAX).await;
        assert_eq!(read_u32(&mut frontend, 0).await, 0xaa00_0000);
        drop(frontend);
    } else {
        let msg = result
            .err()
            .expect("invalid queue count accepted")
            .to_string();
        let expected = if count == 0 {
            "must be non-empty"
        } else {
            "65536 entries"
        };
        assert!(msg.contains(expected), "{msg}");
    }
    server.await;
}

// Test: Connect to a legacy peer without protocol features at queue bounds.
// Expected: Only GET_FEATURES and SET_OWNER are sent; one queue works with
//       local config, while 0 and 65536 queues fail with exact messages.
#[async_test]
async fn legacy_peer_preserves_features_and_rejects_queue_count_bounds(driver: DefaultDriver) {
    for count in [0, 1, 65536] {
        run_legacy_peer_case(&driver, count).await;
    }
}
