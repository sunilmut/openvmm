// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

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

async fn scripted<F, Fut>(
    driver: &DefaultDriver,
    config_patches: Vec<(u16, Vec<u8>)>,
    handler: F,
) -> (VhostUserFrontend, pal_async::task::Task<()>)
where
    F: FnOnce(VhostUserSocket) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (client, server) = socket_pair();
    let socket = VhostUserSocket::new(PolledSocket::new(driver, server).unwrap());
    let server = driver.spawn("scripted-config-peer", async move {
        let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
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
                Some(
                    VhostUserProtocolFeatures::new()
                        .with_config(true)
                        .with_reply_ack(true)
                        .into_bits(),
                ),
            ),
            (VhostUserRequestCode::SET_PROTOCOL_FEATURES, None),
            (VhostUserRequestCode::SET_OWNER, None),
        ] {
            let (header, payload, fds) = socket.recv_message(&mut receiver).await.unwrap();
            assert_eq!(header.request, code.0);
            assert_eq!(header.flags, VHOST_USER_FLAG_VERSION);
            let expected = if code == VhostUserRequestCode::SET_PROTOCOL_FEATURES {
                VhostUserProtocolFeatures::new()
                    .with_config(true)
                    .with_reply_ack(true)
                    .into_bits()
                    .to_le_bytes()
                    .to_vec()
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
        handler(socket).await;
    });
    let socket = VhostUserSocket::new(PolledSocket::new(driver, client).unwrap());
    let vm_driver = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())).simple();
    let frontend = VhostUserFrontend::from_socket(
        vm_driver,
        socket,
        VhostUserConfig {
            device_id: VirtioDeviceType::BLK,
            use_backend_config: true,
            queue_sizes: vec![16],
            config_patches,
        },
    )
    .await
    .unwrap();
    (frontend, server)
}

// Test: Return empty/header-only/short/wrong-code config replies, then valid data.
// Expected: Every GET_CONFIG has the exact zeroed request. Bad replies yield
//       zero instead of stale bytes; a later valid DWORD returns unchanged.
#[async_test]
async fn config_read_failures_zero_the_result_and_valid_reads_recover(driver: DefaultDriver) {
    let (mut frontend, server) = scripted(&driver, vec![], |socket| async move {
        let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
        for index in 0..5 {
            let (header, payload, fds) = socket.recv_message(&mut receiver).await.unwrap();
            assert_eq!(header.request, VhostUserRequestCode::GET_CONFIG.0);
            assert_eq!(header.flags, VHOST_USER_FLAG_VERSION);
            assert!(fds.is_empty());
            let request = VhostUserConfigHeader {
                offset: 4,
                size: 4,
                flags: 0,
            };
            assert_eq!(payload, [request.as_bytes(), &[0; 4]].concat());
            let mut payload = request.as_bytes().to_vec();
            match index {
                0 => payload.clear(),
                1 => {}
                2 => payload.extend_from_slice(&[0x91; 3]),
                _ => payload.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]),
            }
            reply(
                &socket,
                if index == 3 {
                    VhostUserRequestCode::GET_FEATURES
                } else {
                    VhostUserRequestCode::GET_CONFIG
                },
                &payload,
            )
            .await;
        }
    })
    .await;
    for expected in [0, 0, 0, 0, 0x44332211] {
        assert_eq!(frontend.read_registers_u32(4).await, expected);
    }
    drop(frontend);
    server.await;
}

// Test: Return truncated/error/success ACKs to writes, then a valid config read.
// Expected: Writes carry NEED_REPLY, the offset and exact little-endian bytes.
//       Rejections do not desynchronize the socket; the final read recovers.
#[async_test]
async fn config_write_ack_failures_preserve_wire_order_and_recover(driver: DefaultDriver) {
    let (mut frontend, server) = scripted(&driver, vec![], |socket| async move {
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
            reply(
                &socket,
                VhostUserRequestCode::SET_CONFIG,
                if index == 0 { &[0; 7] } else { ack.as_bytes() },
            )
            .await;
        }
        let (header, _, _) = socket.recv_message(&mut receiver).await.unwrap();
        assert_eq!(header.request, VhostUserRequestCode::GET_CONFIG.0);
        let config = VhostUserConfigHeader {
            offset: 4,
            size: 4,
            flags: 0,
        };
        reply(
            &socket,
            VhostUserRequestCode::GET_CONFIG,
            &[config.as_bytes(), &[0x11, 0x22, 0x33, 0x44]].concat(),
        )
        .await;
    })
    .await;
    for _ in 0..3 {
        frontend.write_registers_u32(4, 0x91827364).await;
    }
    assert_eq!(frontend.read_registers_u32(4).await, 0x44332211);
    drop(frontend);
    server.await;
}

// Test: Overlay a cross-DWORD patch across an empty then valid backend reply.
// Expected: Only unpatched bytes fall back to zero on failure; recovered data
//       cannot overwrite the frontend-owned fields.
#[async_test]
async fn config_patches_survive_backend_read_failure_and_recovery(driver: DefaultDriver) {
    let (mut frontend, server) = scripted(
        &driver,
        vec![(3, vec![0xaa, 0xbb, 0xcc, 0xdd])],
        |socket| async move {
            let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
            for fail in [true, false] {
                let (header, payload, fds) = socket.recv_message(&mut receiver).await.unwrap();
                assert_eq!(header.request, VhostUserRequestCode::GET_CONFIG.0);
                assert_eq!(header.flags, VHOST_USER_FLAG_VERSION);
                assert!(fds.is_empty());
                let config = VhostUserConfigHeader {
                    offset: 4,
                    size: 4,
                    flags: 0,
                };
                assert_eq!(payload, [config.as_bytes(), &[0; 4]].concat());
                let response = if fail {
                    Vec::new()
                } else {
                    [config.as_bytes(), &[0x11, 0x22, 0x33, 0x44]].concat()
                };
                reply(&socket, VhostUserRequestCode::GET_CONFIG, &response).await;
            }
        },
    )
    .await;
    assert_eq!(frontend.read_registers_u32(4).await, 0x00ddccbb);
    assert_eq!(frontend.read_registers_u32(4).await, 0x44ddccbb);
    drop(frontend);
    server.await;
}

// Test: Restore split/packed queues twice across reset using a scripted peer.
// Expected: Full wire payloads preserve addresses, indices and masked features;
//       memory is shared once, kick/call FDs work independently of the sender,
//       real proxy delivery completes, and reset renegotiates only features.
//       Failed disable/stop replies still retire the queue without another stop.
#[async_test]
async fn queue_restore_reset_and_descriptor_ownership(driver: DefaultDriver) {
    use pal_async::wait::PolledWait;
    use std::os::unix::fs::FileExt;

    for packed in [false, true] {
        let memory = ShareableGuestMemory::new(65536).into_guest_memory();
        memory.write_at(0x3000, b"peer-owned-memory").unwrap();
        memory.write_at(0x2002, &77u16.to_le_bytes()).unwrap();
        let kick = Event::new();
        let peer_kick = kick.clone();
        let (mut frontend, server) = scripted(&driver, vec![], move |socket| async move {
            let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
            for cycle in 0..2 {
                let base = if packed { 0x0017_8025u32 } else { 0x8025 };
                let features = VirtioDeviceFeatures::new()
                    .with_ring_packed(packed)
                    .with_vhost_user_protocol_features(true)
                    .into_bits();
                let mut memory_payload = [1u32.to_le_bytes(), 0u32.to_le_bytes()].concat();
                for value in [0u64, 65536, 0x0010_0000_0000_0000, 0] {
                    memory_payload.extend_from_slice(&value.to_le_bytes());
                }
                let mut addresses = [0u32.to_le_bytes(), 0u32.to_le_bytes()].concat();
                for value in [
                    0x0010_0000_0000_0000u64,
                    0x0010_0000_0000_2000,
                    0x0010_0000_0000_1000,
                    0,
                ] {
                    addresses.extend_from_slice(&value.to_le_bytes());
                }
                let mut requests = Vec::new();
                if cycle == 0 {
                    requests.push((VhostUserRequestCode::SET_MEM_TABLE, memory_payload));
                }
                requests.extend([
                    (
                        VhostUserRequestCode::SET_FEATURES,
                        features.to_le_bytes().to_vec(),
                    ),
                    (
                        VhostUserRequestCode::SET_VRING_NUM,
                        [0u32.to_le_bytes(), 16u32.to_le_bytes()].concat(),
                    ),
                    (VhostUserRequestCode::SET_VRING_ADDR, addresses),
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
                let mut retained_memory = None;
                let mut call_event = None;
                for (code, expected) in requests {
                    let (header, payload, mut fds) =
                        socket.recv_message(&mut receiver).await.unwrap();
                    assert_eq!(header.request, code.0);
                    assert_eq!(header.size as usize, expected.len());
                    assert_eq!(payload, expected);
                    assert_eq!(
                        header.flags,
                        VHOST_USER_FLAG_VERSION
                            | if code == VhostUserRequestCode::GET_VRING_BASE {
                                0
                            } else {
                                VHOST_USER_FLAG_NEED_REPLY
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
                        reply(
                            &socket,
                            code,
                            if !packed && cycle == 1 {
                                &stopped[..7]
                            } else {
                                &stopped
                            },
                        )
                        .await;
                    } else {
                        let failed_disable = !packed
                            && cycle == 1
                            && code == VhostUserRequestCode::SET_VRING_ENABLE
                            && payload[4] == 0;
                        reply(&socket, code, &u64::from(failed_disable).to_le_bytes()).await;
                    }
                }
                if let Some(file) = retained_memory {
                    file.write_all_at(b"peer-wrote-memory", 0x3000).unwrap();
                }
            }
        })
        .await;
        assert!(frontend.supports_save_restore());
        for cycle in 0..2 {
            let delivered = Event::new();
            let completion = delivered.clone();
            let mut wait = PolledWait::new(&driver, delivered).unwrap();
            let resources = dummy_queue_resources(
                Interrupt::from_fn(move || completion.signal()),
                memory.clone(),
            );
            frontend
                .start_queue(
                    0,
                    QueueResources {
                        event: kick.clone(),
                        ..resources
                    },
                    &VirtioDeviceFeatures::new()
                        .with_ring_packed(packed)
                        .with_version_1(true),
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
            }
            assert!(frontend.stop_queue(0).await.is_none());
            assert!(frontend.stop_queue(u16::MAX).await.is_none());
            frontend.reset().await;
        }
        drop(frontend);
        server.await;
        let mut bytes = [0; 17];
        memory.read_at(0x3000, &mut bytes).unwrap();
        assert_eq!(&bytes, b"peer-wrote-memory");
    }
}

// Test: Reject malformed handshake replies from an isolated socket peer.
// Expected: Invalid version/flags/code and truncated u64 replies retain precise
//       errors; each failed frontend closes its endpoint without another request.
#[async_test]
async fn malformed_handshake_replies_release_the_connection(driver: DefaultDriver) {
    for (flags, code, size, error) in [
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
    ] {
        let (client, peer) = socket_pair();
        let socket = VhostUserSocket::new(PolledSocket::new(&driver, peer).unwrap());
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
        let socket = VhostUserSocket::new(PolledSocket::new(&driver, client).unwrap());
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
        )
        .await;
        let error_message = result.err().expect("bad handshake accepted").to_string();
        assert!(error_message.contains(error), "{error_message}");
        server.await;
    }
}

// Test: Construct against a legacy peer without protocol features at queue bounds.
// Expected: Only GET_FEATURES/SET_OWNER are sent; one queue preserves device
//       features and local config, while empty/overwide queue counts fail.
#[async_test]
async fn legacy_peer_preserves_features_and_rejects_queue_count_bounds(driver: DefaultDriver) {
    for count in [0, 1, 65536] {
        let (client, peer) = socket_pair();
        let socket = VhostUserSocket::new(PolledSocket::new(&driver, peer).unwrap());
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
                    reply(
                        &socket,
                        code,
                        &VirtioDeviceFeatures::new()
                            .with_version_1(true)
                            .into_bits()
                            .to_le_bytes(),
                    )
                    .await;
                }
            }
            assert!(socket.recv_message(&mut receiver).await.is_err());
        });
        let socket = VhostUserSocket::new(PolledSocket::new(&driver, client).unwrap());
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
            assert_eq!(frontend.read_registers_u32(0).await, 0xaa00_0000);
            assert_eq!(frontend.read_registers_u32(4).await, 0xbb);
            frontend.write_registers_u32(0, u32::MAX).await;
            assert_eq!(frontend.read_registers_u32(0).await, 0xaa00_0000);
            drop(frontend);
        } else {
            let message = result
                .err()
                .expect("invalid queue count accepted")
                .to_string();
            assert!(
                message.contains(if count == 0 {
                    "must be non-empty"
                } else {
                    "65536 entries"
                }),
                "{message}"
            );
        }
        server.await;
    }
}
