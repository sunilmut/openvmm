// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

#[derive(Default)]
struct Endpoints {
    resources: [Option<QueueResources>; 2],
    starts: Vec<(u16, u16, u16)>,
    stops: Vec<u16>,
    resets: usize,
}

struct EndpointDevice(Arc<Mutex<Endpoints>>);

impl InspectMut for EndpointDevice {
    fn inspect_mut(&mut self, _req: inspect::Request<'_>) {}
}

impl VirtioDevice for EndpointDevice {
    fn traits(&self) -> DeviceTraits {
        VirtioDevice::traits(&MockDevice::new())
    }

    async fn read_registers_u32(&mut self, _offset: u16) -> u32 {
        panic!("no config reads expected");
    }

    async fn write_registers_u32(&mut self, _offset: u16, _value: u32) {
        panic!("no config writes expected");
    }

    async fn start_queue(
        &mut self,
        index: u16,
        resources: QueueResources,
        _features: &VirtioDeviceFeatures,
        initial: Option<QueueState>,
    ) -> anyhow::Result<()> {
        assert_eq!(
            (
                resources.params.size,
                resources.params.desc_addr,
                resources.params.avail_addr,
                resources.params.used_addr
            ),
            (64, 0, 0x1000, 0x2000)
        );
        let initial = initial.unwrap();
        let mut endpoints = self.0.lock();
        endpoints
            .starts
            .push((index, initial.avail_index, initial.used_index));
        assert!(
            endpoints.resources[index as usize]
                .replace(resources)
                .is_none()
        );
        Ok(())
    }

    async fn stop_queue(&mut self, index: u16) -> Option<QueueState> {
        let mut endpoints = self.0.lock();
        endpoints.resources[index as usize].take()?;
        endpoints.stops.push(index);
        Some(QueueState {
            avail_index: 0x8023 + index,
            used_index: 0x8045 + index,
        })
    }

    async fn reset(&mut self) {
        let mut endpoints = self.0.lock();
        assert!(endpoints.resources.iter().all(Option::is_none));
        endpoints.resets += 1;
    }
}

// Test: Pass distinct kick/call FDs to two queues, stop one, replace its call
//       with NOFD and reactivate it, then send an oversized message header.
// Expected: Signals reach only their queue, SCM-owned endpoints survive sender
//       FD closure, packed restore bits survive, NOFD disables the old call,
//       the peer remains usable, and error cleanup stops both before reset.
#[async_test]
async fn queue_fds_restore_and_error_cleanup_preserve_peer(driver: DefaultDriver) {
    let endpoints = Arc::new(Mutex::new(Endpoints::default()));
    let kick = [Event::new(), Event::new()];
    let call = [Event::new(), Event::new()];
    let (front, back) = socket_pair();
    let frontend = VhostUserSocket::new(PolledSocket::new(&driver, front).unwrap());
    let backend = VhostUserSocket::new(PolledSocket::new(&driver, back).unwrap());
    let client = async {
        enable_ack(&frontend).await;
        assert_eq!(
            exchange(
                &frontend,
                VhostUserRequestCode::SET_FEATURES,
                VhostUserU64Msg {
                    value: VirtioDeviceFeatures::new()
                        .with_ring_packed(true)
                        .into_bits()
                }
                .as_bytes(),
                true
            )
            .await,
            0u64.to_le_bytes()
        );
        install_memory(&frontend, 0x12345678).await;
        for index in 0..2 {
            for (code, num) in [
                (VhostUserRequestCode::SET_VRING_NUM, 64),
                (VhostUserRequestCode::SET_VRING_BASE, 0x80178009 + index),
            ] {
                assert_eq!(
                    exchange(
                        &frontend,
                        code,
                        VhostUserVringState { index, num }.as_bytes(),
                        true
                    )
                    .await,
                    0u64.to_le_bytes()
                );
            }
            let address = VhostUserVringAddr {
                index,
                flags: 0,
                desc_user_addr: 0x10000000,
                avail_user_addr: 0x10001000,
                used_user_addr: 0x10002000,
                log_guest_addr: 0,
            };
            assert_eq!(
                exchange(
                    &frontend,
                    VhostUserRequestCode::SET_VRING_ADDR,
                    address.as_bytes(),
                    true
                )
                .await,
                0u64.to_le_bytes()
            );
            for (code, event) in [
                (VhostUserRequestCode::SET_VRING_KICK, &kick[index as usize]),
                (VhostUserRequestCode::SET_VRING_CALL, &call[index as usize]),
            ] {
                let fd: OwnedFd = event.clone().into();
                assert_eq!(
                    exchange_fds(
                        &frontend,
                        code,
                        VhostUserU64Msg {
                            value: index as u64
                        }
                        .as_bytes(),
                        true,
                        &[fd]
                    )
                    .await,
                    0u64.to_le_bytes()
                );
            }
            assert_eq!(
                exchange(
                    &frontend,
                    VhostUserRequestCode::SET_VRING_ENABLE,
                    VhostUserVringState { index, num: 1 }.as_bytes(),
                    true
                )
                .await,
                0u64.to_le_bytes()
            );
        }
        assert_eq!(
            endpoints.lock().starts,
            [(0, 0x8009, 0x8017), (1, 0x800a, 0x8017)]
        );
        for index in 0..2 {
            kick[index].signal();
            let held = endpoints.lock();
            assert!(held.resources[index].as_ref().unwrap().event.try_wait());
            assert!(!held.resources[1 - index].as_ref().unwrap().event.try_wait());
            held.resources[index].as_ref().unwrap().notify.deliver();
            assert!(call[index].try_wait());
            assert!(!call[1 - index].try_wait());
        }
        assert_eq!(
            exchange(
                &frontend,
                VhostUserRequestCode::GET_VRING_BASE,
                VhostUserVringState { index: 0, num: 0 }.as_bytes(),
                false
            )
            .await,
            VhostUserVringState {
                index: 0,
                num: 0x80458023
            }
            .as_bytes()
        );
        assert_eq!(endpoints.lock().stops, [0]);
        assert_eq!(
            exchange(
                &frontend,
                VhostUserRequestCode::SET_VRING_CALL,
                VhostUserU64Msg {
                    value: VHOST_USER_VRING_NOFD_MASK
                }
                .as_bytes(),
                true
            )
            .await,
            0u64.to_le_bytes()
        );
        assert_eq!(
            exchange(
                &frontend,
                VhostUserRequestCode::SET_VRING_ENABLE,
                VhostUserVringState { index: 0, num: 1 }.as_bytes(),
                true
            )
            .await,
            0u64.to_le_bytes()
        );
        {
            let held = endpoints.lock();
            held.resources[0].as_ref().unwrap().notify.deliver();
            assert!(!call[0].try_wait());
            held.resources[1].as_ref().unwrap().notify.deliver();
            assert!(call[1].try_wait());
            kick[1].signal();
            assert!(held.resources[1].as_ref().unwrap().event.try_wait());
            assert_eq!(
                held.resources[1]
                    .as_ref()
                    .unwrap()
                    .guest_memory
                    .read_plain::<u32>(0x3000)
                    .unwrap(),
                0x12345678
            );
        }
        frontend
            .send_message(
                &VhostUserMsgHeader {
                    request: VhostUserRequestCode::SET_VRING_NUM.0,
                    flags: VHOST_USER_FLAG_VERSION,
                    size: 4 * 1024 * 1024 + 1,
                },
                &[],
                &[] as &[OwnedFd],
            )
            .await
            .unwrap();
        drop(frontend);
    };
    let (result, ()) = futures::join!(
        VhostUserDeviceServer::new(Box::new(EndpointDevice(endpoints.clone())))
            .serve_connection(backend),
        client
    );
    assert!(matches!(
        result.unwrap_err().downcast_ref::<SocketError>(),
        Some(SocketError::PayloadTooLarge(4_194_305))
    ));
    let held = endpoints.lock();
    assert_eq!(
        held.starts,
        [
            (0, 0x8009, 0x8017),
            (1, 0x800a, 0x8017),
            (0, 0x8009, 0x8017)
        ]
    );
    assert_eq!(held.stops, [0, 0, 1]);
    assert_eq!(held.resets, 1);
}
