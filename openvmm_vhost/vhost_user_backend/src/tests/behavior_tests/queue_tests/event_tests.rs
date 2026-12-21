// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Queue kick/call FD routing, NOFD replacement, and error cleanup tests.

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
        let mut traits = VirtioDevice::traits(&MockDevice::new());
        traits.device_features = traits.device_features.with_ring_packed(true);
        traits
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
                resources.params.used_addr,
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

async fn setup_queue_with_fds(frontend: &VhostUserSocket, index: u32, kick: &Event, call: &Event) {
    for (code, num) in [
        (VhostUserRequestCode::SET_VRING_NUM, 64),
        (VhostUserRequestCode::SET_VRING_BASE, 0x80178009 + index),
    ] {
        let msg = VhostUserVringState { index, num };
        assert_eq!(
            exchange(frontend, code, msg.as_bytes(), true).await,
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
            frontend,
            VhostUserRequestCode::SET_VRING_ADDR,
            address.as_bytes(),
            true
        )
        .await,
        0u64.to_le_bytes()
    );
    for (code, event) in [
        (VhostUserRequestCode::SET_VRING_KICK, kick),
        (VhostUserRequestCode::SET_VRING_CALL, call),
    ] {
        let fd: OwnedFd = event.clone().into();
        let val = VhostUserU64Msg {
            value: index as u64,
        };
        assert_eq!(
            exchange_fds(frontend, code, val.as_bytes(), true, &[fd]).await,
            0u64.to_le_bytes()
        );
    }
    set_vring_enable_ack(frontend, index, 1).await;
}

async fn exercise_queue_fds_and_nofd(
    frontend: &VhostUserSocket,
    endpoints: &Mutex<Endpoints>,
    kick: &[Event; 2],
    call: &[Event; 2],
) {
    for index in 0..2 {
        setup_queue_with_fds(
            frontend,
            index,
            &kick[index as usize],
            &call[index as usize],
        )
        .await;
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
            frontend,
            VhostUserRequestCode::GET_VRING_BASE,
            VhostUserVringState { index: 0, num: 0 }.as_bytes(),
            false,
        )
        .await,
        VhostUserVringState {
            index: 0,
            num: 0x80458023,
        }
        .as_bytes()
    );
    assert_eq!(endpoints.lock().stops, [0]);
    assert_eq!(
        exchange(
            frontend,
            VhostUserRequestCode::SET_VRING_CALL,
            VhostUserU64Msg {
                value: VHOST_USER_VRING_NOFD_MASK,
            }
            .as_bytes(),
            true,
        )
        .await,
        0u64.to_le_bytes()
    );
    set_vring_enable_ack(frontend, 0, 1).await;
    let held = endpoints.lock();
    held.resources[0].as_ref().unwrap().notify.deliver();
    assert!(!call[0].try_wait());
    held.resources[1].as_ref().unwrap().notify.deliver();
    assert!(call[1].try_wait());
    kick[1].signal();
    assert!(held.resources[1].as_ref().unwrap().event.try_wait());
    let mem = &held.resources[1].as_ref().unwrap().guest_memory;
    assert_eq!(mem.read_plain::<u32>(0x3000).unwrap(), 0x12345678);
}

async fn run_queue_fds_client(frontend: VhostUserSocket, endpoints: &Mutex<Endpoints>) {
    let kick = [Event::new(), Event::new()];
    let call = [Event::new(), Event::new()];
    enable_ack(&frontend).await;
    set_features_ack(
        &frontend,
        VirtioDeviceFeatures::new().with_ring_packed(true),
    )
    .await;
    install_memory(&frontend, 0x12345678).await;
    exercise_queue_fds_and_nofd(&frontend, endpoints, &kick, &call).await;
    let bad = VhostUserMsgHeader {
        request: VhostUserRequestCode::SET_VRING_NUM.0,
        flags: VHOST_USER_FLAG_VERSION,
        size: 4 * 1024 * 1024 + 1,
    };
    frontend
        .send_message(&bad, &[], &[] as &[OwnedFd])
        .await
        .unwrap();
}

// Test: Wire distinct kick/call FDs, replace queue 0 with NOFD, then fault.
// Expected: FDs isolate per queue, NOFD silences old call, cleanup stops all.
#[async_test]
async fn queue_fds_restore_and_error_cleanup_preserve_peer(driver: DefaultDriver) {
    let endpoints = Arc::new(Mutex::new(Endpoints::default()));
    let (front, back) = socket_pair();
    let frontend = VhostUserSocket::new(PolledSocket::new(&driver, front).unwrap());
    let backend = VhostUserSocket::new(PolledSocket::new(&driver, back).unwrap());
    let server = VhostUserDeviceServer::new(
        Box::new(EndpointDevice(endpoints.clone())),
        VirtioDeviceControl::new(),
    )
    .unwrap();
    let (result, ()) = futures::join!(
        server.serve_connection(&driver, backend),
        run_queue_fds_client(frontend, &endpoints),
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
