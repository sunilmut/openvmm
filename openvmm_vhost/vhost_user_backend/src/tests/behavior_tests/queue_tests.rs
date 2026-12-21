// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Split and packed queue activation, restart, and cursor persistence tests.

use super::*;
use std::os::unix::fs::FileExt;
use test_with_tracing::test;

mod error_tests;
mod event_tests;

#[derive(Debug)]
struct Start {
    index: u16,
    features: u64,
    cursors: (u16, u16),
    marker: u32,
}

#[derive(Default)]
struct Calls {
    starts: Vec<Start>,
    stopped: Vec<u16>,
    active: bool,
    resets: usize,
    fail_next_start: bool,
}

struct Device(Arc<Mutex<Calls>>);

impl InspectMut for Device {
    fn inspect_mut(&mut self, _req: inspect::Request<'_>) {}
}

impl VirtioDevice for Device {
    fn traits(&self) -> DeviceTraits {
        let mut traits = VirtioDevice::traits(&MockDevice::new());
        traits.device_features = traits.device_features.with_ring_packed(true);
        traits
    }

    async fn write_registers_u32(&mut self, _offset: u16, _value: u32) {}

    async fn start_queue(
        &mut self,
        index: u16,
        resources: QueueResources,
        features: &VirtioDeviceFeatures,
        initial: Option<QueueState>,
    ) -> anyhow::Result<()> {
        assert_eq!(
            (
                resources.params.size,
                resources.params.desc_addr,
                resources.params.avail_addr,
                resources.params.used_addr,
            ),
            (256, 0, 0x1000, 0x2000)
        );
        let initial = initial.unwrap();
        let marker = resources.guest_memory.read_plain::<u32>(0x3000).unwrap();
        let mut calls = self.0.lock();
        calls.starts.push(Start {
            index,
            features: features.into_bits(),
            cursors: (initial.avail_index, initial.used_index),
            marker,
        });
        if std::mem::take(&mut calls.fail_next_start) {
            anyhow::bail!("injected queue start failure");
        }
        calls.active = true;
        Ok(())
    }

    async fn stop_queue(&mut self, index: u16) -> Option<QueueState> {
        let mut calls = self.0.lock();
        if index == 0 && std::mem::take(&mut calls.active) {
            calls.stopped.push(index);
            Some(QueueState {
                avail_index: 0x8023,
                used_index: 0x8045,
            })
        } else {
            None
        }
    }

    async fn reset(&mut self) {
        let mut calls = self.0.lock();
        calls.active = false;
        calls.resets += 1;
    }
}

async fn install_memory(frontend: &VhostUserSocket, marker: u32) {
    let file: std::fs::File = make_memfd(16384).into();
    file.write_all_at(&marker.to_le_bytes(), 0x3000).unwrap();
    assert_eq!(
        exchange_fds(
            frontend,
            VhostUserRequestCode::SET_MEM_TABLE,
            &mem_table_payload(0, 16384, 0x10000000),
            true,
            &[file.into()],
        )
        .await,
        0u64.to_le_bytes()
    );
}

async fn set_features_ack(frontend: &VhostUserSocket, features: VirtioDeviceFeatures) {
    let msg = VhostUserU64Msg {
        value: features.into_bits(),
    };
    assert_eq!(
        exchange(
            frontend,
            VhostUserRequestCode::SET_FEATURES,
            msg.as_bytes(),
            true
        )
        .await,
        0u64.to_le_bytes()
    );
}

async fn set_vring_enable_ack(frontend: &VhostUserSocket, index: u32, num: u32) {
    let msg = VhostUserVringState { index, num };
    assert_eq!(
        exchange(
            frontend,
            VhostUserRequestCode::SET_VRING_ENABLE,
            msg.as_bytes(),
            true,
        )
        .await,
        0u64.to_le_bytes()
    );
}

async fn run_restart_and_cursor_case(driver: &DefaultDriver, packed: bool) {
    let calls = Arc::new(Mutex::new(Calls::default()));
    let (front, back) = socket_pair();
    let frontend = VhostUserSocket::new(PolledSocket::new(driver, front).unwrap());
    let backend = VhostUserSocket::new(PolledSocket::new(driver, back).unwrap());
    let features = VirtioDeviceFeatures::new()
        .with_ring_packed(packed)
        .with_vhost_user_protocol_features(true);
    let server =
        VhostUserDeviceServer::new(Box::new(Device(calls.clone())), VirtioDeviceControl::new())
            .unwrap();
    let client = async {
        enable_ack(&frontend).await;
        set_features_ack(&frontend, features).await;
        install_memory(&frontend, 0x11223344).await;
        setup_and_enable_queue(&frontend).await;
        set_vring_enable_ack(&frontend, 0, 1).await;
        assert_eq!(calls.lock().starts.len(), 1);
        install_memory(&frontend, 0x55667788).await;
        set_vring_enable_ack(&frontend, 0, 0).await;
        let query = VhostUserVringState { index: 0, num: 0 };
        let expected = VhostUserVringState {
            index: 0,
            num: if packed { 0x80458023 } else { 0x8023 },
        };
        assert_eq!(
            exchange(
                &frontend,
                VhostUserRequestCode::GET_VRING_BASE,
                query.as_bytes(),
                false
            )
            .await,
            expected.as_bytes()
        );
        assert_eq!(
            exchange(
                &frontend,
                VhostUserRequestCode::GET_VRING_BASE,
                query.as_bytes(),
                false
            )
            .await,
            query.as_bytes()
        );
        assert_eq!(
            exchange(&frontend, VhostUserRequestCode::RESET_DEVICE, &[], true).await,
            0u64.to_le_bytes()
        );
        set_features_ack(&frontend, features).await;
        set_vring_enable_ack(&frontend, 0, 1).await;
        assert_eq!(calls.lock().starts.len(), 2);
        drop(frontend);
    };
    let (result, ()) = futures::join!(server.serve_connection(driver, backend), client);
    result.unwrap();
    let calls = calls.lock();
    assert_eq!(calls.stopped, [0, 0]);
    assert_eq!(calls.resets, 2);
    assert_eq!(calls.starts.len(), 2);
    for start in &calls.starts {
        assert_eq!(start.index, 0);
        assert_eq!(start.features, features.into_bits() & !(1 << 30));
    }
    assert_eq!(
        (calls.starts[0].cursors, calls.starts[0].marker),
        ((0, 0), 0x11223344)
    );
    assert_eq!(
        (calls.starts[1].cursors, calls.starts[1].marker),
        ((0x8023, 0x8045), 0x55667788)
    );
}

// Test: Restart active split/packed queues on new memory and reset device.
// Expected: Restarts pass new backing and cursors; GET_VRING_BASE is one-shot.
#[async_test]
async fn memory_restart_and_saved_cursors_preserve_split_and_packed_contracts(
    driver: DefaultDriver,
) {
    for packed in [false, true] {
        run_restart_and_cursor_case(&driver, packed).await;
    }
}
