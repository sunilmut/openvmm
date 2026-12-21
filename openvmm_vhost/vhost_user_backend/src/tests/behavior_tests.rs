// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Config space wire framing, NACK recovery, and protocol behavior tests.

use super::*;
use parking_lot::Mutex;
use std::sync::Arc;
use test_with_tracing::test;
use virtio::ConfigRevision;

mod listener_tests;
mod queue_tests;

#[derive(Default)]
struct RegisterCalls {
    reads: Vec<(u16, usize)>,
    writes: Vec<(u16, u32)>,
    resets: usize,
}

struct ConfigDevice {
    inner: MockDevice,
    calls: Arc<Mutex<RegisterCalls>>,
}

impl InspectMut for ConfigDevice {
    fn inspect_mut(&mut self, _req: inspect::Request<'_>) {}
}

impl VirtioDevice for ConfigDevice {
    fn traits(&self) -> DeviceTraits {
        let mut value = VirtioDevice::traits(&self.inner);
        value.device_register_length = 8;
        value
    }

    async fn read_config(&mut self, offset: u16, dst: &mut [u8]) -> ConfigRevision {
        self.calls.lock().reads.push((offset, dst.len()));
        let regs = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let start = offset as usize;
        dst.copy_from_slice(&regs[start..start + dst.len()]);
        ConfigRevision::FIXED
    }

    async fn write_registers_u32(&mut self, offset: u16, value: u32) {
        self.calls.lock().writes.push((offset, value));
    }

    async fn start_queue(
        &mut self,
        idx: u16,
        resources: QueueResources,
        features: &VirtioDeviceFeatures,
        initial: Option<QueueState>,
    ) -> anyhow::Result<()> {
        VirtioDevice::start_queue(&mut self.inner, idx, resources, features, initial).await
    }

    async fn stop_queue(&mut self, idx: u16) -> Option<QueueState> {
        VirtioDevice::stop_queue(&mut self.inner, idx).await
    }

    async fn reset(&mut self) {
        self.calls.lock().resets += 1;
        VirtioDevice::reset(&mut self.inner).await;
    }
}

async fn exchange(
    frontend: &VhostUserSocket,
    code: VhostUserRequestCode,
    payload: &[u8],
    need_reply: bool,
) -> Vec<u8> {
    exchange_fds(frontend, code, payload, need_reply, &[]).await
}

async fn exchange_fds(
    frontend: &VhostUserSocket,
    code: VhostUserRequestCode,
    payload: &[u8],
    need_reply: bool,
    fds: &[OwnedFd],
) -> Vec<u8> {
    let hdr = VhostUserMsgHeader {
        request: code.0,
        flags: VHOST_USER_FLAG_VERSION
            | if need_reply {
                VHOST_USER_FLAG_NEED_REPLY
            } else {
                0
            },
        size: payload.len() as u32,
    };
    frontend.send_message(&hdr, payload, fds).await.unwrap();
    let (reply, data, fds) = frontend
        .recv_message(&mut ScmReceiver::new(VHOST_USER_MAX_FDS))
        .await
        .unwrap();
    assert_eq!(reply.flags, VHOST_USER_FLAG_VERSION | VHOST_USER_FLAG_REPLY);
    assert_eq!(reply.request, hdr.request);
    assert_eq!(reply.size as usize, data.len());
    assert!(fds.is_empty());
    data
}

async fn enable_ack(frontend: &VhostUserSocket) {
    let features = VhostUserU64Msg {
        value: VhostUserProtocolFeatures::new()
            .with_reply_ack(true)
            .with_config(true)
            .into_bits(),
    };
    assert_eq!(
        exchange(
            frontend,
            VhostUserRequestCode::SET_PROTOCOL_FEATURES,
            features.as_bytes(),
            true,
        )
        .await,
        0u64.to_le_bytes()
    );
}

fn get_config_req(offset: u32, size: u32, flags: u32) -> (VhostUserConfigHeader, Vec<u8>) {
    let header = VhostUserConfigHeader {
        offset,
        size,
        flags,
    };
    let mut payload = header.as_bytes().to_vec();
    payload.extend(std::iter::repeat_n(0, size as usize));
    (header, payload)
}

async fn exercise_valid_config_io(frontend: &VhostUserSocket) {
    let (hdr, req) = get_config_req(0, 6, 0x91);
    assert_eq!(
        exchange(frontend, VhostUserRequestCode::GET_CONFIG, &req, false).await,
        [hdr.as_bytes(), &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]].concat()
    );
    let full = VhostUserConfigHeader {
        offset: 0,
        size: 8,
        flags: 0,
    };
    let full_bytes = [
        full.as_bytes(),
        &[0x91, 0x82, 0x73, 0x64, 0x55, 0x46, 0x37, 0x28],
    ]
    .concat();
    assert_eq!(
        exchange(
            frontend,
            VhostUserRequestCode::SET_CONFIG,
            &full_bytes,
            true
        )
        .await,
        0u64.to_le_bytes()
    );
    let tail = VhostUserConfigHeader {
        offset: 4,
        size: 2,
        flags: 1,
    };
    assert_eq!(
        exchange(
            frontend,
            VhostUserRequestCode::SET_CONFIG,
            &[tail.as_bytes(), &[0xa1, 0xb2]].concat(),
            true,
        )
        .await,
        0u64.to_le_bytes()
    );
    let (empty, empty_req) = get_config_req(8, 0, 0x73);
    assert_eq!(
        exchange(
            frontend,
            VhostUserRequestCode::GET_CONFIG,
            &empty_req,
            false
        )
        .await,
        empty.as_bytes()
    );
    assert_eq!(
        exchange(
            frontend,
            VhostUserRequestCode::SET_CONFIG,
            empty.as_bytes(),
            true
        )
        .await,
        0u64.to_le_bytes()
    );
}

async fn exercise_invalid_config_recovery(frontend: &VhostUserSocket) {
    for (offset, size) in [(4, 5), (u32::MAX, 1), (0, u32::MAX)] {
        let invalid = VhostUserConfigHeader {
            offset,
            size,
            flags: 0,
        };
        assert_eq!(
            exchange(
                frontend,
                VhostUserRequestCode::SET_CONFIG,
                invalid.as_bytes(),
                true,
            )
            .await,
            1u64.to_le_bytes()
        );
        assert!(
            exchange(
                frontend,
                VhostUserRequestCode::GET_CONFIG,
                invalid.as_bytes(),
                false,
            )
            .await
            .is_empty()
        );
    }
    let (hdr, req) = get_config_req(0, 4, 0);
    assert_eq!(
        exchange(
            frontend,
            VhostUserRequestCode::SET_CONFIG,
            hdr.as_bytes(),
            true
        )
        .await,
        1u64.to_le_bytes()
    );
    assert!(
        exchange(frontend, VhostUserRequestCode::GET_CONFIG, &[0; 11], false)
            .await
            .is_empty()
    );
    assert_eq!(
        exchange(frontend, VhostUserRequestCode::GET_CONFIG, &req, false).await,
        [hdr.as_bytes(), &[0x11, 0x22, 0x33, 0x44]].concat()
    );
}

// Test: Read/write valid config ranges, then send invalid config messages.
// Expected: Valid I/O preserves bytes and padding; bad requests recover.
#[async_test]
async fn config_wire_preserves_data_bounds_and_nack_recovery(driver: DefaultDriver) {
    let calls = Arc::new(Mutex::new(RegisterCalls::default()));
    let device = ConfigDevice {
        inner: MockDevice::new(),
        calls: calls.clone(),
    };
    let (front, back) = socket_pair();
    let frontend = VhostUserSocket::new(PolledSocket::new(&driver, front).unwrap());
    let backend = VhostUserSocket::new(PolledSocket::new(&driver, back).unwrap());
    let server = VhostUserDeviceServer::new(Box::new(device), VirtioDeviceControl::new()).unwrap();
    let client = async {
        enable_ack(&frontend).await;
        exercise_valid_config_io(&frontend).await;
        exercise_invalid_config_recovery(&frontend).await;
        drop(frontend);
    };
    let (result, ()) = futures::join!(server.serve_connection(&driver, backend), client);
    result.unwrap();
    let calls = calls.lock();
    assert_eq!(calls.reads, [(0, 6), (8, 0), (0, 4)]);
    assert_eq!(
        calls.writes,
        [(0, 0x64738291), (4, 0x28374655), (4, 0xb2a1)]
    );
    assert_eq!(calls.resets, 1);
}
