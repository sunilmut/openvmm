// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Additional config forwarding, resolver, and wire protocol behavior tests.

use super::*;
use test_with_tracing::test;

mod resolver_tests;
mod wire_tests;

struct ConfigDevice {
    inner: MockBackendDevice,
    registers: Arc<[AtomicU32; 2]>,
}

impl InspectMut for ConfigDevice {
    fn inspect_mut(&mut self, _req: inspect::Request<'_>) {}
}

impl VirtioDevice for ConfigDevice {
    fn traits(&self) -> DeviceTraits {
        DeviceTraits {
            device_register_length: 8,
            ..self.inner.traits()
        }
    }

    async fn read_config(&mut self, offset: u16, dst: &mut [u8]) -> ConfigRevision {
        let mut image = [0u8; 8];
        image[..4].copy_from_slice(&self.registers[0].load(Ordering::SeqCst).to_le_bytes());
        image[4..].copy_from_slice(&self.registers[1].load(Ordering::SeqCst).to_le_bytes());
        virtio::device::read_config_bytes(&image, offset, dst);
        ConfigRevision::FIXED
    }

    async fn write_registers_u32(&mut self, offset: u16, value: u32) {
        self.registers[offset as usize / 4].store(value, Ordering::SeqCst);
    }

    async fn start_queue(
        &mut self,
        idx: u16,
        resources: QueueResources,
        features: &VirtioDeviceFeatures,
        state: Option<QueueState>,
    ) -> anyhow::Result<()> {
        self.inner
            .start_queue(idx, resources, features, state)
            .await
    }

    async fn stop_queue(&mut self, idx: u16) -> Option<QueueState> {
        self.inner.stop_queue(idx).await
    }

    async fn reset(&mut self) {
        self.inner.reset().await
    }
}

async fn run_cross_dword_config_case(driver: &DefaultDriver, enabled: bool) {
    let registers = Arc::new([AtomicU32::new(0x44332211), AtomicU32::new(0x88776655)]);
    let device = ConfigDevice {
        inner: MockBackendDevice::new(),
        registers: registers.clone(),
    };
    let config = VhostUserConfig {
        device_id: VirtioDeviceType::BLK,
        use_backend_config: enabled,
        queue_sizes: vec![16],
        config_patches: vec![(2, vec![0xaa, 0xbb, 0xcc, 0xdd])],
    };
    let (mut frontend, _mem, backend) =
        setup_frontend_backend_with_config(driver, device, config).await;
    assert_eq!(
        read_u32(&mut frontend, 0).await,
        if enabled { 0xbbaa2211 } else { 0xbbaa0000 }
    );
    assert_eq!(
        read_u32(&mut frontend, 4).await,
        if enabled { 0x8877ddcc } else { 0x0000ddcc }
    );
    frontend.write_registers_u32(0, 0x91827364).await;
    frontend.write_registers_u32(4, 0x9876abcd).await;
    assert_eq!(
        read_u32(&mut frontend, 0).await,
        if enabled { 0xbbaa7364 } else { 0xbbaa0000 }
    );
    assert_eq!(
        read_u32(&mut frontend, 4).await,
        if enabled { 0x9876ddcc } else { 0x0000ddcc }
    );
    assert_eq!(
        registers[0].load(Ordering::SeqCst),
        if enabled { 0x91827364 } else { 0x44332211 }
    );
    assert_eq!(
        registers[1].load(Ordering::SeqCst),
        if enabled { 0x9876abcd } else { 0x88776655 }
    );
    drop(frontend);
    backend.await;
}

// Test: Read/write backend config with a patch spanning two DWORDs, both with
//       backend config enabled and disabled.
// Expected: Reads overlay overlapping bytes in little-endian order; enabled
//       writes pass through, while disabled writes do not reach the backend.
#[async_test]
async fn config_forwarding_and_cross_dword_patches_preserve_unpatched_data(driver: DefaultDriver) {
    run_cross_dword_config_case(&driver, true).await;
    run_cross_dword_config_case(&driver, false).await;
}
