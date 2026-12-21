// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Shared test harness for [`GuestEmulationDevice`] protocol tests.

use super::GedChannel;
use super::GuestConfig;
use super::GuestEmulationDevice;
use super::GuestFirmwareConfig;
use disk_backend::Disk;
use futures::StreamExt;
use get_protocol as wire;
use get_resources::ged::FirmwareEvent;
use get_resources::ged::GuestEmulationRequest;
use get_resources::ged::GuestServicingFlags;
use get_resources::ged::IpmiSelEvent;
use guestmem::GuestMemory;
use mesh::rpc::RpcSend;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pal_async::task::Spawn;
use pal_async::task::Task;
use power_resources::PowerRequest;
use task_control::StopTask;
use vmbus_async::async_dgram::AsyncRecvExt;
use vmbus_async::async_dgram::AsyncSendExt;
use vmbus_async::pipe::MessagePipe;
use vmbus_async::pipe::connected_message_pipes;
use vmbus_ring::FlatRingMem;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

mod protocol;
mod servicing;

fn config() -> GuestConfig {
    GuestConfig {
        firmware: GuestFirmwareConfig::Uefi {
            enable_vpci_boot: true,
            firmware_debug: true,
            enable_memory_protections: true,
            disable_frontpage: true,
            console_mode: wire::UefiConsoleMode::COM2,
            default_boot_always_attempt: true,
        },
        com1: true,
        com2: false,
        serial_tx_only: false,
        vmbus_redirection: true,
        enable_tpm: true,
        vtl2_settings: Some(vec![1, 2, 3]),
        secure_boot_enabled: true,
        secure_boot_template: wire::SecureBootTemplateType::MICROSOFT_WINDOWS,
        enable_battery: true,
        enable_ipmi: true,
        enable_hibernation: true,
        no_persistent_secrets: false,
        guest_state_lifetime: Default::default(),
        guest_state_encryption_policy: Default::default(),
        management_vtl_features: Default::default(),
        hardware_sealing_policy: Default::default(),
        efi_diagnostics_log_level: Default::default(),
        force_dma_bounce_enabled: true,
        smbios: Default::default(),
    }
}

struct Harness {
    pipe: MessagePipe<FlatRingMem>,
    requests: mesh::Sender<GuestEmulationRequest>,
    power: mesh::Receiver<PowerRequest>,
    events: mesh::Receiver<FirmwareEvent>,
    ipmi: mesh::Receiver<IpmiSelEvent>,
    _task: Task<Result<(), super::Error>>,
}

impl Harness {
    fn new(driver: &DefaultDriver, config: GuestConfig, disk: Option<Disk>) -> Self {
        Self::with_framebuffer(driver, config, disk, None)
    }

    fn with_framebuffer(
        driver: &DefaultDriver,
        config: GuestConfig,
        disk: Option<Disk>,
        framebuffer: Option<Box<dyn video_core::FramebufferControl>>,
    ) -> Self {
        let (host, pipe) = connected_message_pipes(65536);
        let (requests, recv) = mesh::channel();
        let (power_send, power) = mesh::channel();
        let (events_send, events) = mesh::channel();
        let (ipmi_send, ipmi) = mesh::channel();
        let mut device = GuestEmulationDevice::new(
            config,
            (move |request| power_send.send(request)).into(),
            Some(events_send),
            Some(ipmi_send),
            recv,
            framebuffer,
            disk,
            None,
            false,
        );
        let task = driver.spawn("GED behavioral test", async move {
            let mut channel = GedChannel::new(host, GuestMemory::allocate(65536));
            StopTask::run_unstoppable(async |stop| channel.process(stop, &mut device).await).await
        });
        Self {
            pipe,
            requests,
            power,
            events,
            ipmi,
            _task: task,
        }
    }

    async fn receive(&mut self) -> Vec<u8> {
        let mut bytes = vec![0; wire::MAX_MESSAGE_SIZE];
        let len = self.pipe.recv(&mut bytes).await.unwrap();
        bytes.truncate(len);
        bytes
    }

    async fn response<T: FromBytes>(&mut self) -> T {
        T::read_from_bytes(&self.receive().await).expect("response shape")
    }

    async fn connect(&mut self) {
        self.pipe
            .send(wire::VersionRequest::new(wire::ProtocolVersion::RS5).as_bytes())
            .await
            .unwrap();
        let response: wire::VersionResponse = self.response().await;
        assert_eq!(response.version_accepted.0, 1);
        let battery: wire::BatteryStatusNotification = self.response().await;
        assert!(battery.flags.ac_online());
        assert!(battery.flags.battery_present());
        assert!(battery.flags.charging());
        assert_eq!(battery.remaining_capacity, 950);
    }

    async fn request<T: FromBytes>(&mut self, request: &[u8]) -> T {
        self.pipe.send(request).await.unwrap();
        self.response().await
    }

    async fn barrier(&mut self) {
        let _: wire::TimeResponse = self.request(wire::TimeRequest::new().as_bytes()).await;
    }
}
