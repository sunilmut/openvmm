// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use chipset_device::interrupt::{AcknowledgePicInterrupt, HandleEoi, LineInterruptTarget};
use chipset_device::io::{IoError, IoResult};
use chipset_device::pci::{
    ByteEnabledDwordRead, ByteEnabledDwordWrite, PciConfigByteEnable, PciConfigSpace,
};
use chipset_device::pio::PortIoIntercept;
use chipset_device::poll_device::PollDevice;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Wake, Waker};
use test_with_tracing::test;
use vmcore::save_restore::{
    AsyncSaveRestore, NoSavedState, RestoreError, SaveError, SavedStateBlob, SavedStateRoot,
};

#[derive(mesh::payload::Protobuf, SavedStateRoot)]
#[mesh(package = "chipset_device_resources.tests")]
struct DeviceState {
    #[mesh(1)]
    register: u32,
}

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Irq(u32, bool),
    Eoi(u32),
    Poll,
    Host(u64),
    Relay,
}

#[derive(InspectMut)]
struct RoutedDevice {
    register: u32,
    #[inspect(skip)]
    pending: Option<u8>,
    #[inspect(skip)]
    events: Arc<Mutex<Vec<Event>>>,
}

impl RoutedDevice {
    fn erased(register: u32, events: Arc<Mutex<Vec<Event>>>) -> ErasedChipsetDevice {
        ResolvedChipsetDevice::from(Self {
            register,
            pending: None,
            events,
        })
        .0
    }
}

impl ChipsetDevice for RoutedDevice {
    fn supports_pio(&mut self) -> Option<&mut dyn PortIoIntercept> {
        Some(self)
    }

    fn supports_pci(&mut self) -> Option<&mut dyn PciConfigSpace> {
        Some(self)
    }

    fn supports_poll_device(&mut self) -> Option<&mut dyn PollDevice> {
        Some(self)
    }

    fn supports_line_interrupt_target(&mut self) -> Option<&mut dyn LineInterruptTarget> {
        Some(self)
    }

    fn supports_handle_eoi(&mut self) -> Option<&mut dyn HandleEoi> {
        Some(self)
    }

    fn supports_acknowledge_pic_interrupt(&mut self) -> Option<&mut dyn AcknowledgePicInterrupt> {
        Some(self)
    }

    fn supports_tdisp_host(&mut self) -> Option<&mut dyn tdisp::TdispHostDeviceTarget> {
        Some(self)
    }

    fn supports_tdisp_relay(&mut self) -> Option<&mut dyn tdisp::TdispRelayedDeviceTarget> {
        Some(self)
    }
}

impl ChangeDeviceState for RoutedDevice {
    fn start(&mut self) {}

    async fn stop(&mut self) {}

    async fn reset(&mut self) {
        self.register = 0;
        self.pending = None;
    }
}

impl AsyncSaveRestore for RoutedDevice {
    type SavedState = DeviceState;

    async fn save(&mut self) -> Result<DeviceState, SaveError> {
        Ok(DeviceState {
            register: self.register,
        })
    }

    async fn restore(&mut self, state: DeviceState) -> Result<(), RestoreError> {
        self.register = state.register;
        Ok(())
    }
}

impl PortIoIntercept for RoutedDevice {
    fn io_read(&mut self, port: u16, data: &mut [u8]) -> IoResult {
        if port != 0xfffc {
            return IoResult::Err(IoError::InvalidRegister);
        }
        if data.len() != 4 {
            return IoResult::Err(IoError::InvalidAccessSize);
        }
        data.copy_from_slice(&self.register.to_le_bytes());
        IoResult::Ok
    }

    fn io_write(&mut self, port: u16, data: &[u8]) -> IoResult {
        if port != 0xfffc {
            return IoResult::Err(IoError::InvalidRegister);
        }
        let Ok(bytes) = data.try_into() else {
            return IoResult::Err(IoError::InvalidAccessSize);
        };
        self.register = u32::from_le_bytes(bytes);
        IoResult::Ok
    }

    fn get_static_regions(&mut self) -> &[(&str, RangeInclusive<u16>)] {
        &[("register", 0xfffc..=0xffff)]
    }
}

impl PciConfigSpace for RoutedDevice {
    fn pci_cfg_read(&mut self, offset: u16, mut value: ByteEnabledDwordRead<'_>) -> IoResult {
        if offset != 0xffc {
            return IoResult::Err(IoError::InvalidRegister);
        }
        value.set(self.register);
        IoResult::Ok
    }

    fn pci_cfg_write(&mut self, offset: u16, value: ByteEnabledDwordWrite) -> IoResult {
        if offset != 0xffc {
            return IoResult::Err(IoError::InvalidRegister);
        }
        value.merge_into(&mut self.register);
        IoResult::Ok
    }

    fn suggested_bdf(&mut self) -> Option<(u8, u8, u8)> {
        Some((0x81, 0x1f, 7))
    }
}

impl LineInterruptTarget for RoutedDevice {
    fn set_irq(&mut self, vector: u32, high: bool) {
        self.events.lock().push(Event::Irq(vector, high));
        self.pending = high.then_some(vector as u8);
    }

    fn valid_lines(&self) -> &[RangeInclusive<u32>] {
        &[0..=255]
    }
}

impl AcknowledgePicInterrupt for RoutedDevice {
    fn acknowledge_interrupt(&mut self) -> Option<u8> {
        self.pending.take()
    }
}

impl HandleEoi for RoutedDevice {
    fn handle_eoi(&mut self, vector: u32) {
        self.events.lock().push(Event::Eoi(vector));
    }
}

impl PollDevice for RoutedDevice {
    fn poll_device(&mut self, cx: &mut Context<'_>) {
        self.events.lock().push(Event::Poll);
        cx.waker().wake_by_ref();
    }
}

impl tdisp::TdispHostDeviceTarget for RoutedDevice {
    fn tdisp_handle_guest_command(
        &mut self,
        command: tdisp::GuestToHostCommand,
    ) -> anyhow::Result<tdisp::GuestToHostResponse> {
        self.events.lock().push(Event::Host(command.device_id));
        anyhow::ensure!(
            matches!(command.command, Some(tdisp::Command::GetTdiReport(_))),
            "expected report command"
        );
        Ok(tdisp::GuestToHostResponse {
            result: 0,
            tdi_state_before: 2,
            tdi_state_after: 3,
            response: Some(tdisp::Response::GetTdiReport(
                tdisp::TdispCommandResponseGetTdiReport {
                    report_type: 2,
                    report_buffer: vec![0x81, 0, 0xff, 0x27],
                },
            )),
        })
    }
}

impl tdisp::TdispRelayedDeviceTarget for RoutedDevice {
    fn tdisp_isolation_report(
        &mut self,
    ) -> std::pin::Pin<Box<dyn Future<Output = tdisp::TdispIsolationReport> + Send + 'static>> {
        self.events.lock().push(Event::Relay);
        Box::pin(async {
            use tdisp::TdispResourceIsolation::{Private, Shared};
            tdisp::TdispIsolationReport::Ready {
                bars: [Private, Shared, Private, Shared, Shared, Private],
                dma: Private,
            }
        })
    }
}

struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn read_register(device: &mut ErasedChipsetDevice) -> u32 {
    let mut value = 0;
    device
        .supports_pci()
        .unwrap()
        .pci_cfg_read(
            0xffc,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
        )
        .unwrap();
    value
}

// Test: Access enabled PIO and PCI interfaces after erasing the device.
// Expected: Static routing, addresses, lane masks, binary buffers and typed
//       failures survive; both interfaces access the same concrete register.
#[test]
fn enabled_io_preserves_routing_data_and_errors() {
    let mut device = RoutedDevice::erased(0x27ff0081, Arc::default());
    let pio = device.supports_pio().unwrap();
    assert_eq!(pio.get_static_regions(), &[("register", 0xfffc..=0xffff)]);
    let mut bytes = [0xcc; 6];
    pio.io_read(0xfffc, &mut bytes[1..5]).unwrap();
    assert_eq!(bytes, [0xcc, 0x81, 0, 0xff, 0x27, 0xcc]);
    assert!(matches!(
        pio.io_read(0xfffb, &mut bytes[1..5]),
        IoResult::Err(IoError::InvalidRegister)
    ));
    assert!(matches!(
        pio.io_write(0xfffc, &[1, 2, 3]),
        IoResult::Err(IoError::InvalidAccessSize)
    ));
    assert_eq!(bytes, [0xcc, 0x81, 0, 0xff, 0x27, 0xcc]);
    pio.io_write(0xfffc, &[0x12, 0, 0x34, 0xff]).unwrap();
    assert_eq!(read_register(&mut device), 0xff340012);

    let pci = device.supports_pci().unwrap();
    assert_eq!(pci.suggested_bdf(), Some((0x81, 0x1f, 7)));
    let mut value = 0xaaaaaaaa;
    pci.pci_cfg_read(
        0xffc,
        ByteEnabledDwordRead::new(&mut value, PciConfigByteEnable::HIGH_WORD),
    )
    .unwrap();
    assert_eq!(value, 0xff34aaaa);
    pci.pci_cfg_write(
        0xffc,
        ByteEnabledDwordWrite::new(0x56, PciConfigByteEnable::BYTE0),
    )
    .unwrap();
    assert!(matches!(
        pci.pci_cfg_write(0xff8, ByteEnabledDwordWrite::with_all_bytes_enabled(0)),
        IoResult::Err(IoError::InvalidRegister)
    ));
    let mut bytes = [0xcc; 6];
    device
        .supports_pio()
        .unwrap()
        .io_read(0xfffc, &mut bytes[1..5])
        .unwrap();
    assert_eq!(bytes, [0xcc, 0x56, 0, 0x34, 0xff, 0xcc]);
}

// Test: Deliver IRQ transitions, PIC acknowledgments, EOIs and a poll context
//       through the corresponding erased capability interfaces.
// Expected: Boundary vectors and levels reach the same device, acknowledgment
//       consumes pending work, and polling wakes the caller's actual waker once.
#[test]
fn enabled_interrupt_and_poll_interfaces_preserve_dispatch() {
    let events = Arc::default();
    let mut device = RoutedDevice::erased(0, Arc::clone(&events));
    assert_eq!(
        device
            .supports_line_interrupt_target()
            .unwrap()
            .valid_lines(),
        &[0..=255]
    );
    for vector in [0, 255] {
        device
            .supports_line_interrupt_target()
            .unwrap()
            .set_irq(vector, true);
        assert_eq!(
            device
                .supports_acknowledge_pic_interrupt()
                .unwrap()
                .acknowledge_interrupt(),
            Some(vector as u8)
        );
        assert_eq!(
            device
                .supports_acknowledge_pic_interrupt()
                .unwrap()
                .acknowledge_interrupt(),
            None
        );
        device.supports_handle_eoi().unwrap().handle_eoi(vector);
        device
            .supports_line_interrupt_target()
            .unwrap()
            .set_irq(vector, false);
    }
    let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    device
        .supports_poll_device()
        .unwrap()
        .poll_device(&mut Context::from_waker(&waker));
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    assert_eq!(
        *events.lock(),
        [
            Event::Irq(0, true),
            Event::Eoi(0),
            Event::Irq(0, false),
            Event::Irq(255, true),
            Event::Eoi(255),
            Event::Irq(255, false),
            Event::Poll,
        ]
    );
}

// Test: Dispatch a report command, a rejected command and an isolation query
//       through enabled erased TDISP host and relay interfaces.
// Expected: IDs, binary report bytes, typed response fields, host errors and
//       each BAR/DMA classification propagate without substitution.
#[test]
fn enabled_tdisp_interfaces_preserve_reports_and_errors() {
    pal_async::local::block_on(async {
        let events = Arc::default();
        let mut device = RoutedDevice::erased(0, Arc::clone(&events));
        let host = device.supports_tdisp_host().unwrap();
        let response = host
            .tdisp_handle_guest_command(tdisp::GuestToHostCommand {
                device_id: 0xfedcba9876543210,
                command: Some(tdisp::Command::GetTdiReport(Default::default())),
            })
            .unwrap();
        assert_eq!(response.result, 0);
        assert_eq!(response.tdi_state_before, 2);
        assert_eq!(response.tdi_state_after, 3);
        let Some(tdisp::Response::GetTdiReport(report)) = response.response else {
            panic!("report response was lost");
        };
        assert_eq!(report.report_type, 2);
        assert_eq!(report.report_buffer, [0x81, 0, 0xff, 0x27]);
        let error = host
            .tdisp_handle_guest_command(tdisp::GuestToHostCommand {
                device_id: 7,
                command: None,
            })
            .unwrap_err();
        assert_eq!(error.to_string(), "expected report command");

        let report = device
            .supports_tdisp_relay()
            .unwrap()
            .tdisp_isolation_report()
            .await;
        let tdisp::TdispIsolationReport::Ready { bars, dma } = report else {
            panic!("ready isolation report was lost");
        };
        use tdisp::TdispResourceIsolation::{Private, Shared};
        assert_eq!(bars, [Private, Shared, Private, Shared, Shared, Private]);
        assert_eq!(dma, Private);
        assert_eq!(
            *events.lock(),
            [
                Event::Host(0xfedcba9876543210),
                Event::Host(7),
                Event::Relay
            ]
        );
    });
}

// Test: Save nonempty state, restore an independently constructed blob to a
//       fresh device, reset it, and reject a foreign saved-state type.
// Expected: Saved fields match public IO, restore changes the public register,
//       reset clears it, and invalid input leaves the reset register intact.
#[test]
fn erased_saved_state_preserves_payload_and_reset_contract() {
    pal_async::local::block_on(async {
        let mut source = RoutedDevice::erased(0x27ff0081, Arc::default());
        let saved = source.save().await.unwrap();
        assert_eq!(saved.parse::<DeviceState>().unwrap().register, 0x27ff0081);

        let mut restored = RoutedDevice::erased(0, Arc::default());
        restored
            .restore(SavedStateBlob::new(DeviceState {
                register: 0xdead005a,
            }))
            .await
            .unwrap();
        assert_eq!(read_register(&mut restored), 0xdead005a);
        ChangeDeviceState::reset(&mut restored).await;
        assert_eq!(read_register(&mut restored), 0);
        assert!(matches!(
            restored.restore(SavedStateBlob::new(NoSavedState)).await,
            Err(RestoreError::ProtobufDecode(_))
        ));
        assert_eq!(read_register(&mut restored), 0);
        assert_eq!(read_register(&mut source), 0x27ff0081);
    });
}
