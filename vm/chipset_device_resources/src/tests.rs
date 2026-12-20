// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for `ErasedChipsetDevice`, `ResolvedChipsetDevice`, and line
//! sets.

use super::*;
use chipset_device::interrupt::AcknowledgePicInterrupt;
use chipset_device::interrupt::HandleEoi;
use chipset_device::interrupt::LineInterruptTarget;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::mmio::MmioIntercept;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use chipset_device::pci::PciConfigByteEnable;
use chipset_device::pci::PciConfigSpace;
use chipset_device::pio::PortIoIntercept;
use chipset_device::poll_device::PollDevice;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Wake;
use std::task::Waker;
use vmcore::save_restore::AsyncSaveRestore;
use vmcore::save_restore::NoSavedState;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SavedStateBlob;
use vmcore::save_restore::SavedStateRoot;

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
            use tdisp::TdispResourceIsolation::Private;
            use tdisp::TdispResourceIsolation::Shared;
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

#[derive(InspectMut)]
struct LifecycleDevice {
    #[inspect(skip)]
    events: Arc<Mutex<Vec<&'static str>>>,
    #[inspect(skip)]
    mmio_enabled: bool,
    #[inspect(skip)]
    fail_save: bool,
    #[inspect(skip)]
    fail_restore: bool,
}

impl LifecycleDevice {
    fn erased(
        events: Arc<Mutex<Vec<&'static str>>>,
        mmio_enabled: bool,
        fail_save: bool,
        fail_restore: bool,
    ) -> ErasedChipsetDevice {
        ResolvedChipsetDevice::from(Self {
            events,
            mmio_enabled,
            fail_save,
            fail_restore,
        })
        .0
    }
}

impl Drop for LifecycleDevice {
    fn drop(&mut self) {
        self.events.lock().push("drop");
    }
}

impl ChipsetDevice for LifecycleDevice {
    fn supports_mmio(&mut self) -> Option<&mut dyn MmioIntercept> {
        self.mmio_enabled.then_some(self)
    }
}

impl MmioIntercept for LifecycleDevice {
    fn mmio_read(&mut self, addr: u64, data: &mut [u8]) -> IoResult {
        assert_eq!(addr, 0x1003);
        data.copy_from_slice(&[0x81, 0x00, 0xff, 0x27]);
        self.events.lock().push("mmio_read");
        IoResult::Ok
    }

    fn mmio_write(&mut self, addr: u64, data: &[u8]) -> IoResult {
        assert_eq!(addr, 0x1004);
        assert_eq!(data, &[0xab, 0x00, 0xcd]);
        self.events.lock().push("mmio_write");
        IoResult::Ok
    }
}

impl ChangeDeviceState for LifecycleDevice {
    fn start(&mut self) {
        self.events.lock().push("start");
    }

    async fn stop(&mut self) {
        self.events.lock().push("stop");
    }

    async fn reset(&mut self) {
        self.events.lock().push("reset");
    }

    async fn teardown(self) {
        self.events.lock().push("teardown");
    }
}

impl AsyncSaveRestore for LifecycleDevice {
    type SavedState = NoSavedState;

    async fn save(&mut self) -> Result<Self::SavedState, SaveError> {
        self.events.lock().push("save");
        if self.fail_save {
            Err(SaveError::NotSupported)
        } else {
            Ok(NoSavedState)
        }
    }

    async fn restore(&mut self, _: Self::SavedState) -> Result<(), RestoreError> {
        self.events.lock().push("restore");
        if self.fail_restore {
            Err(RestoreError::SavedStateNotSupported)
        } else {
            Ok(())
        }
    }
}

// Test: Access the enabled PIO interface on an erased device.
// Expected: Static regions, valid reads/writes, and typed IoError failures
//       survive erasure and update the underlying register.
#[test]
fn enabled_pio_preserves_routing_data_and_errors() {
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
}

// Test: Access enabled PCI config space and verify shared state with PIO.
// Expected: Suggested BDF, byte-enabled reads/writes, and register errors
//       survive erasure and remain visible through PIO.
#[test]
fn enabled_pci_preserves_lane_masks_and_shared_register() {
    let mut device = RoutedDevice::erased(0xff340012, Arc::default());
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

fn pulse_interrupt_cycle(device: &mut ErasedChipsetDevice, vector: u32) {
    device
        .supports_line_interrupt_target()
        .unwrap()
        .set_irq(vector, true);
    let ack = device.supports_acknowledge_pic_interrupt().unwrap();
    assert_eq!(ack.acknowledge_interrupt(), Some(vector as u8));
    assert_eq!(ack.acknowledge_interrupt(), None);
    device.supports_handle_eoi().unwrap().handle_eoi(vector);
    device
        .supports_line_interrupt_target()
        .unwrap()
        .set_irq(vector, false);
}

// Test: Deliver IRQ transitions, PIC acknowledgments, and EOIs through erased
//       capability interfaces.
// Expected: Boundary vectors reach the device and acknowledgment consumes work.
#[test]
fn enabled_interrupt_interfaces_preserve_dispatch() {
    let events = Arc::default();
    let mut device = RoutedDevice::erased(0, Arc::clone(&events));
    let irq = device.supports_line_interrupt_target().unwrap();
    assert_eq!(irq.valid_lines(), &[0..=255]);
    pulse_interrupt_cycle(&mut device, 0);
    pulse_interrupt_cycle(&mut device, 255);
    assert_eq!(
        *events.lock(),
        [
            Event::Irq(0, true),
            Event::Eoi(0),
            Event::Irq(0, false),
            Event::Irq(255, true),
            Event::Eoi(255),
            Event::Irq(255, false),
        ]
    );
}

// Test: Poll an erased device with a custom counting waker.
// Expected: Poll dispatches to the concrete device and wakes the waker once.
#[test]
fn enabled_poll_interface_wakes_caller_waker() {
    let events = Arc::default();
    let mut device = RoutedDevice::erased(0, Arc::clone(&events));
    let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    device
        .supports_poll_device()
        .unwrap()
        .poll_device(&mut Context::from_waker(&waker));
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    assert_eq!(*events.lock(), [Event::Poll]);
}

// Test: Dispatch valid and rejected guest commands through erased TDISP host.
// Expected: IDs, report payload bytes, and host errors propagate unchanged.
#[test]
fn enabled_tdisp_host_preserves_reports_and_errors() {
    let events = Arc::default();
    let mut device = RoutedDevice::erased(0, Arc::clone(&events));
    let host = device.supports_tdisp_host().unwrap();
    let cmd = tdisp::GuestToHostCommand {
        device_id: 0xfedcba9876543210,
        command: Some(tdisp::Command::GetTdiReport(Default::default())),
    };
    let resp = host.tdisp_handle_guest_command(cmd).unwrap();
    assert_eq!(resp.result, 0);
    assert_eq!((resp.tdi_state_before, resp.tdi_state_after), (2, 3));
    let Some(tdisp::Response::GetTdiReport(report)) = resp.response else {
        panic!("report response was lost");
    };
    assert_eq!(report.report_type, 2);
    assert_eq!(report.report_buffer, [0x81, 0, 0xff, 0x27]);
    let bad = tdisp::GuestToHostCommand {
        device_id: 7,
        command: None,
    };
    let err = host.tdisp_handle_guest_command(bad).unwrap_err();
    assert_eq!(err.to_string(), "expected report command");
    assert_eq!(
        *events.lock(),
        [Event::Host(0xfedcba9876543210), Event::Host(7)]
    );
}

// Test: Query an isolation report through the erased TDISP relay interface.
// Expected: Each BAR and DMA classification propagates without substitution.
#[test]
fn enabled_tdisp_relay_preserves_isolation_report() {
    pal_async::local::block_on(async {
        let events = Arc::default();
        let mut device = RoutedDevice::erased(0, Arc::clone(&events));
        let report = device
            .supports_tdisp_relay()
            .unwrap()
            .tdisp_isolation_report()
            .await;
        let tdisp::TdispIsolationReport::Ready { bars, dma } = report else {
            panic!("ready isolation report was lost");
        };
        use tdisp::TdispResourceIsolation::Private;
        use tdisp::TdispResourceIsolation::Shared;
        assert_eq!(bars, [Private, Shared, Private, Shared, Shared, Private]);
        assert_eq!(dma, Private);
        assert_eq!(*events.lock(), [Event::Relay]);
    });
}

// Test: Save state, restore an explicit blob, reset, and reject a foreign blob.
// Expected: Saved fields match IO, restore updates the register, reset clears
//       it, and invalid restore leaves state intact.
#[test]
fn erased_saved_state_preserves_payload_and_reset_contract() {
    pal_async::local::block_on(async {
        let mut source = RoutedDevice::erased(0x27ff0081, Arc::default());
        let saved = source.save().await.unwrap();
        assert_eq!(saved.parse::<DeviceState>().unwrap().register, 0x27ff0081);

        let mut restored = RoutedDevice::erased(0, Arc::default());
        let blob = SavedStateBlob::new(DeviceState {
            register: 0xdead005a,
        });
        restored.restore(blob).await.unwrap();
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

// Test: Drive the concrete device lifecycle through the type-erased wrapper.
// Expected: Ordered start, stop, reset, and teardown reach the device and drop
//       runs before teardown completes.
#[test]
fn erased_lifecycle_preserves_terminal_cleanup() {
    pal_async::local::block_on(async {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut device = LifecycleDevice::erased(events.clone(), false, false, false);
        ChangeDeviceState::start(&mut device);
        assert_eq!(*events.lock(), ["start"]);
        ChangeDeviceState::stop(&mut device).await;
        ChangeDeviceState::reset(&mut device).await;
        assert_eq!(*events.lock(), ["start", "stop", "reset"]);
        ChangeDeviceState::teardown(device).await;
        assert_eq!(
            *events.lock(),
            ["start", "stop", "reset", "teardown", "drop"]
        );
    });
}

// Test: Save and restore an erased device across success and error cases.
// Expected: Blobs keep their concrete type and typed errors propagate intact.
#[test]
fn erased_save_restore_preserves_blob_type_and_errors() {
    pal_async::local::block_on(async {
        for fail in [false, true] {
            let events = Arc::new(Mutex::new(Vec::new()));
            let mut device = LifecycleDevice::erased(events.clone(), false, fail, fail);
            let save_res = AsyncProtobufSaveRestore::save(&mut device).await;
            if fail {
                assert!(matches!(save_res, Err(SaveError::NotSupported)));
            } else {
                save_res.unwrap().parse::<NoSavedState>().unwrap();
            }
            let blob = SavedStateBlob::new(NoSavedState);
            let restore_res = AsyncProtobufSaveRestore::restore(&mut device, blob).await;
            if fail {
                assert!(matches!(
                    restore_res,
                    Err(RestoreError::SavedStateNotSupported)
                ));
            } else {
                restore_res.unwrap();
            }
            assert_eq!(*events.lock(), ["save", "restore"]);
        }
    });
}

// Test: Query all capability accessors on a device with none enabled.
// Expected: Every optional chipset capability accessor returns None.
#[test]
fn erased_capabilities_preserve_absent_interfaces() {
    let mut absent = LifecycleDevice::erased(Arc::default(), false, false, false);
    assert!(absent.supports_pio().is_none());
    assert!(absent.supports_mmio().is_none());
    assert!(absent.supports_pci().is_none());
    assert!(absent.supports_poll_device().is_none());
    assert!(absent.supports_line_interrupt_target().is_none());
    assert!(absent.supports_handle_eoi().is_none());
    assert!(absent.supports_acknowledge_pic_interrupt().is_none());
    assert!(absent.supports_tdisp_host().is_none());
    assert!(absent.supports_tdisp_relay().is_none());
}

// Test: Perform MMIO reads and writes through an enabled erased endpoint.
// Expected: Addresses, payloads, and surrounding buffer guards stay intact.
#[test]
fn erased_mmio_preserves_addresses_and_payloads() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let mut enabled = LifecycleDevice::erased(events.clone(), true, false, false);
    let endpoint = enabled.supports_mmio().unwrap();
    let mut bytes = [0xcc; 6];
    assert!(matches!(
        endpoint.mmio_read(0x1003, &mut bytes[1..5]),
        IoResult::Ok
    ));
    assert_eq!(bytes, [0xcc, 0x81, 0x00, 0xff, 0x27, 0xcc]);
    assert!(matches!(
        endpoint.mmio_write(0x1004, &[0xab, 0x00, 0xcd]),
        IoResult::Ok
    ));
    assert_eq!(*events.lock(), ["mmio_read", "mmio_write"]);
}

// Test: Use cloned IRQ/GPE/BSP-LINT identifiers as ordered routing-map keys.
// Expected: Platform names select independent targets and clones match keys.
#[test]
fn platform_line_sets_remain_distinct_routing_keys() {
    let routes = BTreeMap::from([
        (IRQ_LINE_SET, 42),
        (GPE0_LINE_SET, 43),
        (BSP_LINT_LINE_SET, 44),
    ]);
    assert_eq!(routes[&IRQ_LINE_SET.clone()], 42);
    assert_eq!(routes[&GPE0_LINE_SET.clone()], 43);
    assert_eq!(routes[&BSP_LINT_LINE_SET.clone()], 44);
    assert_eq!(
        routes
            .iter()
            .map(|(id, target)| (id.name(), *target))
            .collect::<Vec<_>>(),
        [("bsp_lint", 44), ("gpe0", 43), ("irq", 42)]
    );
}
