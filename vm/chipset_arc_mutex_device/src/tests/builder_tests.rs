// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for chipset service validation, PCI BDF policy, and finalize.

use super::*;
use crate::device::ArcMutexChipsetDeviceBuilder;
use crate::device::ArcMutexChipsetServicesFinalize;
use crate::services::*;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use chipset_device::pci::PciConfigSpace;
use chipset_device::pio::ControlPortIoIntercept;
use chipset_device::pio::PortIoIntercept;
use chipset_device::pio::RegisterPortIoIntercept;
use chipset_device::poll_device::PollDevice;
use closeable_mutex::CloseableMutex;
use parking_lot::Mutex;
use std::cell::Cell;
use std::sync::Arc;

#[derive(Debug, PartialEq, Eq)]
enum Call {
    Region(String, u16),
    Map(u16),
    Pci(u8, u8, u8),
    Poll,
    Finalize(String),
}
type Calls = Arc<Mutex<Vec<Call>>>;

struct Services {
    calls: Calls,
    enabled: [bool; 3],
    used: [Cell<bool>; 3],
}
struct Meta;
impl ChipsetServicesMeta for Meta {
    type RegisterMmioIntercept = Unimplemented;
    type RegisterPortIoIntercept = PortRegistrar;
}
impl ChipsetServices for Services {
    type M = Meta;
    fn supports_pio(&mut self) -> Option<&mut dyn PortIoInterceptServices<M = Meta>> {
        self.enabled[0].then_some(self)
    }
    fn supports_pci(&mut self) -> Option<&mut dyn PciConfigSpaceServices<M = Meta>> {
        self.enabled[1].then_some(self)
    }
    fn supports_poll_device(&mut self) -> Option<&mut dyn PollDeviceServices<M = Meta>> {
        self.enabled[2].then_some(self)
    }
}
impl PortIoInterceptServices for Services {
    fn register_pio(&self) -> PortRegistrar {
        self.used[0].set(true);
        PortRegistrar(self.calls.clone())
    }
    fn is_being_used(&self) -> bool {
        self.used[0].get()
    }
}
impl PciConfigSpaceServices for Services {
    fn register_static_pci(&mut self, bus: u8, device: u8, function: u8) {
        self.used[1].set(true);
        self.calls.lock().push(Call::Pci(bus, device, function));
    }
    fn is_being_used(&self) -> bool {
        self.used[1].get()
    }
}
impl PollDeviceServices for Services {
    fn register_poll(&mut self) {
        self.used[2].set(true);
        self.calls.lock().push(Call::Poll);
    }
    fn is_being_used(&self) -> bool {
        self.used[2].get()
    }
}
impl<T> ArcMutexChipsetServicesFinalize<T> for Services {
    fn finalize(self, _device: &Arc<CloseableMutex<T>>, name: Arc<str>) {
        self.calls.lock().push(Call::Finalize(name.to_string()));
    }
}
struct PortRegistrar(Calls);
struct PortRegion {
    calls: Calls,
    label: String,
    len: u16,
    addr: Option<u16>,
}
impl RegisterPortIoIntercept for PortRegistrar {
    fn new_io_region(&mut self, label: &str, len: u16) -> Box<dyn ControlPortIoIntercept> {
        self.0.lock().push(Call::Region(label.to_owned(), len));
        Box::new(PortRegion {
            calls: self.0.clone(),
            label: label.to_owned(),
            len,
            addr: None,
        })
    }
}
impl ControlPortIoIntercept for PortRegion {
    fn region_name(&self) -> &str {
        &self.label
    }
    fn map(&mut self, addr: u16) {
        self.addr = Some(addr);
        self.calls.lock().push(Call::Map(addr));
    }
    fn unmap(&mut self) {
        self.addr = None;
    }
    fn addr(&self) -> Option<u16> {
        self.addr
    }
    fn len(&self) -> u16 {
        self.len
    }
    fn offset_of(&self, addr: u16) -> Option<u16> {
        addr.checked_sub(self.addr?)
            .filter(|offset| *offset < self.len)
    }
}
struct BusDevice {
    enabled: [bool; 3],
    suggested: Option<(u8, u8, u8)>,
}
impl ChipsetDevice for BusDevice {
    fn supports_pio(&mut self) -> Option<&mut dyn PortIoIntercept> {
        self.enabled[0].then_some(self)
    }
    fn supports_pci(&mut self) -> Option<&mut dyn PciConfigSpace> {
        self.enabled[1].then_some(self)
    }
    fn supports_poll_device(&mut self) -> Option<&mut dyn PollDevice> {
        self.enabled[2].then_some(self)
    }
}
impl PortIoIntercept for BusDevice {
    fn io_read(&mut self, _addr: u16, _data: &mut [u8]) -> IoResult {
        IoResult::Ok
    }
    fn io_write(&mut self, _addr: u16, _data: &[u8]) -> IoResult {
        IoResult::Ok
    }
    fn get_static_regions(&mut self) -> &[(&str, RangeInclusive<u16>)] {
        &[("ports", 0x80..=0x83)]
    }
}
impl PciConfigSpace for BusDevice {
    fn pci_cfg_read(&mut self, _offset: u16, _value: ByteEnabledDwordRead<'_>) -> IoResult {
        IoResult::Ok
    }
    fn pci_cfg_write(&mut self, _offset: u16, _value: ByteEnabledDwordWrite) -> IoResult {
        IoResult::Ok
    }
    fn suggested_bdf(&mut self) -> Option<(u8, u8, u8)> {
        self.suggested
    }
}
impl PollDevice for BusDevice {
    fn poll_device(&mut self, _cx: &mut std::task::Context<'_>) {}
}

fn builder(calls: Calls, enabled: [bool; 3]) -> ArcMutexChipsetDeviceBuilder<Services, BusDevice> {
    ArcMutexChipsetDeviceBuilder::new("bus-device".into(), |_device, _name| Services {
        calls,
        enabled,
        used: Default::default(),
    })
}

// Test: Build PCI devices with suggested, explicit, or overridden addresses.
// Expected: Explicit addresses override suggestions and register exact BDFs.
#[test]
fn pci_address_policy_registers_selected_bdf() {
    for (suggested, override_bdf, expected) in [
        (Some((1, 2, 3)), None, (1, 2, 3)),
        (None, Some((4, 5, 6)), (4, 5, 6)),
        (Some((1, 2, 3)), Some((4, 5, 6)), (4, 5, 6)),
    ] {
        let calls = Calls::default();
        let mut b = builder(calls.clone(), [false, true, false]);
        if let Some((bus, dev, func)) = override_bdf {
            b = b.with_pci_addr(bus, dev, func);
        }
        let _dev = b
            .add(|_| BusDevice {
                enabled: [false, true, false],
                suggested,
            })
            .unwrap();
        assert_eq!(
            *calls.lock(),
            [
                Call::Pci(expected.0, expected.1, expected.2),
                Call::Finalize("bus-device".into()),
            ]
        );
    }
}

// Test: Build PCI devices with no BDF or with externally managed PCI.
// Expected: Missing BDF fails without finalize; external PCI bypasses bus
// registration while still finalizing.
#[test]
fn pci_missing_address_fails_and_external_pci_bypasses_bus() {
    let calls = Calls::default();
    let result = builder(calls.clone(), [false, true, false]).add(|_| BusDevice {
        enabled: [false, true, false],
        suggested: None,
    });
    let error = result.err().expect("missing PCI address accepted");
    assert_eq!(
        error.source().unwrap().to_string(),
        "no pci bus address provided"
    );
    assert!(calls.lock().is_empty());

    let _dev = builder(calls.clone(), [false; 3])
        .with_external_pci()
        .add(|_| BusDevice {
            enabled: [false, true, false],
            suggested: None,
        })
        .unwrap();
    assert_eq!(*calls.lock(), [Call::Finalize("bus-device".into())]);
}

// Test: Build a device advertising static PIO and polling support.
// Expected: Inclusive static ports map length 4 at base and poll registers
// before finalize.
#[test]
fn static_pio_and_poll_services_register_before_finalize() {
    let calls = Calls::default();
    let _dev = builder(calls.clone(), [true, false, true])
        .add(|_| BusDevice {
            enabled: [true, false, true],
            suggested: None,
        })
        .unwrap();
    assert_eq!(
        *calls.lock(),
        [
            Call::Region("ports".into(), 4),
            Call::Map(0x80),
            Call::Poll,
            Call::Finalize("bus-device".into()),
        ]
    );
}

// Test: Advertise PIO, PCI, or poll on a device when chipset omits support.
// Expected: Each fails with unsupported-chipset error without finalization.
#[test]
fn missing_chipset_service_fails_without_finalize() {
    for index in 0..3 {
        let calls = Calls::default();
        let mut enabled = [false; 3];
        enabled[index] = true;
        let result = builder(calls.clone(), [false; 3]).add(|_| BusDevice {
            enabled,
            suggested: Some((0, 1, 0)),
        });
        let error = result.err().expect("missing service accepted");
        let source = error.source().unwrap().to_string();
        assert!(source.contains("chipset does not support"), "{source}");
        assert!(calls.lock().is_empty());
    }
}

// Test: Request PIO, PCI, or poll services without overriding supports_*.
// Expected: Each fails with override diagnostic and never finalizes.
#[test]
fn unadvertised_device_service_fails_without_finalize() {
    for index in 0..3 {
        let calls = Calls::default();
        let mut enabled = [false; 3];
        enabled[index] = true;
        let result = builder(calls.clone(), enabled).add(|services| {
            match index {
                0 => {
                    let _registrar = services.register_pio();
                }
                1 => services.register_static_pci(0, 1, 0),
                2 => services.register_poll(),
                _ => unreachable!(),
            }
            BusDevice {
                enabled: [false; 3],
                suggested: None,
            }
        });
        let error = result.err().expect("unadvertised service accepted");
        let source = error.source().unwrap().to_string();
        assert!(source.contains("without overriding supports_"), "{source}");
        assert!(!calls.lock().iter().any(|c| matches!(c, Call::Finalize(_))));
    }
}
