// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Additional unit tests for PCI Type 0/1 config space emulation and BARs.

use super::*;
use crate::capabilities::extended::acs::AcsExtendedCapability;
use crate::capabilities::msi_cap::MsiCapability;
use crate::capabilities::pci_express::PciExpressCapability;
use crate::capabilities::read_only::ReadOnlyCapability;
use crate::msi::MsiConnection;
use crate::spec::caps::pci_express::DevicePortType;
use crate::spec::hwid::ClassCode;
use crate::spec::hwid::ProgrammingInterface;
use crate::spec::hwid::Subclass;
use crate::test_helpers::TestCfgAccess;
use crate::test_helpers::TestPciInterruptController;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use chipset_device::pci::PciConfigByteEnable;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use test_with_tracing::test;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveRestore;

fn type0_hw_ids() -> HardwareIds {
    HardwareIds {
        vendor_id: 0x1111,
        device_id: 0x2222,
        revision_id: 1,
        prog_if: ProgrammingInterface::NONE,
        sub_class: Subclass::NONE,
        base_class: ClassCode::UNCLASSIFIED,
        type0_sub_vendor_id: 0x3333,
        type0_sub_system_id: 0x4444,
    }
}

fn type1_hw_ids() -> HardwareIds {
    HardwareIds {
        vendor_id: 0x1111,
        device_id: 0x2222,
        revision_id: 1,
        prog_if: ProgrammingInterface::NONE,
        sub_class: Subclass::BRIDGE_PCI_TO_PCI,
        base_class: ClassCode::BRIDGE,
        type0_sub_vendor_id: 0,
        type0_sub_system_id: 0,
    }
}

fn create_type0(
    caps: Vec<Box<dyn PciCapability>>,
    ext_caps: Vec<Box<dyn PciExtendedCapability>>,
) -> ConfigSpaceType0Emulator {
    ConfigSpaceType0Emulator::new(type0_hw_ids(), caps, ext_caps, DeviceBars::new())
}

fn create_type1(
    caps: Vec<Box<dyn PciCapability>>,
    ext_caps: Vec<Box<dyn PciExtendedCapability>>,
) -> ConfigSpaceType1Emulator {
    ConfigSpaceType1Emulator::new(type1_hw_ids(), caps, ext_caps)
}

fn assert_capability_checkpoint<T>(
    create: impl FnOnce(Vec<Box<dyn PciCapability>>, Vec<Box<dyn PciExtendedCapability>>) -> T,
    reset: fn(&mut T),
) where
    T: TestCfgAccess
        + SaveRestore<SavedState = <ConfigSpaceType0Emulator as SaveRestore>::SavedState>,
{
    let connection = MsiConnection::new();
    let controller = TestPciInterruptController::new();
    connection.connect(controller.signal_msi());
    let msi = MsiCapability::new(0, true, false, &connection.target());
    let interrupt = msi.interrupt().unwrap();
    let mut emulator = create(
        vec![
            Box::new(msi),
            Box::new(ReadOnlyCapability::new("vendor", 0u32)),
            Box::new(PciExpressCapability::new(DevicePortType::RootPort, None)),
        ],
        vec![Box::new(AcsExtendedCapability::new())],
    );
    emulator.write_u32(0x44, 0xfee03000);
    emulator.write_u32(0x48, 1);
    emulator.write_u32(0x4c, 0x71);
    emulator.write_u32(0x40, 0x00010000);
    emulator.write_u32(0x104, 0x005f0000);
    assert_eq!(emulator.read_u32(0x104) >> 16, 0x005f);
    let mut saved = emulator.save().unwrap();
    saved.capabilities.reverse();
    reset(&mut emulator);
    interrupt.deliver();
    assert_eq!(controller.get_next_interrupt(), None);
    assert_eq!(emulator.read_u32(0x104) >> 16, 0);
    emulator.restore(saved).unwrap();
    assert_eq!(emulator.read_u32(0x44), 0xfee03000);
    assert_eq!(emulator.read_u32(0x48), 1);
    assert_eq!(emulator.read_u32(0x4c), 0x71);
    assert_eq!(emulator.read_u32(0x104) >> 16, 0x005f);
    assert_eq!(controller.get_next_interrupt(), Some((0x1fee03000, 0x71)));
    interrupt.deliver();
    assert_eq!(controller.get_next_interrupt(), Some((0x1fee03000, 0x71)));
    assert_eq!(controller.get_next_interrupt(), None);
}

// Test: Restore reordered capability state on a Type 0 device.
// Expected: Reset stops delivery; restore recovers ACS controls and MSI route.
#[test]
fn type0_checkpoint_restores_capabilities_by_label_and_actual_delivery() {
    assert_capability_checkpoint(create_type0, ConfigSpaceType0Emulator::reset);
}

// Test: Restore reordered capability state on a Type 1 bridge.
// Expected: Reset stops delivery; restore recovers ACS controls and MSI route.
#[test]
fn type1_checkpoint_restores_capabilities_by_label_and_actual_delivery() {
    assert_capability_checkpoint(create_type1, ConfigSpaceType1Emulator::reset);
}

fn assert_invalid_checkpoints<T>(mut emulator: T)
where
    T: SaveRestore<SavedState = <ConfigSpaceType0Emulator as SaveRestore>::SavedState>,
{
    for kind in 0..3 {
        let mut saved = emulator.save().unwrap();
        if kind == 2 {
            saved.command = u16::MAX;
        } else {
            let mut capability = ReadOnlyCapability::new("absent", 0u32);
            let blob = vmcore::save_restore::ProtobufSaveRestore::save(&mut capability).unwrap();
            let entries = if kind == 0 {
                &mut saved.capabilities
            } else {
                &mut saved.extended_capabilities
            };
            entries.push(("absent".into(), blob));
        }
        let error = emulator.restore(saved).unwrap_err();
        let RestoreError::InvalidSavedState(error) = error else {
            panic!("expected invalid saved state, got {error:?}");
        };
        if kind < 2 {
            assert!(error.to_string().contains("absent"), "{error}");
        }
    }
}

// Test: Restore Type 0 state with unknown capabilities or invalid command bits.
// Expected: Invalid state is rejected; unknown capabilities name the label.
#[test]
fn type0_rejects_unknown_capabilities_and_invalid_commands() {
    assert_invalid_checkpoints(create_type0(vec![], vec![]));
}

// Test: Restore Type 1 state with unknown capabilities or invalid command bits.
// Expected: Invalid state is rejected; unknown capabilities name the label.
#[test]
fn type1_rejects_unknown_capabilities_and_invalid_commands() {
    assert_invalid_checkpoints(create_type1(vec![], vec![]));
}

fn assert_byte_enabled_entry_points<T: TestCfgAccess>(
    mut emulator: T,
    read: fn(&T, u16, ByteEnabledDwordRead<'_>) -> IoResult,
    write: fn(&mut T, u16, ByteEnabledDwordWrite) -> IoResult,
) {
    let lo_mask = PciConfigByteEnable::from_offset_len(4, 1).unwrap();
    write(&mut emulator, 4, ByteEnabledDwordWrite::new(2, lo_mask)).unwrap();
    let hi_mask = PciConfigByteEnable::from_offset_len(5, 1).unwrap();
    write(&mut emulator, 4, ByteEnabledDwordWrite::new(0, hi_mask)).unwrap();
    let mut value = 0;
    read(
        &emulator,
        4,
        ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
    )
    .unwrap();
    assert_eq!(value & 0xffff, 2);
    for offset in [1, 0x1000, 0xfffc] {
        let mut unchanged = 0xdeadbeef;
        let read_result = read(
            &emulator,
            offset,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut unchanged),
        );
        let write_result = write(
            &mut emulator,
            offset,
            ByteEnabledDwordWrite::with_all_bytes_enabled(u32::MAX),
        );
        for result in [read_result, write_result] {
            if offset == 1 {
                assert!(matches!(result, IoResult::Err(IoError::UnalignedAccess)));
            } else {
                assert!(matches!(result, IoResult::Err(IoError::InvalidRegister)));
            }
        }
        assert_eq!(unchanged, 0xdeadbeef);
        assert_eq!(emulator.read_u32(4) & 0xffff, 2);
    }
}

// Test: Exercise multifunction Type 0 byte-enabled access at valid/bad offsets.
// Expected: Header identity and masks hold; bad offsets fail without mutation.
#[test]
fn type0_byte_enabled_access_preserves_masks_and_rejects_invalid_offsets() {
    let emulator = create_type0(vec![], vec![]).with_multi_function_bit(true);
    assert_eq!(emulator.read_u32(0x0c) & 0x00ff0000, 0x00800000);
    assert_byte_enabled_entry_points(
        emulator,
        ConfigSpaceType0Emulator::read_byte_enabled,
        ConfigSpaceType0Emulator::write_byte_enabled,
    );
}

// Test: Exercise multifunction Type 1 byte-enabled access at valid/bad offsets.
// Expected: Header identity and masks hold; bad offsets fail without mutation.
#[test]
fn type1_byte_enabled_access_preserves_masks_and_rejects_invalid_offsets() {
    let emulator = create_type1(vec![], vec![]).with_multi_function_bit(true);
    assert_eq!(emulator.read_u32(0x0c) & 0x00ff0000, 0x00810000);
    assert_byte_enabled_entry_points(
        emulator,
        ConfigSpaceType1Emulator::read_byte_enabled,
        ConfigSpaceType1Emulator::write_byte_enabled,
    );
}

struct InterceptBar {
    len: u64,
    addr: Option<u64>,
    mapped: Arc<AtomicBool>,
}

impl ControlMmioIntercept for InterceptBar {
    fn region_name(&self) -> &str {
        "bar0"
    }
    fn map(&mut self, addr: u64) {
        self.addr = Some(addr);
        self.mapped.store(true, Ordering::SeqCst);
    }
    fn unmap(&mut self) {
        assert!(self.addr.is_some(), "unmap called while not mapped");
        self.addr = None;
        self.mapped.store(false, Ordering::SeqCst);
    }
    fn addr(&self) -> Option<u64> {
        self.addr
    }
    fn len(&self) -> u64 {
        self.len
    }
    fn offset_of(&self, addr: u64) -> Option<u64> {
        let base = self.addr?;
        (base..base + self.len).contains(&addr).then(|| addr - base)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum SharedBarCall {
    Map(u64, bool),
    Unmap,
}

struct TrackingSharedBar {
    calls: Arc<parking_lot::Mutex<Vec<SharedBarCall>>>,
    fail_mapping: bool,
}

impl MappableGuestMemory for TrackingSharedBar {
    fn map_to_guest(&mut self, gpa: u64, writable: bool) -> std::io::Result<()> {
        self.calls.lock().push(SharedBarCall::Map(gpa, writable));
        if self.fail_mapping {
            Err(std::io::Error::other("injected BAR mapping failure"))
        } else {
            Ok(())
        }
    }

    fn unmap_from_guest(&mut self) {
        self.calls.lock().push(SharedBarCall::Unmap);
    }
}

fn assert_bar_lifecycle(fail_mapping: bool) {
    let intercepted = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let bars = DeviceBars::new()
        .bar0(
            0x1000,
            BarMemoryKind::Intercept(Box::new(InterceptBar {
                len: 0x1000,
                addr: None,
                mapped: intercepted.clone(),
            })),
        )
        .bar2(
            0x2000,
            BarMemoryKind::SharedMem(Box::new(TrackingSharedBar {
                calls: calls.clone(),
                fail_mapping,
            })),
        )
        .bar4(0x4000, BarMemoryKind::Dummy);
    let mut emulator = ConfigSpaceType0Emulator::new(type0_hw_ids(), vec![], vec![], bars);
    for (offset, value) in [
        (0x10, 0x80000000),
        (0x18, 0x90000000),
        (0x1c, 1),
        (0x20, 0xa0000000),
        (0x24, 2),
    ] {
        emulator.write_u32(offset, value);
    }
    assert_eq!(emulator.bar_address(0), None);
    assert_eq!(emulator.find_bar(0x80000000), None);
    emulator.write_u32(4, 2);
    assert!(intercepted.load(Ordering::SeqCst));
    assert_eq!(*calls.lock(), [SharedBarCall::Map(0x190000000, true)]);
    for (bar, base, len) in [
        (0, 0x80000000, 0x1000),
        (2, 0x190000000, 0x2000),
        (4, 0x2a0000000, 0x4000),
    ] {
        assert_eq!(emulator.bar_address(bar), Some(base));
        assert_eq!(emulator.find_bar(base), Some((bar, 0)));
        assert_eq!(emulator.find_bar(base + len - 1), Some((bar, len - 1)));
        assert_eq!(emulator.find_bar(base + len), None);
    }
    assert_eq!(emulator.bar_address(1), None);
    emulator.write_u32(0x10, 0x81000000);
    assert_eq!(emulator.read_u32(0x10) & !0xf, 0x80000000);
    emulator.write_u32(4, 0);
    assert!(!intercepted.load(Ordering::SeqCst));
    assert_eq!(
        *calls.lock(),
        [SharedBarCall::Map(0x190000000, true), SharedBarCall::Unmap]
    );
    assert_eq!(emulator.find_bar(0x80000000), None);
    assert_eq!(emulator.bar_address(0), None);
    emulator.write_u32(0x10, 0x81000000);
    emulator.write_u32(4, 2);
    assert_eq!(emulator.bar_address(0), Some(0x81000000));
    assert!(intercepted.load(Ordering::SeqCst));
    emulator.reset();
    assert!(!intercepted.load(Ordering::SeqCst));
    assert_eq!(emulator.bar_address(0), None);
}

// Test: Enable, disable, reprogram, and reset intercept/shared/dummy BARs.
// Expected: Mapping calls and lookups follow decoding; active writes ignored.
#[test]
fn bar_mapping_lifecycle_tracks_decoding_and_reprogramming() {
    assert_bar_lifecycle(false);
}

// Test: Enable a device whose shared BAR fails to map beside other BARs.
// Expected: Map failure does not abort other BARs, decoding, or reset cleanup.
#[test]
fn failed_shared_bar_mapping_does_not_abort_other_bar_lifecycle() {
    assert_bar_lifecycle(true);
}

// Test: Read chained capability headers with full and single-byte enables.
// Expected: Next pointers chain; disabled lanes keep caller sentinel bytes.
#[test]
fn capability_chain_pointers_preserve_disabled_byte_lanes() {
    let emulator = create_type0(
        vec![
            Box::new(ReadOnlyCapability::new("first", 0xaabb0009u32)),
            Box::new(ReadOnlyCapability::new("last", 0x11220009u32)),
        ],
        vec![],
    );
    assert_eq!(emulator.read_u32(0x34), 0x40);
    assert_eq!(emulator.read_u32(0x40), 0xaabb4409);
    assert_eq!(emulator.read_u32(0x44), 0x11220009);
    for (offset, mask, expected) in [
        (0x40, PciConfigByteEnable::BYTE1, 0xdead44ef),
        (0x44, PciConfigByteEnable::BYTE1, 0xdead00ef),
        (0x40, PciConfigByteEnable::BYTE0, 0xdeadbe09),
        (0x40, PciConfigByteEnable::HIGH_WORD, 0xaabbbeef),
    ] {
        let mut value = 0xdeadbeef;
        emulator
            .read_byte_enabled(offset, ByteEnabledDwordRead::new(&mut value, mask))
            .unwrap();
        assert_eq!(value, expected);
    }
}

// Test: Write read-only Type 0 header fields after programming latency and IRQ.
// Expected: Subsystem IDs, reserved fields, header type, and latency hold.
#[test]
fn type0_header_identity_and_reserved_registers_ignore_writes() {
    let mut emulator = create_type0(vec![], vec![]);
    emulator.write_u32(0x3c, 0x00550042);
    for (offset, expected) in [
        (0x0c, 0x5500),
        (0x28, 0),
        (0x2c, 0x44443333),
        (0x30, 0),
        (0x38, 0),
    ] {
        assert_eq!(emulator.read_u32(offset), expected);
        emulator.write_u32(offset, u32::MAX);
        assert_eq!(emulator.read_u32(offset), expected);
    }
    assert_eq!(emulator.read_u32(0x3c), 0x00550042);
}

// Test: Observe bridge bus-range handle across writes, reset, restore, invert.
// Expected: Handle tracks every update; inverted range contains no buses.
#[test]
fn bridge_bus_range_handle_tracks_writes_reset_and_restore() {
    let mut emulator = create_type1(vec![], vec![]);
    let handle = emulator.bus_range();
    emulator.write_u32(0x18, 0x00341200);
    assert_eq!(handle.bus_range(), (0x12, 0x34));
    assert!(handle.contains_bus(0x12));
    assert!(handle.contains_bus(0x34));
    assert!(!handle.contains_bus(0x35));
    let saved = emulator.save().unwrap();
    emulator.reset();
    assert_eq!(handle.bus_range(), (0, 0));
    emulator.restore(saved).unwrap();
    assert_eq!(handle.bus_range(), (0x12, 0x34));
    emulator.write_u32(0x18, 0x00102000);
    assert_eq!(handle.bus_range(), (0x20, 0x10));
    for bus in 0x10..=0x20 {
        assert!(!handle.contains_bus(bus));
    }
}
