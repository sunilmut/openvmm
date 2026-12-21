// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Endpoint MMIO, HDM decoder, register-locator, and DVSEC behavior tests.

use crate::CxlComponentRegister;
use crate::CxlRegisterLocatorDvsecExtendedCapability;
use crate::component_registers::CxlHdmDecoderCapability;
use crate::component_registers::CxlHdmDecoderFixedConfig;
use crate::test::CxlTestDevice;
use chipset_device::ChipsetDevice;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::mmio::ControlMmioIntercept;
use chipset_device::mmio::MmioIntercept;
use chipset_device::mmio::RegisterMmioIntercept;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use chipset_device::pci::PciConfigSpace;
use cxl_spec::component_registers::hdm_decoder::*;
use cxl_spec::pci_registers::register_locator_dvsec::CxlRegisterLocatorRegisterBir;
use cxl_spec::pci_registers::register_locator_dvsec::CxlRegisterLocatorRegisterBlockIdentifier;
use pci_core::capabilities::PciExtendedCapability;
use pci_core::test_helpers::read_extended_cap_u32;
use pci_core::test_helpers::write_extended_cap_u32;
use std::future::Future;
use std::pin::pin;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use vmcore::device_state::ChangeDeviceState;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SaveRestore;

const BAR: u64 = 0x1000_0000;
const HDM: u64 = 0x1_0000_0000;
const SIZE: u64 = 256 * 1024 * 1024;

fn poll_ready<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("expected immediately ready future"),
    }
}

struct Registrar;
struct Region {
    name: String,
    len: u64,
    address: Option<u64>,
}

impl RegisterMmioIntercept for Registrar {
    fn new_io_region(&mut self, name: &str, len: u64) -> Box<dyn ControlMmioIntercept> {
        Box::new(Region {
            name: name.into(),
            len,
            address: None,
        })
    }
}

impl ControlMmioIntercept for Region {
    fn region_name(&self) -> &str {
        &self.name
    }
    fn len(&self) -> u64 {
        self.len
    }
    fn addr(&self) -> Option<u64> {
        self.address
    }
    fn map(&mut self, addr: u64) {
        self.address = Some(addr);
    }
    fn unmap(&mut self) {
        self.address = None;
    }
    fn offset_of(&self, addr: u64) -> Option<u64> {
        addr.checked_sub(self.address?)
            .filter(|&offset| offset < self.len)
    }
}

fn config_write(device: &mut CxlTestDevice, offset: u16, value: u32) {
    assert!(matches!(
        device.pci_cfg_write(offset, ByteEnabledDwordWrite::with_all_bytes_enabled(value)),
        IoResult::Ok
    ));
}

fn config_read(device: &mut CxlTestDevice, offset: u16) -> u32 {
    let mut value = 0;
    assert!(matches!(
        device.pci_cfg_read(
            offset,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut value)
        ),
        IoResult::Ok
    ));
    value
}

fn write_register(device: &mut CxlTestDevice, offset: u16, value: u32) {
    assert!(matches!(
        device.mmio_write(BAR + u64::from(offset), &value.to_le_bytes()),
        IoResult::Ok
    ));
}

fn read_register(device: &mut CxlTestDevice, offset: u16) -> u32 {
    let mut bytes = [0; 4];
    assert!(matches!(
        device.mmio_read(BAR + u64::from(offset), &mut bytes),
        IoResult::Ok
    ));
    u32::from_le_bytes(bytes)
}

fn map_bar(device: &mut CxlTestDevice) {
    config_write(device, 0x10, BAR as u32);
    config_write(device, 0x04, 2);
}

fn find_hdm(device: &mut CxlTestDevice) -> u16 {
    // Locate the HDM block through the guest-visible capability directory.
    let directory = cxl_spec::CXL_COMPONENT_REG_RANGE_CACHEMEM_PRIMARY_OFFSET as u16;
    let header = read_register(device, directory);
    let count = (header >> 24) as u16;
    for index in 1..=count {
        let entry = read_register(device, directory + index * 4);
        if entry as u16 == CXL_HDM_DECODER_CAPABILITY_ID {
            return directory + ((entry >> 20) as u16) * 4;
        }
    }
    panic!("HDM capability missing from guest-visible directory");
}

fn set_hdm_global_enable(device: &mut CxlTestDevice, cap: u16, enabled: bool) {
    let bits = CxlHdmDecoderGlobalControlRegister::new()
        .with_hdm_decoder_enable(enabled)
        .into_bits();
    write_register(device, cap + CXL_HDM_DECODER_GLOBAL_CONTROL_OFFSET, bits);
}

fn program_decoder(device: &mut CxlTestDevice, cap: u16, size: u64) {
    let decoder = cap + CXL_HDM_DECODER_BASE_OFFSET;
    write_register(device, decoder + CxlHdmDecoderRegisterOffset::BASE_LOW, 0);
    write_register(
        device,
        decoder + CxlHdmDecoderRegisterOffset::BASE_HIGH,
        (HDM >> 32) as u32,
    );
    write_register(
        device,
        decoder + CxlHdmDecoderRegisterOffset::SIZE_LOW,
        CxlHdmDecoderSizeLowRegister::new()
            .with_memory_size_low((size >> 28) as u8)
            .into_bits(),
    );
    write_register(
        device,
        decoder + CxlHdmDecoderRegisterOffset::SIZE_HIGH,
        (size >> 32) as u32,
    );
    write_register(
        device,
        decoder + CxlHdmDecoderRegisterOffset::DPA_SKIP_LOW,
        0,
    );
    write_register(
        device,
        decoder + CxlHdmDecoderRegisterOffset::DPA_SKIP_HIGH,
        0,
    );
    write_register(
        device,
        decoder + CxlHdmDecoderRegisterOffset::CONTROL,
        CxlHdmDecoderControlRegister::new()
            .with_commit(true)
            .into_bits(),
    );
}

fn setup_enabled_endpoint() -> (CxlTestDevice, u16) {
    let mut device = CxlTestDevice::new(&mut Registrar, SIZE).unwrap();
    device.start();
    map_bar(&mut device);
    let cap = find_hdm(&mut device);
    set_hdm_global_enable(&mut device, cap, true);
    program_decoder(&mut device, cap, SIZE);
    (device, cap)
}

// Test: Construct endpoints with zero, unaligned, and excessive memory sizes.
// Expected: Invalid requests fail with size-specific errors before MMIO setup.
#[test]
fn endpoint_rejects_invalid_memory_sizes() {
    struct RejectRegistration;
    impl RegisterMmioIntercept for RejectRegistration {
        fn new_io_region(&mut self, _: &str, _: u64) -> Box<dyn ControlMmioIntercept> {
            panic!("invalid construction must not register memory")
        }
    }
    for size in [0, 1, SIZE - 1] {
        let err = CxlTestDevice::new(&mut RejectRegistration, size)
            .err()
            .expect("invalid size must fail");
        assert_eq!(
            err.to_string(),
            format!("invalid HDM size {size:#x}; expected non-zero and 256MiB aligned")
        );
    }
    let err = CxlTestDevice::new(&mut RejectRegistration, 5 * 1024 * 1024 * 1024)
        .err()
        .expect("excessive size must fail");
    assert_eq!(
        err.to_string(),
        "HDM size 0x140000000 exceeds test-device limit 0x100000000; reduce --cxl-test mem:<len>"
    );
}

fn assert_invalid_mmio(device: &mut CxlTestDevice, addr: u64) {
    let mut rejected = [0xa5; 4];
    assert!(matches!(
        device.mmio_read(addr, &mut rejected),
        IoResult::Err(IoError::InvalidRegister)
    ));
    assert_eq!(rejected, [0xa5; 4]);
    assert!(matches!(
        device.mmio_write(addr, &[0xff; 4]),
        IoResult::Err(IoError::InvalidRegister)
    ));
}

fn read_mmio_ok<const N: usize>(device: &mut CxlTestDevice, addr: u64) -> [u8; N] {
    let mut bytes = [0xa5; N];
    assert!(matches!(device.mmio_read(addr, &mut bytes), IoResult::Ok));
    bytes
}

fn write_mmio_ok(device: &mut CxlTestDevice, addr: u64, data: &[u8]) {
    assert!(matches!(device.mmio_write(addr, data), IoResult::Ok));
}

// Test: Read/write committed endpoint memory and probe out-of-bounds addresses.
// Expected: In-bounds accesses preserve neighbors; out-of-bounds fail cleanly.
#[test]
fn endpoint_memory_obeys_decoder_enable_and_bounds() {
    let (mut device, _cap) = setup_enabled_endpoint();
    assert!(device.supports_mmio().is_some() && device.supports_pci().is_some());
    assert_eq!(config_read(&mut device, 0), 0xc102_1414);
    assert!(matches!(device.save(), Err(SaveError::NotSupported)));
    assert_eq!(read_mmio_ok::<4>(&mut device, HDM), [0; 4]);
    write_mmio_ok(&mut device, HDM + 7, &[1, 2, 3, 4]);
    assert_eq!(read_mmio_ok::<4>(&mut device, HDM + 7), [1, 2, 3, 4]);
    for addr in [HDM - 1, HDM + SIZE - 2, u64::MAX] {
        assert_invalid_mmio(&mut device, addr);
    }
    assert_eq!(
        read_mmio_ok::<8>(&mut device, HDM + 4),
        [0, 0, 0, 1, 2, 3, 4, 0]
    );
    assert_eq!(read_mmio_ok::<4>(&mut device, HDM + SIZE - 4), [0; 4]);
}

// Test: Stop and reset an endpoint after writing data into its HDM range.
// Expected: Reset unmaps BAR/decoder and zeroes backing RAM upon re-enable.
#[test]
fn endpoint_stop_and_reset_unmaps_and_clears_memory() {
    let (mut device, cap) = setup_enabled_endpoint();
    assert!(matches!(
        device.mmio_write(HDM + 7, &[1, 2, 3, 4]),
        IoResult::Ok
    ));
    set_hdm_global_enable(&mut device, cap, false);
    let mut bytes = [0xa5; 4];
    assert!(matches!(
        device.mmio_read(HDM, &mut bytes),
        IoResult::Err(IoError::InvalidRegister)
    ));
    poll_ready(device.stop());
    poll_ready(device.reset());
    map_bar(&mut device);
    assert!(matches!(
        device.mmio_read(HDM, &mut bytes),
        IoResult::Err(IoError::InvalidRegister)
    ));
    set_hdm_global_enable(&mut device, cap, true);
    assert!(matches!(
        device.mmio_read(HDM + 7, &mut bytes),
        IoResult::Ok
    ));
    assert_eq!(bytes, [0; 4]);
}

// Test: Access holes in the component aperture and commit an oversized decoder.
// Expected: Holes read zero and ignore writes; oversized memory stays unmapped.
#[test]
fn endpoint_ignores_register_holes_and_rejects_oversized_decodes() {
    let mut device = CxlTestDevice::new(&mut Registrar, SIZE).unwrap();
    map_bar(&mut device);
    assert_eq!(read_register(&mut device, 0x100), 0);
    write_register(&mut device, 0x100, u32::MAX);
    assert_eq!(read_register(&mut device, 0x100), 0);
    let cap = find_hdm(&mut device);
    program_decoder(&mut device, cap, 2 * SIZE);
    set_hdm_global_enable(&mut device, cap, true);
    assert!(matches!(
        device.mmio_read(HDM, &mut [0; 4]),
        IoResult::Err(IoError::InvalidRegister)
    ));
}

const DECODER_RW_REGS: [(u16, u32); 6] = [
    (CxlHdmDecoderRegisterOffset::BASE_LOW, 0x3000_0000),
    (CxlHdmDecoderRegisterOffset::BASE_HIGH, 7),
    (CxlHdmDecoderRegisterOffset::SIZE_LOW, 0x1000_0000),
    (CxlHdmDecoderRegisterOffset::SIZE_HIGH, 1),
    (CxlHdmDecoderRegisterOffset::DPA_SKIP_LOW, 0x2000_0000),
    (CxlHdmDecoderRegisterOffset::DPA_SKIP_HIGH, 2),
];

// Test: Program a decoder's address and DPA registers through its aperture.
// Expected: Readback preserves values and rejects unaligned or missing offsets.
#[test]
fn decoder_register_readback_and_invalid_accesses() {
    let mut cap = CxlHdmDecoderCapability::new().unwrap();
    cap.with_decoder_slot(
        CxlHdmDecoderInterleaveGranularity::Bytes256,
        CxlHdmDecoderInterleaveWays::Way1,
    )
    .unwrap();
    for (offset, value) in DECODER_RW_REGS {
        assert!(cap.write_u32(CXL_HDM_DECODER_BASE_OFFSET + offset, value));
        assert_eq!(
            cap.read_u32(CXL_HDM_DECODER_BASE_OFFSET + offset),
            Some(value)
        );
    }
    for offset in [1, cap.len(), CXL_HDM_DECODER_BASE_OFFSET + 0x1c] {
        assert_eq!(cap.read_u32(offset), None);
        assert!(!cap.write_u32(offset, u32::MAX));
    }
    assert_eq!(cap.find_enabled_decoder_for_access(u64::MAX, 1), None);
    assert!(cap.write_u32(CXL_HDM_DECODER_GLOBAL_CONTROL_OFFSET, 2));
    assert_eq!(cap.find_enabled_decoder_for_access(0, 4), None);
    assert_eq!(cap.find_enabled_decoder_for_access(u64::MAX, 1), None);
}

// Test: Write every advertised register-locator DWORD through PCI config.
// Expected: Locator entries remain read-only and preserve 64-bit offsets.
#[test]
fn register_locator_is_read_only_through_the_pci_interface() {
    let mut cap = CxlRegisterLocatorDvsecExtendedCapability::new()
        .with_register_block(
            CxlRegisterLocatorRegisterBir::BAR_10H,
            CxlRegisterLocatorRegisterBlockIdentifier::COMPONENT_REGISTERS,
            0x1234_5678_0000,
        )
        .unwrap();
    for offset in (0..cap.len() as u16 + 8).step_by(4) {
        let before = read_extended_cap_u32(&cap, offset);
        write_extended_cap_u32(&mut cap, offset, !before);
        assert_eq!(read_extended_cap_u32(&cap, offset), before);
    }
    cap.reset();
    assert_eq!(read_extended_cap_u32(&cap, 0x10), 0x1234);
}

// Test: Disable and re-enable a committed decoder after writing memory.
// Expected: Disabled accesses fail without altering data or committed mapping.
#[test]
fn endpoint_decoder_disable_preserves_memory_across_reenable() {
    let (mut device, cap) = setup_enabled_endpoint();
    let address = HDM + SIZE - 4;
    let expected = [0x12, 0x34, 0x56, 0x78];
    assert!(matches!(
        device.mmio_write(address, &expected),
        IoResult::Ok
    ));
    set_hdm_global_enable(&mut device, cap, false);
    let mut bytes = [0xa5; 4];
    assert!(matches!(
        device.mmio_read(address, &mut bytes),
        IoResult::Err(IoError::InvalidRegister)
    ));
    assert_eq!(bytes, [0xa5; 4]);
    assert!(matches!(
        device.mmio_write(address, &[0xff; 4]),
        IoResult::Err(IoError::InvalidRegister)
    ));
    set_hdm_global_enable(&mut device, cap, true);
    assert!(matches!(
        device.mmio_read(address, &mut bytes),
        IoResult::Ok
    ));
    assert_eq!(bytes, expected);
}

const HIGH_RANGE_LOOKUPS: [(u64, usize, Option<(usize, u64)>); 8] = [
    (0x2_1000_0000, 4, Some((0, 0))),
    (0x2_1fff_fffc, 4, Some((0, 0x0fff_fffc))),
    (0x7_3000_0100, 8, Some((1, 0x100))),
    (0x7_3fff_fff8, 8, Some((1, 0x0fff_fff8))),
    (0x2_0fff_fffc, 8, None),
    (0x2_1fff_fffc, 8, None),
    (0x7_4000_0000, 4, None),
    (u64::MAX - 3, 8, None),
];

// Test: Resolve high-address fixed ranges at boundaries and after reset.
// Expected: Full-width offsets match, holes/overflow fail, reset keeps ranges.
#[test]
fn decoder_lookup_preserves_high_addresses_and_peer_ranges_on_reset() {
    let mut cap = CxlHdmDecoderCapability::new().unwrap();
    for base in [0x2_1000_0000, 0x7_3000_0000] {
        cap.with_hdm(CxlHdmDecoderFixedConfig {
            hdm_base: base,
            hdm_size: 0x1000_0000,
            interleave_granularity: CxlHdmDecoderInterleaveGranularity::Bytes256,
            interleave_ways: CxlHdmDecoderInterleaveWays::Way1,
        })
        .unwrap();
    }
    assert!(cap.write_u32(CXL_HDM_DECODER_GLOBAL_CONTROL_OFFSET, 2));
    for (addr, len, exp) in HIGH_RANGE_LOOKUPS {
        assert_eq!(cap.find_enabled_decoder_for_access(addr, len), exp);
    }
    cap.reset();
    assert_eq!(cap.find_enabled_decoder_for_access(0x2_1000_0000, 4), None);
    assert!(cap.write_u32(CXL_HDM_DECODER_GLOBAL_CONTROL_OFFSET, 2));
    assert_eq!(
        cap.find_enabled_decoder_for_access(0x2_1000_0000, 4),
        Some((0, 0))
    );
    assert_eq!(
        cap.find_enabled_decoder_for_access(0x7_3000_0000, 4),
        Some((1, 0))
    );
}
