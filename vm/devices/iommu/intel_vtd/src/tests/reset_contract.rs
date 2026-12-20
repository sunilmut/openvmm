// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::spec::irte::Irte;
use crate::spec::irte::IrteHi;
use crate::spec::irte::IrteLo;
use crate::spec::irte::SourceValidationType;
use crate::spec::registers::FectlReg;
use crate::spec::registers::FrcdHi;
use crate::spec::registers::GcmdReg;
use crate::spec::registers::GstsReg;
use crate::spec::registers::IectlReg;
use crate::spec::registers::MmioRegister;
use iommu_common::IommuTranslator;
use pal_async::async_test;
use parking_lot::Mutex;
use test_with_tracing::test;
use vmcore::apic::ApicInterrupt;
use vmcore::apic::SignalApicInterrupt;
use vmcore::device_state::ChangeDeviceState;
use x86defs::apic::DeliveryMode as ApicDeliveryMode;
use zerocopy::IntoBytes;

const TEST_MEM_SIZE: usize = 0x4000;
const FIRST_ROOT_ADDR: u32 = 0x1000;
const SECOND_ROOT_ADDR: u32 = 0x2000;
const IRT_TABLE_ADDR: u64 = 0x1000;
const FAULT_MSI_DATA: u32 = 0x5a;
const FAULT_MSI_ADDR: u32 = 0xfee0_1000;
const TEST_DEVICE_ID: u16 = 0x1203;
const TEST_IOVA: u64 = 0x2876;
const REMAPPED_VECTOR: u8 = 0x42;
const REMAPPED_APIC_ID: u32 = 3;
// xAPIC destination sits in bits 15:8 of IRTE.DST.
const REMAPPED_XAPIC_DST: u32 = REMAPPED_APIC_ID << 8;
const INPUT_REMAPPABLE_MSI_ADDR: u64 = 0xfee0_0010;
const INPUT_MSI_DATA: u32 = 0x99;
// Bus range encoding in IRTE.SID: start bus = 0x02 (lo), end bus = 0x05 (hi).
const BUS_RANGE_2_TO_5_SID: u16 = 0x0502;
const ALLOWED_BUS_SOURCES: &[u32] = &[0x0200, 0x03ff, 0x0500, 0x05ff];
const REJECTED_BUS_SOURCES: &[u32] = &[0x01ff, 0x0600];
const RESET_ZERO_REGS: &[MmioRegister] = &[
    MmioRegister::GSTS,
    MmioRegister::RTADDR,
    MmioRegister::RTADDR_HI,
    MmioRegister::FSTS,
    MmioRegister::FEDATA,
    MmioRegister::FEADDR,
    MmioRegister::FRCD_DW0,
    MmioRegister::FRCD_DW1,
    MmioRegister::FRCD_DW2,
    MmioRegister::FRCD_DW3,
];

#[derive(Default)]
struct Interrupts(Mutex<Vec<(u64, u32)>>);

impl SignalMsi for Interrupts {
    fn signal_msi(&self, _devid: Option<u32>, address: u64, data: u32) {
        self.0.lock().push((address, data));
    }
}

#[derive(Default)]
struct ApicInterrupts(Mutex<Vec<ApicInterrupt>>);

impl SignalApicInterrupt for ApicInterrupts {
    fn signal_apic_interrupt(&self, interrupt: ApicInterrupt) {
        self.0.lock().push(interrupt);
    }
}

fn new_test_device(
    gm: GuestMemory,
    mmio_base: u64,
    fault_msi: Arc<Interrupts>,
) -> (IntelVtdDevice, Arc<VtdSharedState>) {
    IntelVtdDevice::new(gm, IntelVtdConfig { mmio_base }, fault_msi)
}

fn translate_gpa<T: IommuTranslator>(
    translator: &T,
    rid: u16,
    iova: u64,
    write: bool,
) -> Result<u64, iommu_common::TranslationFault<T::Error>> {
    translator.translate(rid, iova, write, |gpa| gpa)
}

fn write_reg(device: &mut IntelVtdDevice, reg: MmioRegister, value: u32) {
    write32(device, reg.0, value);
}

fn read_reg(device: &mut IntelVtdDevice, reg: MmioRegister) -> u32 {
    read32(device, reg.0)
}

fn enable_translation(device: &mut IntelVtdDevice, root_addr: u32) {
    write_reg(device, MmioRegister::RTADDR, root_addr);
    let cmd = GcmdReg::new().with_te(true).with_srtp(true).into_bits();
    write_reg(device, MmioRegister::GCMD, cmd);
}

fn program_fault_msi(device: &mut IntelVtdDevice, addr: u32, data: u32) {
    write_reg(device, MmioRegister::FEDATA, data);
    write_reg(device, MmioRegister::FEADDR, addr);
    write_reg(device, MmioRegister::FECTL, 0);
}

fn assert_reset_register_state(device: &mut IntelVtdDevice) {
    for &reg in RESET_ZERO_REGS {
        assert_eq!(read_reg(device, reg), 0, "register {reg:?}");
    }
    let fectl_masked = FectlReg::new().with_im(true).into_bits();
    let iectl_masked = IectlReg::new().with_im(true).into_bits();
    assert_eq!(read_reg(device, MmioRegister::FECTL), fectl_masked);
    assert_eq!(read_reg(device, MmioRegister::IECTL), iectl_masked);
}

fn bus_range_irte(vector: u8, dst: u32, sid: u16) -> Irte {
    Irte {
        lo: IrteLo::new().with_p(true).with_vector(vector).with_dst(dst),
        hi: IrteHi::new()
            .with_svt(SourceValidationType::VERIFY_BUS_RANGE.0)
            .with_sid(sid),
    }
}

fn enable_interrupt_remapping(device: &mut IntelVtdDevice, irt_addr: u64) {
    write_reg(device, MmioRegister::IRTA, irt_addr as u32);
    write_reg(
        device,
        MmioRegister::GCMD,
        GcmdReg::new().with_sirtp(true).into_bits(),
    );
    write_reg(
        device,
        MmioRegister::GCMD,
        GcmdReg::new().with_ire(true).into_bits(),
    );
    assert!(GstsReg::from(read_reg(device, MmioRegister::GSTS)).ires());
}

fn assert_fault_and_clear(device: &mut IntelVtdDevice, sid: u16, reason: FaultReason) {
    let lo = u64::from(read_reg(device, MmioRegister::FRCD_DW2));
    let hi = u64::from(read_reg(device, MmioRegister::FRCD_DW3));
    let record = FrcdHi::from(lo | (hi << 32));
    assert!(record.f());
    assert_eq!(record.sid(), sid);
    assert_eq!(record.fr(), reason.0);
    let clear_f = (FrcdHi::new().with_f(true).into_bits() >> 32) as u32;
    write_reg(device, MmioRegister::FRCD_DW3, clear_f);
    assert_eq!(read_reg(device, MmioRegister::FSTS), 0);
}

// Test: Disable and reset an active, faulting IOMMU with a retained DMA handle.
// Expected: GCMD disables translation immediately; reset clears programmed and
//           fault state, restores masks, and the handle follows new state.
#[async_test]
async fn retained_translator_observes_disable_reset_and_reenable() {
    let interrupts = Arc::new(Interrupts::default());
    let gm = GuestMemory::allocate(TEST_MEM_SIZE);
    let (mut dev, shared) = new_test_device(gm, TEST_MMIO_BASE, interrupts.clone());
    let translator = shared.translator();
    let expected_msi = [(u64::from(FAULT_MSI_ADDR), FAULT_MSI_DATA)];
    program_fault_msi(&mut dev, FAULT_MSI_ADDR, FAULT_MSI_DATA);
    enable_translation(&mut dev, FIRST_ROOT_ADDR);
    assert!(translate_gpa(&translator, TEST_DEVICE_ID, TEST_IOVA, false).is_err());
    assert_eq!(*interrupts.0.lock(), expected_msi);
    assert_ne!(read_reg(&mut dev, MmioRegister::FSTS), 0);

    write_reg(&mut dev, MmioRegister::GCMD, 0);
    assert!(!GstsReg::from(read_reg(&mut dev, MmioRegister::GSTS)).tes());
    assert_eq!(
        translate_gpa(&translator, TEST_DEVICE_ID, TEST_IOVA, true).unwrap(),
        TEST_IOVA
    );
    dev.reset().await;
    assert_reset_register_state(&mut dev);
    assert_eq!(
        translate_gpa(&translator, TEST_DEVICE_ID, TEST_IOVA, false).unwrap(),
        TEST_IOVA
    );
    enable_translation(&mut dev, SECOND_ROOT_ADDR);
    assert!(translate_gpa(&translator, TEST_DEVICE_ID, TEST_IOVA, true).is_err());
    assert_ne!(read_reg(&mut dev, MmioRegister::FSTS), 0);
    assert_eq!(*interrupts.0.lock(), expected_msi);
}

// Test: Deliver remappable MSIs across and adjacent to an IRTE bus range.
// Expected: Sources on buses 2..=5 forward to the remapped MSI; adjacent buses
//           are rejected, record the faulting source ID, and never forward.
#[test]
fn source_bus_range_limits_msi_delivery() {
    let gm = GuestMemory::allocate(TEST_MEM_SIZE);
    let forwarded = Arc::new(ApicInterrupts::default());
    let (mut dev, shared) =
        new_test_device(gm.clone(), TEST_MMIO_BASE, Arc::new(Interrupts::default()));
    let wrapper = shared.wrap_signal_msi(forwarded.clone());
    let irte = bus_range_irte(REMAPPED_VECTOR, REMAPPED_XAPIC_DST, BUS_RANGE_2_TO_5_SID);
    gm.write_at(IRT_TABLE_ADDR, irte.as_bytes()).unwrap();
    enable_interrupt_remapping(&mut dev, IRT_TABLE_ADDR);

    let expected =
        [ApicInterrupt::new(ApicDeliveryMode::FIXED, REMAPPED_APIC_ID, REMAPPED_VECTOR); 4];
    for &source in ALLOWED_BUS_SOURCES {
        wrapper.signal_msi(Some(source), INPUT_REMAPPABLE_MSI_ADDR, INPUT_MSI_DATA);
    }
    assert_eq!(*forwarded.0.lock(), expected);
    assert_eq!(read_reg(&mut dev, MmioRegister::FSTS), 0);

    for &source in REJECTED_BUS_SOURCES {
        wrapper.signal_msi(Some(source), INPUT_REMAPPABLE_MSI_ADDR, INPUT_MSI_DATA);
        assert_eq!(*forwarded.0.lock(), expected);
        let reason = FaultReason::SOURCE_ID_VERIFICATION_FAIL;
        assert_fault_and_clear(&mut dev, source as u16, reason);
    }
}
