// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::Distributor;
use crate::Redistributor;
use aarch64defs::SystemReg;
use aarch64defs::gic::GicdRegister as D;
use aarch64defs::gic::GicrRdRegister as R;
use aarch64defs::gic::GicrSgi;
use aarch64defs::gic::GicrSgiRegister as S;
use aarch64defs::gic::GicrTyper;
use memory_range::MemoryRange;
use test_with_tracing::test;
use vm_topology::processor::VpIndex;

const DIST: u64 = 0x10000;
const REDIST: u64 = 0x40000;
const STRIDE: u64 = aarch64defs::GIC_REDISTRIBUTOR_SIZE;
const SGI_FRAME_OFFSET: u64 = aarch64defs::GIC_REDISTRIBUTOR_FRAME_SIZE;
const DEFAULT_INT_COUNT: u32 = 160;
const COMPACT_INT_COUNT: u32 = 96;
const THIRD_VP_MPIDR: u64 = 0x0000_0002_0003_0402;

const GICD_CTLR_BASE_BITS: u32 = 0x50;
const GICD_CTLR_ENABLE_BOTH: u32 = 0x3;
const GICD_CTLR_BOTH_ENABLED: u32 = 0x53;
const GICR_WAKER_SLEEP: u32 = 0x2;
const GICR_WAKER_BOTH_ASLEEP: u32 = 0x6;
const EDGE_TRIGGER_ALL: u32 = 0xaaaa_aaaa;
const SPURIOUS_INTID: u64 = 1023;

const SAMPLE_PPI: u32 = 17;
const MASKED_PPI: u32 = 19;
const SAMPLE_SPI: u32 = 40;
const SAMPLE_SPI_BIT: u32 = 1 << (SAMPLE_SPI - 32);
const LAST_COMPACT_SPI: u32 = 95;
const UNSUPPORTED_GICD_OFFSET: u64 = 0x80;
const MMIO_SENTINEL: u8 = 0x55;

fn controller() -> (Distributor, [Redistributor; 3]) {
    let mut distributor = Distributor::new(
        DIST,
        MemoryRange::new(REDIST..REDIST + 4 * STRIDE),
        DEFAULT_INT_COUNT,
    )
    .unwrap();
    let first = distributor.add_redistributor(0, false);
    let second = distributor.add_redistributor(1, false);
    let third = distributor.add_redistributor(THIRD_VP_MPIDR, true);
    (distributor, [first, second, third])
}

fn enabled_controller() -> (Distributor, [Redistributor; 3]) {
    let (distributor, redistributors) = controller();
    write32(
        &distributor,
        DIST + u64::from(D::CTLR.0),
        GICD_CTLR_ENABLE_BOTH,
    );
    (distributor, redistributors)
}

fn read32(distributor: &Distributor, address: u64) -> u32 {
    let mut bytes = [0; 4];
    assert!(distributor.read(address, &mut bytes));
    u32::from_le_bytes(bytes)
}

fn write32(distributor: &Distributor, address: u64, value: u32) {
    assert!(distributor.write(address, &value.to_le_bytes(), |_| {}));
}

fn read64(distributor: &Distributor, address: u64) -> u64 {
    let mut bytes = [0; 8];
    assert!(distributor.read(address, &mut bytes));
    u64::from_le_bytes(bytes)
}

fn write64(distributor: &Distributor, address: u64, value: u64) {
    assert!(distributor.write(address, &value.to_le_bytes(), |_| {}));
}

fn sgi_address(vp: u64, register: S) -> u64 {
    REDIST + vp * STRIDE + SGI_FRAME_OFFSET + u64::from(register.0)
}

fn assert_set_clear_alias(distributor: &Distributor, set_addr: u64, clear_addr: u64) {
    write32(distributor, set_addr, 0xa5);
    write32(distributor, set_addr, 0x0f);
    assert_eq!(read32(distributor, set_addr), 0xaf);
    assert_eq!(read32(distributor, clear_addr), 0xaf);
    write32(distributor, clear_addr, 0x0a);
    assert_eq!(read32(distributor, set_addr), 0xa5);
}

fn send_sgi(
    distributor: &Distributor,
    sender: &mut Redistributor,
    reg: SystemReg,
    sgi: GicrSgi,
) -> Vec<usize> {
    let mut wakes = Vec::new();
    assert!(distributor.write_sysreg(sender, reg, sgi.into(), |vp| wakes.push(vp)));
    wakes
}

fn ack(distributor: &Distributor, gicr: &mut Redistributor, reg: SystemReg) -> Option<u64> {
    distributor.read_sysreg(gicr, reg)
}

fn enable_private(distributor: &Distributor, vp: u64, group_mask: u32, enable_mask: u32) {
    write32(distributor, sgi_address(vp, S::IGROUPR0), group_mask);
    write32(distributor, sgi_address(vp, S::ISENABLER0), enable_mask);
}

fn eoi_no_wake(distributor: &Distributor, gicr: &mut Redistributor, reg: SystemReg, intid: u32) {
    assert!(distributor.write_sysreg(gicr, reg, u64::from(intid), |_| {
        panic!("EOI must not wake")
    }));
}

fn assert_invalid_mmio_at(distributor: &Distributor, address: u64) {
    let mut bytes = [0; 4];
    assert!(distributor.read(address + 1, &mut bytes));
    assert_eq!(bytes, [0xff; 4]);
    assert!(distributor.write(address + 1, &[0xff; 4], |_| {}));
    for len in [1, 2, 16] {
        let mut buf = vec![MMIO_SENTINEL; len];
        assert!(distributor.read(address, &mut buf));
        assert_eq!(buf, vec![0; len]);
        assert!(distributor.write(address, &vec![0xff; len], |_| {}));
    }
}

// Test: Program GICD_CTLR, group, enable, and active set/clear aliases.
// Expected: Fixed DS/ARE bits persist in CTLR and set/clear aliases update
//       only selected shared-interrupt bits.
#[test]
fn distributor_ctlr_and_set_clear_bank_aliases() {
    let (distributor, _) = controller();
    let ctlr = DIST + u64::from(D::CTLR.0);
    write32(&distributor, ctlr, GICD_CTLR_ENABLE_BOTH);
    assert_eq!(read32(&distributor, ctlr), GICD_CTLR_BOTH_ENABLED);
    write32(&distributor, ctlr, 0);
    assert_eq!(read32(&distributor, ctlr), GICD_CTLR_BASE_BITS);
    let group = DIST + u64::from(D::IGROUPR.start) + 4;
    write32(&distributor, group, 0x1234_5678);
    assert_eq!(read32(&distributor, group), 0x1234_5678);
    for (set, clear) in [
        (D::ISENABLER.start, D::ICENABLER.start),
        (D::ISACTIVER.start, D::ICACTIVER.start),
    ] {
        assert_set_clear_alias(
            &distributor,
            DIST + u64::from(set) + 4,
            DIST + u64::from(clear) + 4,
        );
    }
}

// Test: Program SPI trigger, priority, affinity route, and pending banks.
// Expected: Reserved trigger bits clear, priority and route banks stay
//       isolated, and asserting a level SPI reflects in ISPENDR/ICPENDR.
#[test]
fn distributor_config_priority_route_and_pending_banks() {
    let (distributor, _) = controller();
    let config = DIST + u64::from(D::ICFGR.start) + 8;
    write32(&distributor, config, u32::MAX);
    assert_eq!(read32(&distributor, config), EDGE_TRIGGER_ALL);
    let priority = DIST + u64::from(D::IPRIORITYR.start) + 32;
    write32(&distributor, priority, 0x1020_3040);
    assert_eq!(read32(&distributor, priority), 0x1020_3040);
    let route = DIST + u64::from(D::IROUTER.start) + 32 * 8;
    write64(&distributor, route, THIRD_VP_MPIDR);
    assert_eq!(read64(&distributor, route), THIRD_VP_MPIDR);
    assert_eq!(read64(&distributor, route + 8), 0);
    distributor.set_spi_irq(SAMPLE_SPI, true);
    assert_eq!(
        read32(&distributor, DIST + u64::from(D::ISPENDR.start) + 4),
        SAMPLE_SPI_BIT
    );
    assert_eq!(
        read32(&distributor, DIST + u64::from(D::ICPENDR.start) + 4),
        SAMPLE_SPI_BIT
    );
}

// Test: Access private and unimplemented SPI banks through GICD MMIO.
// Expected: Reserved/missing banks read zero, ignore writes, and leave valid
//       neighboring shared banks unchanged.
#[test]
fn distributor_reserved_and_unimplemented_banks_do_not_alias() {
    let (distributor, _) = controller();
    for bank in [
        D::IGROUPR,
        D::ISENABLER,
        D::ICENABLER,
        D::ISACTIVER,
        D::ICACTIVER,
    ] {
        for offset in [bank.start, bank.end - 4] {
            let address = DIST + u64::from(offset);
            write32(&distributor, address, u32::MAX);
            assert_eq!(read32(&distributor, address), 0);
        }
    }
    for (start, private, missing) in [(D::ICFGR.start, 0, 0xfc), (D::IPRIORITYR.start, 0, 0x3fc)] {
        for offset in [private, missing] {
            let address = DIST + u64::from(start) + offset;
            write32(&distributor, address, u32::MAX);
            assert_eq!(read32(&distributor, address), 0);
        }
    }
    let private_route = DIST + u64::from(D::IROUTER.start);
    write64(&distributor, private_route, u64::MAX);
    assert_eq!(read64(&distributor, private_route), 0);
    assert_eq!(
        read32(&distributor, DIST + u64::from(D::IGROUPR.start) + 4),
        0
    );
}

// Test: Read GICR_TYPER affinity/last flags and toggle GICR_WAKER/CTLR.
// Expected: TYPER is read-only with exact MPIDR/last bits, WAKER sleep state
//       stays isolated per CPU, and GICR_CTLR stays read-as-zero.
#[test]
fn redistributor_typer_waker_and_ctlr_identify_affinity() {
    let (distributor, _) = controller();
    let third = REDIST + 2 * STRIDE;
    let typer = GicrTyper::from(read64(&distributor, third + u64::from(R::TYPER.0)));
    assert_eq!(
        (
            typer.aff3(),
            typer.aff2(),
            typer.aff1(),
            typer.aff0(),
            typer.last(),
        ),
        (2, 3, 4, 2, true)
    );
    assert!(!GicrTyper::from(read64(&distributor, REDIST + u64::from(R::TYPER.0))).last());
    write64(&distributor, third + u64::from(R::TYPER.0), u64::MAX);
    assert_eq!(
        read64(&distributor, third + u64::from(R::TYPER.0)),
        u64::from(typer)
    );
    let waker = third + u64::from(R::WAKER.0);
    write32(&distributor, waker, GICR_WAKER_SLEEP);
    assert_eq!(read32(&distributor, waker), GICR_WAKER_BOTH_ASLEEP);
    assert_eq!(read32(&distributor, REDIST + u64::from(R::WAKER.0)), 0);
    write32(&distributor, waker, 0);
    assert_eq!(read32(&distributor, waker), 0);
    write32(&distributor, third + u64::from(R::CTLR.0), u32::MAX);
    assert_eq!(read32(&distributor, third + u64::from(R::CTLR.0)), 0);
}

// Test: Program per-CPU SGI/PPI group, enable, active, config, and priority.
// Expected: Aliases clear selected bits, ICFGR0/1 keep fixed trigger modes,
//       and peer redistributor banks stay isolated at zero.
#[test]
fn redistributor_sgi_banks_are_isolated_per_cpu() {
    let (distributor, _) = controller();
    let grp2 = sgi_address(2, S::IGROUPR0);
    write32(&distributor, grp2, 0xa5a5_a5a5);
    assert_eq!(read32(&distributor, grp2), 0xa5a5_a5a5);
    assert_eq!(read32(&distributor, sgi_address(0, S::IGROUPR0)), 0);
    for (set, clear) in [
        (S::ISENABLER0, S::ICENABLER0),
        (S::ISACTIVER0, S::ICACTIVER0),
    ] {
        assert_set_clear_alias(&distributor, sgi_address(2, set), sgi_address(2, clear));
        assert_eq!(read32(&distributor, sgi_address(1, set)), 0);
    }
    let icfgr0 = sgi_address(2, S::ICFGR0);
    write32(&distributor, icfgr0, 0);
    assert_eq!(read32(&distributor, icfgr0), EDGE_TRIGGER_ALL);
    write32(&distributor, sgi_address(2, S::ICFGR1), 0xaaaa_0000);
    assert_eq!(read32(&distributor, sgi_address(2, S::ICFGR1)), 0);
    for index in 0..8 {
        let addr = sgi_address(2, S::IPRIORITYR0) + index * 4;
        let peer = sgi_address(0, S::IPRIORITYR0) + index * 4;
        write32(&distributor, addr, 0x1234_5600 + index as u32);
        assert_eq!(read32(&distributor, addr), 0x1234_5600 + index as u32);
        assert_eq!(read32(&distributor, peer), 0);
    }
}

// Test: Raise a PPI twice and re-raise while active on a non-primary CPU.
// Expected: Duplicate raises coalesce, ack blocks re-delivery until EOI,
//       and peer CPUs observe no pending interrupt.
#[test]
fn private_interrupt_delivery_coalesces_until_end_of_interrupt() {
    let (d, [first, mut second, third]) = enabled_controller();
    let (iar, eoir) = (SystemReg::ICC_IAR1_EL1, SystemReg::ICC_EOIR1_EL1);
    let mask = 1 << SAMPLE_PPI;
    enable_private(&d, 1, mask, mask);
    assert!(d.raise_ppi(VpIndex::new(1), SAMPLE_PPI));
    assert!(!d.raise_ppi(VpIndex::new(1), SAMPLE_PPI));
    assert!(!d.raise_ppi(VpIndex::new(99), SAMPLE_PPI));
    assert!(d.irq_pending(&second, true));
    assert!(!d.irq_pending(&first, true) && !d.irq_pending(&third, true));
    assert_eq!(read32(&d, sgi_address(1, S::ISPENDR0)), mask);
    assert_eq!(read32(&d, sgi_address(1, S::ICPENDR0)), mask);
    assert_eq!(ack(&d, &mut second, iar), Some(u64::from(SAMPLE_PPI)));
    assert!(second.is_pending_or_active(SAMPLE_PPI));
    assert!(d.raise_ppi(VpIndex::new(1), SAMPLE_PPI));
    assert!(!d.irq_pending(&second, true));
    assert_eq!(ack(&d, &mut second, iar), Some(SPURIOUS_INTID));
    eoi_no_wake(&d, &mut second, eoir, SAMPLE_PPI);
    assert!(d.irq_pending(&second, true));
    assert_eq!(ack(&d, &mut second, iar), Some(u64::from(SAMPLE_PPI)));
    eoi_no_wake(&d, &mut second, eoir, SAMPLE_PPI);
    assert!(!second.is_pending_or_active(SAMPLE_PPI));
}

// Test: Send targeted SGIs by MPIDR affinity and repeat a pending SGI.
// Expected: Only matching affinity recipients wake, duplicate pending SGIs
//       coalesce without extra wakes, and targets acknowledge their INTID.
#[test]
fn software_interrupt_targeted_affinity_coalesces_wakes() {
    let (d, [mut first, mut second, mut third]) = enabled_controller();
    for vp in 0..3 {
        enable_private(&d, vp, u32::MAX, u32::MAX);
    }
    let targeted = GicrSgi::new().with_intid(5).with_target_list(2);
    assert_eq!(
        send_sgi(&d, &mut first, SystemReg::ICC_SGI1R_EL1, targeted),
        [1]
    );
    assert!(send_sgi(&d, &mut first, SystemReg::ICC_SGI1R_EL1, targeted).is_empty());
    assert_eq!(ack(&d, &mut second, SystemReg::ICC_IAR1_EL1), Some(5));
    let remote = GicrSgi::new()
        .with_intid(7)
        .with_aff3(2)
        .with_aff2(3)
        .with_aff1(4)
        .with_target_list(4);
    assert_eq!(
        send_sgi(&d, &mut first, SystemReg::ICC_SGI1R_EL1, remote),
        [2]
    );
    assert_eq!(ack(&d, &mut third, SystemReg::ICC_IAR1_EL1), Some(7));
}

// Test: Broadcast a Group 0 SGI with IRM set from VP 0.
// Expected: All peer VPs wake and acknowledge the SGI while sender stays clear.
#[test]
fn software_interrupt_broadcast_excludes_sender() {
    let (d, [mut first, mut second, mut third]) = enabled_controller();
    for vp in 0..3 {
        enable_private(&d, vp, !(1u32 << 9), u32::MAX);
    }
    let broadcast = GicrSgi::new().with_intid(9).with_irm(true);
    assert_eq!(
        send_sgi(&d, &mut first, SystemReg::ICC_SGI0R_EL1, broadcast),
        [1, 2]
    );
    assert!(!first.is_pending_or_active(9));
    assert!(second.is_pending_or_active(9) && third.is_pending_or_active(9));
    assert_eq!(ack(&d, &mut second, SystemReg::ICC_IAR0_EL1), Some(9));
    assert_eq!(ack(&d, &mut third, SystemReg::ICC_IAR0_EL1), Some(9));
}

// Test: Ack a routed Group 0 SPI, issue mismatched-group EOI, and access
//       an unsupported system register.
// Expected: Only the routed target CPU acks the SPI, wrong-group EOI leaves it
//       active, right-group EOI clears active, and ACTLR_EL1 is rejected.
#[test]
fn shared_interrupt_routing_and_group_eoi_enforce_ownership() {
    let (d, [mut first, mut second, _]) = enabled_controller();
    let en = DIST + u64::from(D::ISENABLER.start) + 4;
    let act = DIST + u64::from(D::ISACTIVER.start) + 4;
    write32(&d, en, SAMPLE_SPI_BIT);
    d.set_spi_irq(SAMPLE_SPI, true);
    assert!(d.irq_pending(&first, false) && !d.irq_pending(&second, false));
    assert_eq!(
        ack(&d, &mut second, SystemReg::ICC_IAR0_EL1),
        Some(SPURIOUS_INTID)
    );
    assert_eq!(
        ack(&d, &mut first, SystemReg::ICC_IAR0_EL1),
        Some(u64::from(SAMPLE_SPI))
    );
    eoi_no_wake(&d, &mut first, SystemReg::ICC_EOIR1_EL1, SAMPLE_SPI);
    assert_eq!(read32(&d, act), SAMPLE_SPI_BIT);
    eoi_no_wake(&d, &mut first, SystemReg::ICC_EOIR0_EL1, SAMPLE_SPI);
    assert_eq!(read32(&d, act), 0);
    assert_eq!(ack(&d, &mut first, SystemReg::ACTLR_EL1), None);
    assert!(!d.write_sysreg(&mut first, SystemReg::ACTLR_EL1, 0, |_| {
        panic!("unsupported register must not wake")
    }));
}

// Test: Issue out-of-range, unaligned, and invalid-width MMIO accesses.
// Expected: Out-of-range accesses return false without mutating buffers;
//       unaligned reads return ones, invalid widths return zero, state holds.
#[test]
fn unaligned_and_invalid_size_mmio_preserves_neighboring_state() {
    let (d, _) = controller();
    let shared_group = DIST + u64::from(D::IGROUPR.start) + 4;
    let sgi0 = sgi_address(0, S::IGROUPR0);
    write32(&d, shared_group, 0x1357_9bdf);
    write32(&d, sgi0, 0x2468_ace0);
    let mut outside = [MMIO_SENTINEL; 4];
    assert!(!d.read(DIST - 4, &mut outside));
    assert_eq!(outside, [MMIO_SENTINEL; 4]);
    assert!(!d.write(DIST - 4, &[0; 4], |_| {}));
    for address in [DIST, REDIST, REDIST + SGI_FRAME_OFFSET] {
        assert_invalid_mmio_at(&d, address);
    }
    assert_eq!(read32(&d, DIST + u64::from(D::CTLR.0)), GICD_CTLR_BASE_BITS);
    assert_eq!(read32(&d, shared_group), 0x1357_9bdf);
    assert_eq!(read32(&d, sgi0), 0x2468_ace0);
}

// Test: Access unsupported 32-bit/64-bit offsets and an unallocated GICR.
// Expected: Unsupported and unallocated reads return zero, writes are ignored,
//       and neighboring valid redistributor state stays intact.
#[test]
fn unsupported_and_unallocated_mmio_reads_zero_and_preserves_state() {
    let (d, _) = controller();
    let sgi1 = sgi_address(1, S::IGROUPR0);
    let waker0 = REDIST + u64::from(R::WAKER.0);
    write32(&d, sgi1, 0x7654_3210);
    write32(&d, waker0, GICR_WAKER_SLEEP);
    for address in [
        DIST + UNSUPPORTED_GICD_OFFSET,
        REDIST + u64::from(R::STATUSR.0),
        sgi_address(0, S::IGRPMODR0),
        REDIST + 3 * STRIDE,
    ] {
        assert_eq!(read32(&d, address), 0);
        write32(&d, address, u32::MAX);
        assert_eq!(read32(&d, address), 0);
    }
    for address in [
        DIST + UNSUPPORTED_GICD_OFFSET,
        REDIST + u64::from(R::SETLPIR.0),
        sgi_address(0, S::IGROUPR0),
    ] {
        assert_eq!(read64(&d, address), 0);
        write64(&d, address, u64::MAX);
    }
    assert_eq!(read32(&d, sgi1), 0x7654_3210);
    assert_eq!(read32(&d, waker0), GICR_WAKER_BOTH_ASLEEP);
}

// Test: Configure 96 total INTIDs (64 SPIs) and deliver the last SPI, INTID 95.
// Expected: The highest configured SPI can be enabled, asserted, and acked.
#[test]
fn last_configured_shared_interrupt_is_deliverable() {
    let mut distributor = Distributor::new(
        DIST,
        MemoryRange::new(REDIST..REDIST + STRIDE),
        COMPACT_INT_COUNT,
    )
    .unwrap();
    let mut redistributor = distributor.add_redistributor(0, true);
    write32(
        &distributor,
        DIST + u64::from(D::CTLR.0),
        GICD_CTLR_ENABLE_BOTH,
    );
    write32(
        &distributor,
        DIST + u64::from(D::ISENABLER.start) + 8,
        1 << 31,
    );
    distributor.set_spi_irq(LAST_COMPACT_SPI, true);
    assert!(distributor.irq_pending(&redistributor, false));
    assert_eq!(
        distributor.read_sysreg(&mut redistributor, SystemReg::ICC_IAR0_EL1),
        Some(u64::from(LAST_COMPACT_SPI))
    );
}

// Test: Mask a pending private interrupt and then unmask it on its owning CPU.
// Expected: Masking suppresses IRQ without discarding pending state; unmasking
//       restores delivery once, with no pending interrupt on another CPU.
#[test]
fn private_interrupt_masking_preserves_pending_delivery() {
    let (distributor, [first, mut second, _]) = enabled_controller();
    let mask = 1 << SAMPLE_PPI;
    write32(&distributor, sgi_address(1, S::IGROUPR0), mask);
    write32(&distributor, sgi_address(1, S::ISENABLER0), mask);
    distributor.raise_ppi(VpIndex::new(1), SAMPLE_PPI);
    assert!(distributor.irq_pending(&second, true));
    write32(&distributor, sgi_address(1, S::ICENABLER0), mask);
    assert!(!distributor.irq_pending(&second, true));
    assert_eq!(read32(&distributor, sgi_address(1, S::ISPENDR0)), mask);
    assert!(!distributor.irq_pending(&first, true));
    write32(&distributor, sgi_address(1, S::ISENABLER0), mask);
    assert!(distributor.irq_pending(&second, true));
    assert_eq!(
        distributor.read_sysreg(&mut second, SystemReg::ICC_IAR1_EL1),
        Some(u64::from(SAMPLE_PPI))
    );
    eoi_no_wake(
        &distributor,
        &mut second,
        SystemReg::ICC_EOIR1_EL1,
        SAMPLE_PPI,
    );
    assert!(!distributor.irq_pending(&second, true));
    assert_eq!(read32(&distributor, sgi_address(1, S::ISPENDR0)), 0);
}

// Test: Raise a masked PPI while an enabled PPI asserts IRQ, then ack.
// Expected: Ack selects the enabled PPI; the masked PPI stays pending and
//       becomes deliverable only after unmasking.
#[test]
fn masked_private_interrupt_cannot_steal_another_interrupt_acknowledgement() {
    let (d, [_, mut second, _]) = enabled_controller();
    let masked_bit = 1 << MASKED_PPI;
    let enabled_bit = 1 << SAMPLE_PPI;
    enable_private(&d, 1, masked_bit | enabled_bit, enabled_bit);
    d.raise_ppi(VpIndex::new(1), MASKED_PPI);
    d.raise_ppi(VpIndex::new(1), SAMPLE_PPI);
    assert!(d.irq_pending(&second, true));
    assert_eq!(
        ack(&d, &mut second, SystemReg::ICC_IAR1_EL1),
        Some(u64::from(SAMPLE_PPI))
    );
    assert_eq!(read32(&d, sgi_address(1, S::ISPENDR0)), masked_bit);
    eoi_no_wake(&d, &mut second, SystemReg::ICC_EOIR1_EL1, SAMPLE_PPI);
    assert!(!d.irq_pending(&second, true));
    write32(&d, sgi_address(1, S::ISENABLER0), masked_bit);
    assert!(d.irq_pending(&second, true));
    assert_eq!(
        ack(&d, &mut second, SystemReg::ICC_IAR1_EL1),
        Some(u64::from(MASKED_PPI))
    );
}

fn check_priority_mmio_widths(distributor: &Distributor, address: u64, peer: u64) {
    let initial = [0x10, 0x32, 0x54, 0x76];
    let neighbor = [0x98, 0xba, 0xdc, 0xfe];
    let peer_bytes = [0x21, 0x43, 0x65, 0x87];
    assert!(distributor.write(peer, &peer_bytes, |_| {}));
    assert!(distributor.write(address, &initial, |_| {}));
    assert!(distributor.write(address + 4, &neighbor, |_| {}));
    assert!(distributor.write(address + 1, &[0xaa], |_| {}));
    let mut byte = [0u8; 1];
    assert!(distributor.read(address + 1, &mut byte));
    assert_eq!(byte, [0xaa]);
    for (offset, bytes) in [(0, &[0xff; 2][..]), (1, &[0xff; 4][..])] {
        assert!(distributor.write(address + offset, bytes, |_| {}));
    }
    let mut actual = [0xff; 4];
    assert!(distributor.read(address, &mut actual));
    assert_eq!(actual, [0x10, 0xaa, 0x54, 0x76]);
    let replacement = [0x02, 0x24, 0x46, 0x68];
    assert!(distributor.write(address, &replacement, |_| {}));
    assert!(distributor.read(address, &mut actual));
    assert_eq!(actual, replacement);
    assert!(distributor.read(address + 4, &mut actual));
    assert_eq!(actual, neighbor);
    assert!(distributor.read(peer, &mut actual));
    assert_eq!(actual, peer_bytes);
}

// Test: Exercise 1-byte, invalid 2-byte/unaligned, and 4-byte priority MMIO.
// Expected: Byte and word writes update only targeted bytes while invalid
//       accesses leave neighboring words and peer CPUs untouched.
#[test]
fn priority_mmio_widths_preserve_neighbors_and_other_cpus() {
    let (distributor, _) = controller();
    let shared = DIST + u64::from(D::IPRIORITYR.start) + 32;
    let private = sgi_address(1, S::IPRIORITYR0);
    let peer = sgi_address(0, S::IPRIORITYR0);
    check_priority_mmio_widths(&distributor, shared, peer);
    check_priority_mmio_widths(&distributor, private, peer);
}
