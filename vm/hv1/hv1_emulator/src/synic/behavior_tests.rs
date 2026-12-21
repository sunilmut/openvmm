// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! SynIC intercept, register/MSR, message backpressure, timer, and event tests.

use super::*;
use crate::test_support::RecordingProtection;
use hvdef::HvSynicSint;

fn read_slot(prot: &RecordingProtection, sint: u64) -> [u8; HV_MESSAGE_SIZE] {
    let mut buf = [0; HV_MESSAGE_SIZE];
    prot.memory
        .read_at(0x3000 + sint * HV_MESSAGE_SIZE as u64, &mut buf)
        .unwrap();
    buf
}

fn clear_slot(prot: &RecordingProtection, sint: u64) {
    prot.memory
        .write_at(
            0x3000 + sint * HV_MESSAGE_SIZE as u64,
            &[0; HV_MESSAGE_SIZE],
        )
        .unwrap();
}

// Test: Post intercepts without prior scan, fill slot, then clear guest slot.
// Expected: Intercept slot matches bytes, rejects overwrite, honors polling.
#[test]
fn intercept_delivery_checks_guest_slot_readiness_and_honors_polling() {
    let global = GlobalSynic::new(1);
    let mut vp = global.add_vp(VpIndex::new(0));
    let mut prot = RecordingProtection::new();
    vp.set_simp(0x3001, &mut prot).unwrap();
    let idx = hvdef::HV_SYNIC_INTERCEPTION_SINT_INDEX;
    vp.set_sint(
        idx as usize,
        HvSynicSint::new()
            .with_vector(0x77)
            .with_polling(true)
            .into(),
    );
    let msg = HvMessage::new(HvMessageType::HvMessageTypeTimerExpired, 17, &[0x35; 24]);
    let mut irqs = Vec::new();
    let mut push = |v, eoi| irqs.push((v, eoi));
    vp.post_intercept_message(&msg, &mut push).unwrap();
    assert_eq!(read_slot(&prot, u64::from(idx)).as_slice(), msg.as_bytes());
    assert_eq!(
        vp.post_intercept_message(&msg, &mut push),
        Err(HvError::ObjectInUse)
    );
    clear_slot(&prot, u64::from(idx));
    vp.post_intercept_message(&msg, &mut push).unwrap();
    assert_eq!(read_slot(&prot, u64::from(idx)).as_slice(), msg.as_bytes());
    assert!(irqs.is_empty());
}

fn synic_reg_msr_aliases() -> Vec<(u32, u32, u64)> {
    let mut aliases = vec![
        (
            HvAllArchRegisterName::Scontrol.0,
            hvdef::HV_X64_MSR_SCONTROL,
            1,
        ),
        (
            HvAllArchRegisterName::Sifp.0,
            hvdef::HV_X64_MSR_SIEFP,
            0x5000,
        ),
        (
            HvAllArchRegisterName::Sipp.0,
            hvdef::HV_X64_MSR_SIMP,
            0x6000,
        ),
        (HvAllArchRegisterName::Eom.0, hvdef::HV_X64_MSR_EOM, 0),
    ];
    for i in 0..16u32 {
        aliases.push((
            HvAllArchRegisterName::Sint0.0 + i,
            hvdef::HV_X64_MSR_SINT0 + i,
            0x50 + u64::from(i),
        ));
    }
    for i in 0..8u32 {
        let val = if i.is_multiple_of(2) {
            2
        } else {
            0x1000 + u64::from(i)
        };
        aliases.push((
            HvAllArchRegisterName::Stimer0Config.0 + i,
            hvdef::HV_X64_MSR_STIMER0_CONFIG + i,
            val,
        ));
    }
    aliases
}

// Test: Access SynIC state via architectural register names and x64 MSRs.
// Expected: All SINT, timer, control, page, and EOM aliases round-trip.
#[test]
fn architectural_registers_alias_the_correct_msr_slots() {
    let global = GlobalSynic::new(1);
    let mut vp = global.add_vp(VpIndex::new(0));
    let mut prot = DeniedProtection::default();
    for (reg, msr, value) in synic_reg_msr_aliases() {
        let reg = HvRegisterName(reg);
        vp.write_reg(reg, value.into(), &mut prot).unwrap();
        assert_eq!(vp.read_msr(msr).unwrap(), value);
        vp.write_msr(msr, 0, &mut prot).unwrap();
        assert_eq!(vp.read_reg(reg).unwrap().as_u64(), 0);
    }
    let sver = HvRegisterName(HvAllArchRegisterName::Sversion.0);
    assert_eq!(vp.read_reg(sver).unwrap().as_u64(), 1);
    assert!(prot.requested.is_empty());
}

fn assert_invalid_arch_regs(vp: &mut ProcessorSynic, prot: &mut DeniedProtection) {
    let sver = HvRegisterName(HvAllArchRegisterName::Sversion.0);
    assert_eq!(
        vp.write_reg(sver, 0u64.into(), prot),
        Err(HvError::InvalidParameter)
    );
    assert!(matches!(
        vp.read_reg(HvRegisterName(u32::MAX)),
        Err(HvError::UnknownRegisterName)
    ));
    assert_eq!(
        vp.write_reg(HvRegisterName(u32::MAX), 0u64.into(), prot),
        Err(HvError::UnknownRegisterName)
    );
    let sifp = HvRegisterName(HvAllArchRegisterName::Sifp.0);
    assert_eq!(
        vp.write_reg(sifp, 0x5001u64.into(), prot),
        Err(HvError::InvalidParameter)
    );
    assert_eq!((vp.siefp(), prot.requested.as_slice()), (0, &[5][..]));
}

// Test: Program VINA, then send reserved, read-only, unknown, and denied ops.
// Expected: VINA and overlays survive invalid writes with typed error codes.
#[test]
fn architectural_register_errors_preserve_vina_and_overlay_state() {
    let global = GlobalSynic::new(1);
    let mut vp = global.add_vp(VpIndex::new(0));
    let mut prot = DeniedProtection::default();
    let vina_reg = HvRegisterName(HvAllArchRegisterName::VsmVina.0);
    let vina = HvRegisterVsmVina::new()
        .with_vector(0x66)
        .with_enabled(true)
        .with_auto_reset(true)
        .with_auto_eoi(true)
        .into_bits();
    vp.write_reg(vina_reg, vina.into(), &mut prot).unwrap();
    assert_eq!(vp.read_reg(vina_reg).unwrap().as_u64(), vina);
    assert_eq!(vp.vina().into_bits(), vina);
    assert_eq!(
        vp.write_reg(vina_reg, u64::MAX.into(), &mut prot),
        Err(HvError::InvalidParameter)
    );
    assert_eq!(vp.read_reg(vina_reg).unwrap().as_u64(), vina);
    assert_invalid_arch_regs(&mut vp, &mut prot);
}

fn assert_message_backpressure_and_ack(
    vp: &mut ProcessorSynic,
    prot: &mut RecordingProtection,
    msg: &HvMessage,
) {
    let mut irqs = Vec::new();
    let mut push = |v, eoi| irqs.push((v, eoi));
    vp.request_sint_readiness(1 << 2);
    assert_eq!(vp.scan(0, &mut push), (1 << 2, None));
    vp.post_message(2, msg, &mut push).unwrap();
    assert_eq!(read_slot(prot, 2).as_slice(), msg.as_bytes());
    assert_eq!(
        vp.post_message(2, msg, &mut push),
        Err(HvError::ObjectInUse)
    );
    vp.request_sint_readiness(1 << 2);
    assert_eq!(vp.scan(0, &mut push), (0, None));
    let mut pending = *msg;
    pending.header.flags.set_message_pending(true);
    assert_eq!(read_slot(prot, 2).as_slice(), pending.as_bytes());
    clear_slot(prot, 2);
    assert_eq!(vp.scan(0, &mut push), (1 << 2, None));
    let second = HvMessage::new(HvMessageType::HvMessageTypeTimerExpired, 29, &[0xa5; 24]);
    vp.post_message(2, &second, &mut push).unwrap();
    assert_eq!(read_slot(prot, 2).as_slice(), second.as_bytes());
    assert_eq!(irqs, [(0x66, false), (0x66, false)]);
}

// Test: Fill a message slot, scan while full, acknowledge, and reset SynIC.
// Expected: Full slot rejects overwrites, sets pending, and unlocks on reset.
#[test]
fn message_slot_backpressure_and_guest_acknowledgment_preserve_payloads() {
    let global = GlobalSynic::new(1);
    let mut vp = global.add_vp(VpIndex::new(0));
    let mut prot = RecordingProtection::new();
    vp.set_simp(0x3001, &mut prot).unwrap();
    vp.set_sint(2, HvSynicSint::new().with_vector(0x66).into());
    let msg = HvMessage::new(HvMessageType::HvMessageTypeTimerExpired, 17, &[0x5a; 24]);
    assert_message_backpressure_and_ack(&mut vp, &mut prot, &msg);
    vp.reset(&mut prot);
    assert_eq!(
        (vp.simp(), vp.siefp(), vp.scontrol(), vp.proxied_sints()),
        (0, 0, 1, 0)
    );
    assert_eq!(prot.unlocked, [3]);
    assert_eq!(
        vp.post_message(2, &msg, &mut |_, _| {}),
        Err(HvError::InvalidSynicState)
    );
    assert_eq!(
        vp.post_message(16, &msg, &mut |_, _| {}),
        Err(HvError::InvalidSynicState)
    );
}

// Test: Arm two direct one-shot timers with deadlines inverted from slot order.
// Expected: Scan returns earliest deadline and disables each expired one-shot.
#[test]
fn direct_timer_scan_orders_deadlines_and_disables_expired_oneshots() {
    let global = GlobalSynic::new(1);
    let mut vp = global.add_vp(VpIndex::new(0));
    for (idx, vec, deadline) in [(0, 0x70, 2000), (1, 0x71, 1000)] {
        let cfg = HvSynicStimerConfig::new()
            .with_auto_enable(true)
            .with_direct_mode(true)
            .with_apic_vector(vec);
        vp.set_stimer_config(idx, cfg.into());
        vp.set_stimer_count_at(idx, deadline, 900);
    }
    let mut irqs = Vec::new();
    assert_eq!(vp.scan(999, &mut |v, e| irqs.push((v, e))), (0, Some(1000)));
    assert!(irqs.is_empty());
    assert_eq!(
        vp.scan(1000, &mut |v, e| irqs.push((v, e))),
        (0, Some(2000))
    );
    assert_eq!(irqs, [(0x71, false)]);
    assert!(!HvSynicStimerConfig::from(vp.stimer_config(1)).enabled());
    assert!(HvSynicStimerConfig::from(vp.stimer_config(0)).enabled());
    assert_eq!(vp.scan(2000, &mut |v, e| irqs.push((v, e))), (0, None));
    assert_eq!(vp.scan(3000, &mut |v, e| irqs.push((v, e))), (0, None));
    assert_eq!(irqs, [(0x71, false), (0x70, false)]);
}

fn run_periodic_timer_case(reference: u64) {
    let global = GlobalSynic::new(1);
    let mut vp = global.add_vp(VpIndex::new(0));
    let cfg = HvSynicStimerConfig::new()
        .with_auto_enable(true)
        .with_periodic(true)
        .with_direct_mode(true)
        .with_apic_vector(0x72);
    vp.set_stimer_config(0, cfg.into());
    vp.set_stimer_count_at(0, 5, reference);
    let due = reference.wrapping_add(5);
    let mut irqs = Vec::new();
    assert_eq!(
        vp.scan(due.wrapping_sub(1), &mut |v, e| irqs.push((v, e))),
        (0, Some(due))
    );
    assert!(irqs.is_empty());
    assert_eq!(
        vp.scan(due, &mut |v, e| irqs.push((v, e))),
        (0, Some(due.wrapping_add(5)))
    );
    assert_eq!(irqs, [(0x72, false)]);
    vp.set_stimer_count(0, 0);
    assert_eq!(
        vp.scan(due.wrapping_add(10), &mut |v, e| irqs.push((v, e))),
        (0, None)
    );
    assert_eq!(irqs, [(0x72, false)]);
}

// Test: Run a direct periodic timer across ordinary and wrapping clock times.
// Expected: No early IRQ, next period schedules accurately, zero count stops.
#[test]
fn periodic_timer_deadlines_and_cancellation_survive_clock_wrap() {
    run_periodic_timer_case(100);
    run_periodic_timer_case(u64::MAX - 2);
}

// Test: Deliver a non-direct timer expiration to an enabled SINT message slot.
// Expected: Message has exact index, deadline, delivery time, and SINT vector.
#[test]
fn message_timer_delivers_architectural_expiration_payload() {
    let global = GlobalSynic::new(1);
    let mut vp = global.add_vp(VpIndex::new(0));
    let mut prot = RecordingProtection::new();
    vp.set_simp(0x3001, &mut prot).unwrap();
    vp.set_sint(2, HvSynicSint::new().with_vector(0x65).into());
    let cfg = HvSynicStimerConfig::new()
        .with_auto_enable(true)
        .with_sint(2);
    vp.set_stimer_config(1, cfg.into());
    vp.set_stimer_count_at(1, 1000, 900);
    let mut irqs = Vec::new();
    assert_eq!(vp.scan(1007, &mut |v, eoi| irqs.push((v, eoi))), (0, None));
    let payload = [
        1u32.to_le_bytes().as_slice(),
        0u32.to_le_bytes().as_slice(),
        1000u64.to_le_bytes().as_slice(),
        1007u64.to_le_bytes().as_slice(),
    ]
    .concat();
    let expected = HvMessage::new(HvMessageType::HvMessageTypeTimerExpired, 0, &payload);
    assert_eq!(read_slot(&prot, 2).as_slice(), expected.as_bytes());
    assert_eq!(irqs, [(0x65, false)]);
    assert!(!HvSynicStimerConfig::from(vp.stimer_config(1)).enabled());
}

fn signal_and_collect(
    global: &GlobalSynic,
    sint: u8,
    flag: u16,
    irqs: &mut Vec<(u32, bool)>,
) -> bool {
    global
        .signal_event(VpIndex::new(0), sint, flag, &mut |v, e| irqs.push((v, e)))
        .unwrap_or_else(|_| panic!("unexpected proxied SINT"))
}

// Test: Signal a high-numbered event twice, clear guest bit, and signal again.
// Expected: Exact bit changes, duplicates suppress IRQ, clearing re-enables.
#[test]
fn event_delivery_sets_exact_guest_bit_and_deduplicates_interrupts() {
    let global = GlobalSynic::new(1);
    let mut vp = global.add_vp(VpIndex::new(0));
    let mut prot = RecordingProtection::new();
    vp.set_siefp(0x2001, &mut prot).unwrap();
    vp.set_scontrol(1);
    let sint = HvSynicSint::new().with_vector(0x71).with_auto_eoi(true);
    vp.set_sint(3, sint.into());
    let mut irqs = Vec::new();
    assert!(signal_and_collect(&global, 3, 2003, &mut irqs));
    assert!(!signal_and_collect(&global, 3, 2003, &mut irqs));
    let mut page = [0; 4096];
    prot.memory.read_at(0x2000, &mut page).unwrap();
    let mut expected = [0; 4096];
    expected[3 * 256 + 2003 / 8] = 1 << (2003 % 8);
    assert_eq!(page, expected);
    assert_eq!(irqs, [(0x71, true)]);
    prot.memory
        .write_at(0x2000 + 3 * 256 + 2003 / 8, &[0])
        .unwrap();
    assert!(signal_and_collect(&global, 3, 2003, &mut irqs));
    assert_eq!(irqs, [(0x71, true), (0x71, true)]);
}

// Test: Signal invalid VP/SINT/flag targets, disabled SINTs, and proxied SINT.
// Expected: Invalid/disabled ignored, proxy returns SintProxied, no local IRQ.
#[test]
fn event_rejection_and_proxy_forwarding_do_not_inject_local_interrupts() {
    let global = GlobalSynic::new(1);
    let mut vp = global.add_vp(VpIndex::new(0));
    let mut irqs = Vec::new();
    let mut push = |v, eoi| irqs.push((v, eoi));
    for (v, sint, flag) in [(7, 0, 0), (0, 16, 0), (0, 0, 2048), (0, 0, 0)] {
        assert!(matches!(
            global.signal_event(VpIndex::new(v), sint, flag, &mut push),
            Ok(false)
        ));
    }
    vp.set_sint(0, HvSynicSint::new().with_vector(0x60).into());
    vp.set_scontrol(0);
    assert!(matches!(
        global.signal_event(VpIndex::new(0), 0, 0, &mut push),
        Ok(false)
    ));
    vp.set_sint(0, HvSynicSint::new().with_proxy(true).into());
    assert!(matches!(
        global.signal_event(VpIndex::new(0), 0, 0, &mut push),
        Err(SintProxied)
    ));
    assert!(irqs.is_empty());
    assert_eq!(vp.proxied_sints(), 1);
}

#[derive(Default)]
struct DeniedProtection {
    requested: Vec<u64>,
    unlocked: Vec<u64>,
}

impl VtlProtectAccess for DeniedProtection {
    fn check_modify_and_lock_overlay_page(
        &mut self,
        gpn: u64,
        _check_perms: hvdef::HvMapGpaFlags,
        _new_perms: Option<hvdef::HvMapGpaFlags>,
    ) -> Result<guestmem::UserLockedPages, HvError> {
        self.requested.push(gpn);
        Err(HvError::InvalidParameter)
    }

    fn unlock_overlay_page(&mut self, gpn: u64) -> Result<(), HvError> {
        self.unlocked.push(gpn);
        Ok(())
    }
}

fn sint_value(i: u32) -> u64 {
    0x40 + u64::from(i) + if i.is_multiple_of(2) { 1 << 16 } else { 0 }
}

fn write_all_sint_and_timer_msrs(vp: &mut ProcessorSynic, prot: &mut DeniedProtection) {
    for i in 0..16u32 {
        vp.write_msr(hvdef::HV_X64_MSR_SINT0 + i, sint_value(i), prot)
            .unwrap();
    }
    for i in 0..4u32 {
        let cfg = (u64::from(i) << 16) | 2;
        vp.write_msr(hvdef::HV_X64_MSR_STIMER0_CONFIG + i * 2, cfg, prot)
            .unwrap();
        vp.write_msr(
            hvdef::HV_X64_MSR_STIMER0_COUNT + i * 2,
            0x1000 + u64::from(i),
            prot,
        )
        .unwrap();
    }
}

fn assert_all_sint_and_timer_msrs(vp: &ProcessorSynic) {
    for i in 0..16u32 {
        assert_eq!(
            vp.read_msr(hvdef::HV_X64_MSR_SINT0 + i).unwrap(),
            sint_value(i)
        );
    }
    for i in 0..4u32 {
        let cfg = vp
            .read_msr(hvdef::HV_X64_MSR_STIMER0_CONFIG + i * 2)
            .unwrap();
        let cnt = vp
            .read_msr(hvdef::HV_X64_MSR_STIMER0_COUNT + i * 2)
            .unwrap();
        assert_eq!(
            (cfg, cnt),
            ((u64::from(i) << 16) | 2, 0x1000 + u64::from(i))
        );
    }
}

// Test: Program all SINT and timer MSR slots with distinct values.
// Expected: Slots stay independent, version is 1, and EOM always reads zero.
#[test]
fn msr_slots_preserve_distinct_sint_and_timer_values() {
    let global = GlobalSynic::new(1);
    let mut vp = global.add_vp(VpIndex::new(0));
    let mut prot = DeniedProtection::default();
    assert_eq!(vp.read_msr(hvdef::HV_X64_MSR_SVERSION).unwrap(), 1);
    write_all_sint_and_timer_msrs(&mut vp, &mut prot);
    assert_all_sint_and_timer_msrs(&vp);
    vp.write_msr(hvdef::HV_X64_MSR_SCONTROL, 1, &mut prot)
        .unwrap();
    vp.write_msr(hvdef::HV_X64_MSR_EOM, u64::MAX, &mut prot)
        .unwrap();
    assert_eq!(vp.read_msr(hvdef::HV_X64_MSR_SCONTROL).unwrap(), 1);
    assert_eq!(vp.read_msr(hvdef::HV_X64_MSR_EOM).unwrap(), 0);
    assert!(prot.requested.is_empty() && prot.unlocked.is_empty());
}

// Test: Write read-only/unknown MSRs and read an unknown MSR.
// Expected: Read-only returns InvalidAccess, unknown returns Unknown, ver=1.
#[test]
fn invalid_msr_accesses_preserve_read_only_state() {
    let global = GlobalSynic::new(1);
    let mut vp = global.add_vp(VpIndex::new(0));
    let mut prot = DeniedProtection::default();
    assert!(matches!(
        vp.write_msr(hvdef::HV_X64_MSR_SVERSION, 99, &mut prot),
        Err(MsrError::InvalidAccess)
    ));
    assert!(matches!(
        vp.write_msr(0xffff_ffff, 1, &mut prot),
        Err(MsrError::Unknown)
    ));
    assert!(matches!(vp.read_msr(0xffff_ffff), Err(MsrError::Unknown)));
    assert_eq!(vp.sversion(), 1);
    assert!(prot.requested.is_empty());
}

// Test: Enable message/event overlays when protection refuses their pages.
// Expected: GPNs record, InvalidAccess returns, registers remain unchanged.
#[test]
fn denied_overlay_mapping_preserves_message_and_event_registers() {
    let global = GlobalSynic::new(1);
    let mut vp = global.add_vp(VpIndex::new(0));
    let mut prot = DeniedProtection::default();
    for (msr, initial, attempted) in [
        (hvdef::HV_X64_MSR_SIEFP, 0x5000, 0x9001),
        (hvdef::HV_X64_MSR_SIMP, 0x7000, 0xb001),
    ] {
        vp.write_msr(msr, initial, &mut prot).unwrap();
        assert!(matches!(
            vp.write_msr(msr, attempted, &mut prot),
            Err(MsrError::InvalidAccess)
        ));
        assert_eq!(vp.read_msr(msr).unwrap(), initial);
    }
    assert_eq!(prot.requested, [9, 11]);
    assert!(prot.unlocked.is_empty());
}
