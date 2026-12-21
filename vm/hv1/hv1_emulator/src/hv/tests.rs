// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Global hypervisor MSR, hypercall page, reference TSC, and VP-assist tests.

use super::*;
use crate::test_support::RecordingProtection;
use vmcore::reference_time::GetReferenceTime;
use vmcore::reference_time::ReferenceTimeResult;

#[cfg(guest_arch = "x86_64")]
const TEST_VENDOR: Vendor = Vendor::INTEL;
#[cfg(guest_arch = "aarch64")]
const TEST_VENDOR: Vendor = Vendor::ARM;

struct FixedTime;

impl GetReferenceTime for FixedTime {
    fn now(&self) -> ReferenceTimeResult {
        ReferenceTimeResult {
            ref_time: 0x1234_5678,
            system_time: None,
        }
    }
}

fn hypervisor(vendor: Vendor, backed_by_tsc: bool) -> GlobalHv<2> {
    GlobalHv::new(GlobalHvParams {
        max_vp_count: 2,
        vendor,
        tsc_frequency: 20_000_000,
        ref_time: ReferenceTimeSource::new(FixedTime),
        is_ref_time_backed_by_tsc: backed_by_tsc,
    })
}

fn assert_read_only_and_unknown_msrs(
    vp: &mut ProcessorVtlHv,
    protection: &mut RecordingProtection,
) {
    assert_eq!(
        vp.msr_read(hvdef::HV_X64_MSR_TSC_FREQUENCY).unwrap(),
        20_000_000
    );
    assert_eq!(
        vp.msr_read(hvdef::HV_X64_MSR_TIME_REF_COUNT).unwrap(),
        0x1234_5678
    );
    assert_eq!(vp.ref_time_now(), 0x1234_5678);
    for msr in [
        hvdef::HV_X64_MSR_VP_INDEX,
        hvdef::HV_X64_MSR_TIME_REF_COUNT,
        hvdef::HV_X64_MSR_TSC_FREQUENCY,
    ] {
        assert!(matches!(
            vp.msr_write(msr, 99, protection),
            Err(MsrError::InvalidAccess)
        ));
    }
    assert!(matches!(
        vp.msr_write(u32::MAX, 1, protection),
        Err(MsrError::Unknown)
    ));
    assert!(matches!(vp.msr_read(u32::MAX), Err(MsrError::Unknown)));
    vp.msr_write(hvdef::HV_X64_MSR_SCONTROL, 0, protection)
        .unwrap();
    assert_eq!(vp.msr_read(hvdef::HV_X64_MSR_SCONTROL).unwrap(), 0);
}

// Test: Set guest OS ID on one VP and inspect peer/other-VTL VPs and reset.
// Expected: ID is VTL-scoped, read-only MSRs are exact, reset clears state.
#[test]
fn guest_identity_is_shared_per_vtl_and_read_only_msr_values_are_exact() {
    let global = hypervisor(TEST_VENDOR, true);
    let mut first = global.add_vp(VpIndex::new(0), Vtl::Vtl0);
    let peer = global.add_vp(VpIndex::new(1), Vtl::Vtl0);
    let other = global.add_vp(VpIndex::new(0), Vtl::Vtl1);
    let mut prot = RecordingProtection::new();
    let id = 0x8123_4567_89ab_cdef;
    first
        .msr_write(hvdef::HV_X64_MSR_GUEST_OS_ID, id, &mut prot)
        .unwrap();
    assert_eq!(peer.msr_read(hvdef::HV_X64_MSR_GUEST_OS_ID).unwrap(), id);
    assert_eq!(u64::from(global.guest_os_id(Vtl::Vtl0)), id);
    assert_eq!(other.msr_read(hvdef::HV_X64_MSR_GUEST_OS_ID).unwrap(), 0);
    assert_eq!(peer.msr_read(hvdef::HV_X64_MSR_VP_INDEX).unwrap(), 1);
    assert_eq!(global.ref_time_source().now().ref_time, 0x1234_5678);
    assert_read_only_and_unknown_msrs(&mut first, &mut prot);
    let mut other_prot = RecordingProtection::new();
    global.reset(VtlArray::from([
        &mut prot as &mut dyn VtlProtectAccess,
        &mut other_prot as &mut dyn VtlProtectAccess,
    ]));
    assert_eq!(peer.msr_read(hvdef::HV_X64_MSR_GUEST_OS_ID).unwrap(), 0);
    assert_eq!(other.msr_read(hvdef::HV_X64_MSR_GUEST_OS_ID).unwrap(), 0);
}

#[cfg(guest_arch = "x86_64")]
fn verify_hypercall_page_vendor(vendor: Vendor, instruction: [u8; 3]) {
    let global = hypervisor(vendor, true);
    let mut vp = global.add_vp(VpIndex::new(0), Vtl::Vtl0);
    let mut prot = RecordingProtection::new();
    vp.msr_write(hvdef::HV_X64_MSR_HYPERCALL, 0x2001, &mut prot)
        .unwrap();
    vp.msr_write(hvdef::HV_X64_MSR_HYPERCALL, 0x2001, &mut prot)
        .unwrap();
    assert_eq!(prot.requested.len(), 1);
    let mut bytes = [0; 4096];
    prot.memory.read_at(0x2000, &mut bytes).unwrap();
    let [h0, h1, h2] = instruction;
    // Normal entry, 32/64-bit VTL calls, then 32/64-bit VTL returns.
    let code = [
        h0, h1, h2, 0xc3, 0x89, 0xc1, 0xb8, 0x11, 0, 0, 0, h0, h1, h2, 0xc3, 0x48, 0x89, 0xc8,
        0xb9, 0x11, 0, 0, 0, h0, h1, h2, 0xc3, 0x89, 0xc1, 0xb8, 0x12, 0, 0, 0, h0, h1, h2, 0xc3,
        0x48, 0x89, 0xc8, 0xb9, 0x12, 0, 0, 0, h0, h1, h2, 0xc3,
    ];
    let mut expected = [0xcc; 4096];
    expected[..code.len()].copy_from_slice(&code);
    assert_eq!(bytes, expected);
    assert_eq!(
        (
            vp.vsm_code_page_offsets(false).call_offset(),
            vp.vsm_code_page_offsets(false).return_offset()
        ),
        (4, 27)
    );
    assert_eq!(
        (
            vp.vsm_code_page_offsets(true).call_offset(),
            vp.vsm_code_page_offsets(true).return_offset()
        ),
        (15, 38)
    );
    let checked = HvMapGpaFlags::new().with_readable(true).with_writable(true);
    let changed = Some(
        HvMapGpaFlags::new()
            .with_readable(true)
            .with_user_executable(true)
            .with_kernel_executable(true),
    );
    assert_eq!(prot.requested, [(2, checked, changed)]);
    assert!(matches!(
        vp.msr_write(hvdef::HV_X64_MSR_HYPERCALL, 0x2005, &mut prot),
        Err(MsrError::InvalidAccess)
    ));
    vp.msr_write(hvdef::HV_X64_MSR_HYPERCALL, 0x3003, &mut prot)
        .unwrap();
    prot.memory.read_at(0x3000, &mut bytes).unwrap();
    assert_eq!(bytes, expected);
    assert_eq!(
        prot.requested,
        [(2, checked, changed), (3, checked, changed)]
    );
    assert_eq!(prot.unlocked, [2]);
    assert!(matches!(
        vp.msr_write(hvdef::HV_X64_MSR_HYPERCALL, 0, &mut prot),
        Err(MsrError::InvalidAccess)
    ));
    assert_eq!(vp.msr_read(hvdef::HV_X64_MSR_HYPERCALL).unwrap(), 0x3003);
    let mut other = RecordingProtection::new();
    global.reset(VtlArray::from([
        &mut prot as &mut dyn VtlProtectAccess,
        &mut other as &mut dyn VtlProtectAccess,
    ]));
    assert_eq!(vp.msr_read(hvdef::HV_X64_MSR_HYPERCALL).unwrap(), 0);
    assert_eq!(prot.unlocked, [2, 3]);
}

// Test: Enable, repeat, move, lock, and reset Intel and AMD hypercall pages.
// Expected: Stubs, INT3 padding, offsets, RX permissions, and locking hold.
#[cfg(guest_arch = "x86_64")]
#[test]
fn hypercall_pages_publish_vendor_stubs_permissions_offsets_and_locking() {
    verify_hypercall_page_vendor(Vendor::INTEL, [0x0f, 0x01, 0xc1]);
    verify_hypercall_page_vendor(Vendor::AMD, [0x0f, 0x01, 0xd9]);
}

fn verify_reference_tsc_page(backed: bool) {
    let global = hypervisor(TEST_VENDOR, backed);
    let mut vp = global.add_vp(VpIndex::new(0), Vtl::Vtl0);
    let mut prot = RecordingProtection::new();
    for (gpn, sequence) in [(2, 1u32), (3, 2)] {
        let reg = (gpn << 12) | 1;
        prot.memory.write_at(gpn << 12, &[0xa5; 4096]).unwrap();
        vp.msr_write(hvdef::HV_X64_MSR_REFERENCE_TSC, reg, &mut prot)
            .unwrap();
        vp.msr_write(hvdef::HV_X64_MSR_REFERENCE_TSC, reg, &mut prot)
            .unwrap();
        let mut bytes = [0; 4096];
        prot.memory.read_at(gpn << 12, &mut bytes).unwrap();
        if backed {
            let mut expected = [0; 4096];
            expected[..4].copy_from_slice(&sequence.to_le_bytes());
            expected[8..16].copy_from_slice(&(1u64 << 63).to_le_bytes());
            assert_eq!(bytes, expected);
        } else {
            assert_eq!(u32::from_le_bytes(bytes[..4].try_into().unwrap()), 0);
        }
        assert_eq!(vp.msr_read(hvdef::HV_X64_MSR_REFERENCE_TSC).unwrap(), reg);
    }
    assert_eq!(
        prot.requested,
        [2, 3].map(|gpn| (
            gpn,
            HvMapGpaFlags::new().with_readable(true).with_writable(true),
            Some(HvMapGpaFlags::new().with_readable(true)),
        ))
    );
    for bad in [0x3003, 0x100001] {
        assert!(matches!(
            vp.msr_write(hvdef::HV_X64_MSR_REFERENCE_TSC, bad, &mut prot),
            Err(MsrError::InvalidAccess)
        ));
    }
    assert_eq!(
        vp.msr_read(hvdef::HV_X64_MSR_REFERENCE_TSC).unwrap(),
        0x3001
    );
    assert_eq!(prot.unlocked, [2]);
    vp.msr_write(hvdef::HV_X64_MSR_REFERENCE_TSC, 0, &mut prot)
        .unwrap();
    assert_eq!(prot.unlocked, [2, 3]);
}

// Test: Publish reference-TSC pages over stale data with and without backing.
// Expected: Backed pages write half-scale wire data; unbacked set seq zero.
#[test]
fn reference_tsc_page_sequence_scale_and_permissions_match_clock_backing() {
    verify_reference_tsc_page(false);
    verify_reference_tsc_page(true);
}

fn assert_vp_assist_eoi_and_vtl_control(vp: &mut ProcessorVtlHv, prot: &RecordingProtection) {
    assert!(vp.set_lazy_eoi());
    let apic_off = offset_of!(hvdef::HvVpAssistPage, apic_assist) as u64;
    let mut actual = [0; 4];
    prot.memory.read_at(0x4000 + apic_off, &mut actual).unwrap();
    assert_eq!(actual, 1u32.to_le_bytes());
    assert!(!vp.clear_lazy_eoi());
    assert!(vp.set_lazy_eoi());
    prot.memory
        .write_at(0x4000 + apic_off, &0u32.to_le_bytes())
        .unwrap();
    assert!(vp.clear_lazy_eoi());
    let regs = [0x8123_4567_89ab_cdefu64, 0xfedc_ba98_7654_3210];
    let regs_off = offset_of!(hvdef::HvVpAssistPage, vtl_control)
        + offset_of!(hvdef::HvVpVtlControl, registers);
    let bytes = [regs[0].to_le_bytes(), regs[1].to_le_bytes()].concat();
    prot.memory
        .write_at(0x4000 + regs_off as u64, &bytes)
        .unwrap();
    assert_eq!(vp.return_registers(), regs);
    assert!(!vp.vina_asserted());
    vp.set_vina_asserted(true);
    assert!(vp.vina_asserted());
    let vina_off = offset_of!(hvdef::HvVpAssistPage, vtl_control)
        + offset_of!(hvdef::HvVpVtlControl, vina_status);
    prot.memory
        .write_at(0x4000 + vina_off as u64, &[0])
        .unwrap();
    assert!(!vp.vina_asserted());
}

// Test: Exercise lazy EOI, return regs, VINA, bad bits, and reset on VP-assist.
// Expected: ABI offsets match guest writes, bad bits reject, reset unlocks.
#[test]
fn vp_assist_guest_interactions_and_reset_preserve_the_abi() {
    let global = hypervisor(TEST_VENDOR, true);
    let mut vp = global.add_vp(VpIndex::new(0), Vtl::Vtl0);
    let mut prot = RecordingProtection::new();
    assert!(!vp.set_lazy_eoi());
    vp.msr_write(hvdef::HV_X64_MSR_VP_ASSIST_PAGE, 0x4001, &mut prot)
        .unwrap();
    assert_eq!(vp.vp_assist_page(), 0x4001);
    assert_eq!(
        vp.msr_read(hvdef::HV_X64_MSR_VP_ASSIST_PAGE).unwrap(),
        0x4001
    );
    assert_vp_assist_eoi_and_vtl_control(&mut vp, &prot);
    assert!(matches!(
        vp.msr_write(hvdef::HV_X64_MSR_VP_ASSIST_PAGE, 0x4003, &mut prot),
        Err(MsrError::InvalidAccess)
    ));
    assert_eq!(vp.vp_assist_page(), 0x4001);
    vp.reset(&mut prot);
    assert_eq!(vp.vp_assist_page(), 0);
    assert!(!vp.set_lazy_eoi());
    assert_eq!(vp.return_registers(), [0, 0]);
    assert!(!vp.vina_asserted());
    assert_eq!(prot.unlocked, [4]);
}
