// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for Hyper-V hypercall control structures and wire encodings.

use super::*;
use hypercall::*;

fn assert_translation_vtl(target: Option<Vtl>, byte: u8) {
    let input = HvInputVtl::from(target);
    assert_eq!(u8::from(input), byte);
    if let Some(target) = target {
        assert_eq!(u8::from(HvInputVtl::from(target)), byte);
    }
    let expected = 0x11 | (u64::from(byte) << 56);
    let mut x64 = TranslateGvaControlFlagsX64::from(0x11).with_input_vtl(input);
    let mut arm = TranslateGvaControlFlagsArm64::from(0x11).with_input_vtl(input);
    assert_eq!((u64::from(x64), u64::from(arm)), (expected, expected));
    assert_eq!(
        (x64.input_vtl().target_vtl(), arm.input_vtl().target_vtl()),
        (Ok(target), Ok(target))
    );
    let (next, next_byte): (_, u8) = if target == Some(Vtl::Vtl2) {
        (Vtl::Vtl1, 0x11)
    } else {
        (Vtl::Vtl2, 0x12)
    };
    x64.set_input_vtl(next.into());
    arm.set_input_vtl(next.into());
    let expected = 0x11 | (u64::from(next_byte) << 56);
    assert_eq!((u64::from(x64), u64::from(arm)), (expected, expected));
    assert_eq!(x64.input_vtl().target_vtl(), Ok(Some(next)));
    assert_eq!(arm.input_vtl().target_vtl(), Ok(Some(next)));
    x64.set_input_vtl(HvInputVtl::CURRENT_VTL);
    arm.set_input_vtl(HvInputVtl::CURRENT_VTL);
    assert_eq!((u64::from(x64), u64::from(arm)), (0x11, 0x11));
}

// Test: Set, replace, and clear target VTLs on x64 and ARM translation flags.
// Expected: Explicit replacements occupy only the top byte and independent
// permission flags survive each update.
#[test]
fn translation_target_vtl_encoding_preserves_other_control_bits() {
    for (target, byte) in [
        (None, 0),
        (Some(Vtl::Vtl0), 0x10),
        (Some(Vtl::Vtl1), 0x11),
        (Some(Vtl::Vtl2), 0x12),
    ] {
        assert_translation_vtl(target, byte);
    }
}

// Test: Decode Microsoft and open-source guest OS identifiers from wire bits.
// Expected: Vendor bit selects one layout and all identity fields survive.
#[test]
fn guest_os_identifier_discriminates_layout_without_losing_identity_fields() {
    let microsoft = HvGuestOsId::from(0x0001040000000000);
    let os = microsoft.microsoft().unwrap();
    assert_eq!((os.vendor_id(), os.os_id()), (1, 4));
    assert!(microsoft.open_source().is_none());
    assert_eq!(microsoft.as_u64().to_le_bytes(), [0, 0, 0, 0, 0, 4, 1, 0]);
    let linux = HvGuestOsId::from(0x8142010203041234);
    assert!(linux.microsoft().is_none());
    let os = linux.open_source().unwrap();
    assert_eq!(
        (os.os_type(), os.os_id(), os.version(), os.build_no()),
        (1, 0x42, 0x01020304, 0x1234)
    );
    assert_eq!(
        linux.as_u64().to_le_bytes(),
        [0x34, 0x12, 4, 3, 2, 1, 0x42, 0x81]
    );
}

// Test: Serialize I/O port range intercept parameters into InstallIntercept.
// Expected: Range endpoints occupy TLFS-defined bytes with no sign extension.
#[test]
fn install_intercept_port_range_layout_retains_endpoints() {
    for (ports, bytes) in [
        (0x3f8..=0x3ff, [0xf8, 3, 0xff, 3, 0, 0, 0, 0]),
        (0..=u16::MAX, [0, 0, 0xff, 0xff, 0, 0, 0, 0]),
    ] {
        let parameters = HvInterceptParameters::new_io_port_range(ports.clone());
        assert_eq!(parameters.as_bytes(), &bytes);
        let decoded = HvInterceptParameters::read_from_bytes(&bytes).unwrap();
        assert_eq!(decoded.io_port_range(), ports);
        let intercept = InstallIntercept {
            partition_id: 7,
            access_type_mask: 3,
            intercept_type: HvInterceptType::HvInterceptTypeX64IoPortRange,
            intercept_parameters: parameters,
        };
        assert_eq!(&intercept.as_bytes()[16..24], &bytes);
    }
}

// Test: Serialize single port, exception, and CPUID intercept parameters.
// Expected: Each selector keeps its exact TLFS bit width and byte position.
#[test]
fn install_intercept_single_port_exception_and_cpuid_layout() {
    let port = HvInterceptParameters::new_io_port(0xcf8);
    assert_eq!(port.as_bytes(), &[0xf8, 0xc, 0, 0, 0, 0, 0, 0]);
    assert_eq!(port.io_port(), 0xcf8);
    let exception = HvInterceptParameters::new_exception(14);
    assert_eq!(exception.as_bytes(), &[14, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(exception.exception(), 14);
    let raw = [2, 0, 0, 0x80, 0xff, 0xff, 0xff, 0xff];
    let cpuid = HvInterceptParameters::read_from_bytes(&raw).unwrap();
    assert_eq!(cpuid.cpuid_index(), 0x80000002);
}

// Test: Interpret simple and extended 4-KiB virtual/physical flush entries.
// Expected: Count boundaries and page numbers remain distinct in both formats.
#[test]
fn flush_page_ranges_decode_counts_without_corrupting_page_numbers() {
    let raw = 0x123456789abccfff;
    let va = HvGvaRange::from(raw);
    let pa = HvGpaRange(raw);
    assert_eq!(u64::from(va), raw);
    assert_eq!(va.as_simple().additional_pages(), 0xfff);
    assert_eq!(va.as_simple().gva_page_number(), 0x123456789abcc);
    assert_eq!(pa.as_simple().additional_pages(), 0xfff);
    assert_eq!(pa.as_simple().gpa_page_number(), 0x123456789abcc);
    let ext = 0x123456789abcc7ff;
    let va = HvGvaRange::from(ext).as_extended();
    let pa = HvGpaRange(ext).as_extended();
    assert!(!va.large_page() && !pa.large_page());
    assert_eq!(
        (va.additional_pages(), pa.additional_pages()),
        (0x7ff, 0x7ff)
    );
    assert_eq!(va.gva_page_number(), 0x123456789abcc);
    assert_eq!(pa.gpa_page_number(), 0x123456789abcc);
}

// Test: Decode extended 2-MiB and 1-GiB flush entries for both spaces.
// Expected: Page-size selection and counts do not leak into the page address.
#[test]
fn large_flush_ranges_keep_page_size_separate_from_address_and_count() {
    for (raw, is_gigabyte) in [(0x123480000805, false), (0x123480001805, true)] {
        let va = HvGvaRange::from(raw).as_extended_large_page();
        let pa = HvGpaRange(raw).as_extended_large_page();
        assert!(va.large_page() && pa.large_page());
        assert_eq!((va.page_size(), pa.page_size()), (is_gigabyte, is_gigabyte));
        assert_eq!((va.additional_pages(), pa.additional_pages()), (5, 5));
        assert_eq!(va.gva_large_page_number(), 0x123480000000 >> 21);
        assert_eq!(pa.gpa_large_page_number(), 0x123480000000 >> 21);
    }
}

// Test: Pack host visibility and VTL permissions in accept-pages attributes.
// Expected: Visibility values preserve independent memory type and VTL bits.
#[test]
fn accepted_page_attributes_preserve_visibility_and_independent_permissions() {
    for (visibility, raw) in [
        (HostVisibilityType::PRIVATE, 0x501),
        (HostVisibilityType::SHARED, 0x5c1),
        (HostVisibilityType(1), 0x541),
        (HostVisibilityType(2), 0x581),
    ] {
        let attrs = AcceptPagesAttributes::new()
            .with_memory_type(1)
            .with_vtl_set(5)
            .with_host_visibility(visibility);
        assert_eq!(u32::from(attrs), raw);
        let decoded = AcceptPagesAttributes::read_from_bytes(&raw.to_le_bytes()).unwrap();
        assert_eq!(decoded.host_visibility(), visibility);
        assert_eq!((decoded.memory_type(), decoded.vtl_set()), (1, 5));
    }
}

// Test: Pack interrupt delivery controls and per-VTL SNP injection modes.
// Expected: Known/unknown tags round-trip without altering delivery flags.
#[test]
fn interrupt_control_and_snp_modes_preserve_independent_delivery_fields() {
    let mut control = HvInterruptControl::new()
        .with_interrupt_type(HvInterruptType::HvX64InterruptTypeNmi)
        .with_x86_level_triggered(true)
        .with_x86_logical_destination_mode(true);
    assert_eq!(u64::from(control), 0x0000000300000004);
    assert_eq!(
        control.interrupt_type(),
        HvInterruptType::HvX64InterruptTypeNmi
    );
    control.set_interrupt_type(HvInterruptType(0x80000001));
    assert_eq!(u64::from(control), 0x0000000380000001);
    assert_eq!(control.interrupt_type(), HvInterruptType(0x80000001));
    let mut vsm = HvRegisterGuestVsmPartitionConfig::new()
        .with_maximum_vtl(2)
        .with_vtl0_interrupt_injection(HvSnpInterruptInjection::HvSnpRestricted)
        .with_vtl1_interrupt_injection(HvSnpInterruptInjection::HvSnpSecureAvic);
    assert_eq!(u64::from(vsm), 0xc2);
    vsm.set_vtl0_interrupt_injection(HvSnpInterruptInjection::HvSnpAlternate);
    assert_eq!(u64::from(vsm), 0xe2);
    assert_eq!(
        vsm.vtl0_interrupt_injection(),
        HvSnpInterruptInjection::HvSnpAlternate
    );
    assert_eq!(
        vsm.vtl1_interrupt_injection(),
        HvSnpInterruptInjection::HvSnpSecureAvic
    );
}
