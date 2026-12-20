// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

extern crate std;

use super::*;
use std::format;
use test_with_tracing::test;

const PAGING_WIDTHS: [u32; 2] = [48, 57];
const CANONICAL_SAMPLE_ADDR: u64 = 0x1234_5678;

const TSS_AVAILABLE_TYPE: u8 = 9;
const SAMPLE_GDT_INDEX: u16 = 5;
const EXPECTED_GDT_SELECTOR_BITS: u16 = 0x2b;
const EXPECTED_TSS_ATTR_BITS: u16 = 0x89;

const PTE_INITIAL_ADDR: u64 = 0x1234_5000;
const PTE_RELOCATED_ADDR: u64 = 0xabcd_e000;
const PTE_USER_RW_NX_INITIAL: u64 = 0x8000_0000_1234_5007;
const PTE_USER_RW_NX_RELOCATED: u64 = 0x8000_0000_abcd_e007;
const PTE_UNALIGNED_ADDR: u64 = 0x1234;
const PTE_SOFTWARE_SAMPLE: u64 = 0xdab0_1234_5678_9b6f;
const PTE_MAX_FRAME_ADDR: u64 = 0x000f_ffff_ffff_f000;
const PTE_HIGH_BIT_ADDR: u64 = 0x0008_0000_0000_0000;
const PTE_OUT_OF_WIDTH_ADDR: u64 = 0x0010_0000_0000_0000;

const RFLAGS_RESET_BITS: u64 = 0x2;
const RFLAGS_SAMPLE_BITS: u64 = 0x246;
const RFLAGS_MASK_BITS: u64 = 0x202;

const VMCS_FIELD_WIDTH_SHIFT: u32 = 13;
const VMCS_FIELD_INDEX_BITS: u32 = 0x12;
const VMX_EXIT_FAILED_EPT_VIOLATION: u32 = 0x8000_0030;
const VMX_DESC_INSTR_SHIFT: u32 = 28;

const TDX_PAGE_NUMBER: u64 = 0x12345;
const TDX_PAGE_ADDR_BASE: u64 = 0x1234_5000;
const TDX_OPERAND_INVALID_BITS: u64 = 0xc000_0100_1234_5678;
const TDX_OPERAND_INVALID_DETAILS: u32 = 0x1234_5678;
const TDX_FIELD_SIZE_SHIFT: u64 = 32;
const TDX_RESERVED_PAGE_LEVEL: u64 = 3;
const TDX_PENDING_EPT_VIOLATION_BITS: u64 = 6;

const SNP_FULL_128_BITS: u128 = 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00;
const SECURE_AVIC_CTRL_RAW: u64 = 0xabcd_1234_5678_9001;
const SECURE_AVIC_CTRL_PFN: u64 = 0x000a_bcd1_2345_6789;
const SECURE_AVIC_CTRL_NMI_ALLOWED: u64 = 0xabcd_1234_5678_9003;

const GHCB_PAGE_SIZE: usize = 4096;
const GHCB_PROTOCOL_OFFSET: usize = 4090;
const GHCB_USAGE_OFFSET: usize = 4092;
const GHCB_TEST_PROTOCOL: u16 = 0x1234;
const GHCB_TEST_USAGE: u32 = 0x89ab_cdef;

const X2APIC_EOI_MSR: u32 = 0x80b;
const X2APIC_ICR0_MSR: u32 = 0x830;
const MSI_ADDR_BASE_FLAGS: u32 = 0xfee0_000c;
const MSI_ADDR_WITH_IGNORED: u32 = 0xfee0_001c;
const MSI_ADDR_MAX_DEST: u32 = 0xfeef_ffec;
const MSI_ADDR_BASE_MASK: u32 = 0xfff0_000f;
const MSI_ADDR_IGNORED_BIT: u32 = 0x10;
const MSI_VIRT_DEST_MASK: u16 = 0x7fff;

const VMX_DESC_INSTR_CASES: &[(
    u32,
    vmx::GdtrOrIdtrInstruction,
    vmx::LdtrOrTrInstruction,
    bool,
)] = &[
    (
        0,
        vmx::GdtrOrIdtrInstruction::Sgdt,
        vmx::LdtrOrTrInstruction::Sldt,
        false,
    ),
    (
        1,
        vmx::GdtrOrIdtrInstruction::Sidt,
        vmx::LdtrOrTrInstruction::Str,
        false,
    ),
    (
        2,
        vmx::GdtrOrIdtrInstruction::Lgdt,
        vmx::LdtrOrTrInstruction::Lldt,
        true,
    ),
    (
        3,
        vmx::GdtrOrIdtrInstruction::Lidt,
        vmx::LdtrOrTrInstruction::Ltr,
        true,
    ),
];

const CPUID_VENDOR_CASES: &[(cpuid::Vendor, (u32, u32, u32), bool, bool)] = &[
    (
        cpuid::Vendor::INTEL,
        (0x756e_6547, 0x6c65_746e, 0x4965_6e69),
        true,
        false,
    ),
    (
        cpuid::Vendor::AMD,
        (0x6874_7541, 0x444d_4163, 0x6974_6e65),
        false,
        true,
    ),
    (
        cpuid::Vendor::HYGON,
        (0x6f67_7948, 0x656e_6975, 0x6e65_476e),
        false,
        true,
    ),
    (
        cpuid::Vendor(*b"OtherVendor!"),
        (0x6568_744f, 0x2172_6f64, 0x6e65_5672),
        false,
        false,
    ),
];

const VIRTUAL_MSI_CASES: &[(u16, u32)] = &[
    (0, MSI_ADDR_BASE_FLAGS),
    (0xff, 0xfeef_f00c),
    (0x100, 0xfee0_002c),
    (0x3fff, 0xfeef_f7ec),
    (0x4000, 0xfee0_080c),
    (MSI_VIRT_DEST_MASK, MSI_ADDR_MAX_DEST),
    (u16::MAX, MSI_ADDR_MAX_DEST),
];

// Test: Classify addresses at both canonical boundaries for 4- and 5-level.
// Expected: Only sign-extended addresses are accepted, including extremes.
#[test]
fn canonical_addresses_follow_the_selected_paging_width() {
    for bits in PAGING_WIDTHS {
        let half = 1_u64 << (bits - 1);
        for address in [0, half - 1, u64::MAX - half + 1, u64::MAX] {
            assert!(is_canonical_address(address, bits));
        }
        for address in [half, u64::MAX - half] {
            assert!(!is_canonical_address(address, bits));
        }
    }
}

// Test: Build a large system descriptor and its selector for a guest GDT.
// Expected: Both eight-byte entries retain architectural little-endian order.
#[test]
fn system_descriptor_serialization_preserves_both_gdt_entries() {
    let attributes = SegmentAttributes::new()
        .with_present(true)
        .with_segment_type(TSS_AVAILABLE_TYPE);
    let selector = SegmentSelector::from_gdt_index(SAMPLE_GDT_INDEX, USER_MODE_DPL);
    assert_eq!(selector.as_bits(), EXPECTED_GDT_SELECTOR_BITS);
    assert_eq!(attributes.as_bits(), EXPECTED_TSS_ATTR_BITS);
    let entry = LargeGdtEntry {
        limit_low: 0x67,
        base_low: 0x7788,
        base_middle: 0x66,
        attr_low: attributes.as_bits() as u8,
        attr_high: 0,
        base_high: 0x55,
        base_upper: 0x1122_3344,
        mbz: 0,
    };
    assert_eq!(
        entry.get_gdt_entries().as_bytes(),
        &[
            0x67, 0, 0x88, 0x77, 0x66, 0x89, 0, 0x55, 0x44, 0x33, 0x22, 0x11, 0, 0, 0, 0
        ]
    );
}

// Test: Relocate a writable user page while keeping access and NX flags.
// Expected: The PTE updates only its frame and exports the new address.
#[test]
fn page_relocation_preserves_page_permissions() {
    let mut pte = Pte::new()
        .with_present(true)
        .with_read_write(true)
        .with_user(true)
        .with_no_execute(true)
        .with_address(PTE_INITIAL_ADDR);
    assert_eq!(pte.address(), PTE_INITIAL_ADDR);
    assert_eq!(pte.into_bits(), PTE_USER_RW_NX_INITIAL);
    pte.set_address(PTE_RELOCATED_ADDR);
    assert_eq!(pte.address(), PTE_RELOCATED_ADDR);
    assert_eq!(pte.into_bits(), PTE_USER_RW_NX_RELOCATED);
}

// Test: Try to encode a physical address that is not page aligned.
// Expected: PTE construction panics rather than discarding low offset bits.
#[test]
#[should_panic]
fn pte_rejects_unaligned_physical_addresses() {
    Pte::new().with_address(PTE_UNALIGNED_ADDR);
}

// Test: Apply an architectural flag mask to the reset RFLAGS value.
// Expected: Reset retains the mandatory bit while unrelated flags stay clear.
#[test]
fn reset_flags_and_bit_masks_preserve_architectural_bits() {
    assert_eq!(RFlags::at_reset().into_bits(), RFLAGS_RESET_BITS);
    let masked = RFlags::from_bits(RFLAGS_SAMPLE_BITS) & RFlags::from_bits(RFLAGS_MASK_BITS);
    assert_eq!(masked.into_bits(), RFLAGS_MASK_BITS);
}

// Test: Decode VMCS field widths and the basic reason in a failed VM entry.
// Expected: Width encodings and exit flags do not overlap neighboring fields.
#[test]
fn vmx_field_and_exit_encodings_decode_architectural_values() {
    use vmx::*;
    for (bits, expected) in [
        (0, FieldWidth::Width16),
        (1, FieldWidth::Width64),
        (2, FieldWidth::Width32),
        (3, FieldWidth::WidthNatural),
    ] {
        let field = VmcsField::from_bits((bits << VMCS_FIELD_WIDTH_SHIFT) | VMCS_FIELD_INDEX_BITS);
        assert_eq!(field.field_width(), expected);
        assert_eq!(
            VmcsField::new().with_field_width(expected).into_bits(),
            bits << VMCS_FIELD_WIDTH_SHIFT
        );
    }
    let exit = VmxExit::from_bits(VMX_EXIT_FAILED_EPT_VIOLATION);
    assert_eq!(exit.basic_reason(), VmxExitBasic::EPT_VIOLATION);
    assert!(exit.vm_enter_failed());
    assert_eq!(
        VmxExit::new()
            .with_basic_reason(VmxExitBasic::CPUID)
            .into_bits(),
        VmxExitBasic::CPUID.0 as u32
    );
}

// Test: Decode all descriptor-table load/store instruction qualifiers.
// Expected: Each opcode maps to its instruction and load/store direction.
#[test]
fn vmx_descriptor_instruction_qualifiers_distinguish_loads_and_stores() {
    use vmx::*;
    for &(bits, gdtr, ldtr, load) in VMX_DESC_INSTR_CASES {
        let shifted = bits << VMX_DESC_INSTR_SHIFT;
        let a = GdtrOrIdtrInstructionInfo::from_bits(shifted).instruction();
        let b = LdtrOrTrInstructionInfo::from_bits(shifted).instruction();
        assert_eq!((a, b, a.is_load(), b.is_load()), (gdtr, ldtr, load, load));
        assert_eq!(
            GdtrOrIdtrInstructionInfo::new()
                .with_instruction(a)
                .into_bits(),
            shifted
        );
        assert_eq!(
            LdtrOrTrInstructionInfo::new()
                .with_instruction(b)
                .into_bits(),
            shifted
        );
    }
}

// Test: Encode TDX page levels and TDCALL result codes in register operands.
// Expected: Page levels, GPAs, result codes, and details keep wire positions.
#[test]
fn tdx_page_levels_and_call_results_preserve_wire_layout() {
    use tdx::*;
    for (bits, level) in [
        (0, TdgMemPageLevel::Size4k),
        (1, TdgMemPageLevel::Size2Mb),
        (2, TdgMemPageLevel::Size1Gb),
    ] {
        let operand = TdgMemPageReleaseRcx::from_bits(TDX_PAGE_ADDR_BASE | bits);
        assert_eq!(operand.level(), level);
        assert_eq!(
            TdgMemPageReleaseRcx::new()
                .with_level(level)
                .with_gpa_page_number(TDX_PAGE_NUMBER)
                .into_bits(),
            TDX_PAGE_ADDR_BASE | bits
        );
    }
    let result = TdCallResult::from_bits(TDX_OPERAND_INVALID_BITS);
    assert_eq!(result.code(), TdCallResultCode::OPERAND_INVALID);
    assert_eq!(result.details(), TDX_OPERAND_INVALID_DETAILS);
    assert_eq!(
        TdCallResult::new()
            .with_code(TdCallResultCode::OPERAND_INVALID)
            .with_details(7)
            .into_bits(),
        0xc000_0100_0000_0007
    );
}

// Test: Encode TDX extended field context codes and exit qualification types.
// Expected: Context and qualification types round-trip at wire bit offsets.
#[test]
fn tdx_context_and_exit_qualification_preserve_wire_layout() {
    use tdx::*;
    let context = TdxExtendedFieldCode::new().with_context_code(TdxContextCode::TD_VCPU);
    assert_eq!(
        TdxExtendedFieldCode::from_bits(context.into_bits()).context_code(),
        TdxContextCode::TD_VCPU
    );
    let exit = TdxExtendedExitQualification::from_bits(TDX_PENDING_EPT_VIOLATION_BITS);
    assert_eq!(
        exit.ty(),
        TdxExtendedExitQualificationType::PENDING_EPT_VIOLATION
    );
    assert_eq!(
        TdxExtendedExitQualification::new()
            .with_ty(exit.ty())
            .into_bits(),
        TDX_PENDING_EPT_VIOLATION_BITS
    );
}

// Test: Decode each TDX metadata width using a raw field-code operand.
// Expected: Decoded width and re-encoded operand match the wire bits.
#[test]
fn tdx_metadata_field_sizes_decode_all_encodings() {
    use tdx::*;
    for (bits, size) in [
        (0, FieldSize::Invalid),
        (1, FieldSize::Size16Bit),
        (2, FieldSize::Size32Bit),
        (3, FieldSize::Size64Bit),
    ] {
        let shifted = bits << TDX_FIELD_SIZE_SHIFT;
        let field = TdxExtendedFieldCode::from_bits(shifted);
        assert_eq!(field.field_size() as u64, bits);
        assert_eq!(
            TdxExtendedFieldCode::new()
                .with_field_size(size)
                .into_bits(),
            shifted
        );
    }
}

// Test: Decode a reserved TDX page level supplied by a register operand.
// Expected: Invalid level panics instead of mapping to a valid page size.
#[test]
#[should_panic(expected = "invalid TdgMemPageLevel value")]
fn tdx_rejects_reserved_page_levels() {
    tdx::TdgMemPageReleaseRcx::from_bits(TDX_RESERVED_PAGE_LEVEL).level();
}

// Test: Serialize SNP segment and XMM registers with distinct halves.
// Expected: Both register types preserve the full 128-bit hardware layout.
#[test]
fn snp_register_serialization_preserves_all_128_bits() {
    let selector = snp::SevSelector::from(SNP_FULL_128_BITS);
    assert_eq!(selector.base, 0x1122_3344_5566_7788);
    assert_eq!(selector.limit, 0x99aa_bbcc);
    assert_eq!(selector.attrib, 0xddee);
    assert_eq!(selector.selector, 0xff00);
    assert_eq!(selector.as_bytes(), SNP_FULL_128_BITS.to_le_bytes());
    assert_eq!(selector.as_u128(), SNP_FULL_128_BITS);
    let xmm = snp::SevXmmRegister::from(SNP_FULL_128_BITS);
    assert_eq!(xmm.as_bytes(), SNP_FULL_128_BITS.to_le_bytes());
    assert_eq!(xmm.as_u128(), SNP_FULL_128_BITS);
    assert_eq!(u8::from(snp::Vmpl::Vmpl3), 3);
}

// Test: Decode a full-width SecureAvicControl register and enable NMI.
// Expected: Enable, allowed-NMI, and PFN fields decode and survive updates.
#[test]
fn secure_avic_control_decodes_full_width_and_permits_nmi() {
    let ctrl = snp::SecureAvicControl::from(SECURE_AVIC_CTRL_RAW);
    assert!(ctrl.secure_avic_en());
    assert!(!ctrl.allowed_nmi());
    assert_eq!(ctrl.guest_apic_backing_page_ptr(), SECURE_AVIC_CTRL_PFN);
    assert_eq!(
        ctrl.with_allowed_nmi(true).into_bits(),
        SECURE_AVIC_CTRL_NMI_ALLOWED
    );
}

// Test: Decode GHCB page trailer from guest bytes and re-encode its tags.
// Expected: Unknown usage and protocol encodings survive without truncation.
#[test]
fn ghcb_trailer_preserves_protocol_and_usage_encodings() {
    let mut bytes = [0u8; GHCB_PAGE_SIZE];
    bytes[GHCB_PROTOCOL_OFFSET..GHCB_USAGE_OFFSET]
        .copy_from_slice(&GHCB_TEST_PROTOCOL.to_le_bytes());
    bytes[GHCB_USAGE_OFFSET..].copy_from_slice(&GHCB_TEST_USAGE.to_le_bytes());
    let page = snp::GhcbPage::read_from_bytes(&bytes).unwrap();
    assert_eq!(page.protocol_version.into_bits(), GHCB_TEST_PROTOCOL);
    assert_eq!(page.ghcb_usage.into_bits(), GHCB_TEST_USAGE);
    assert_eq!(
        snp::GhcbProtocolVersion::from_bits(GHCB_TEST_PROTOCOL)
            .into_bits()
            .to_le_bytes(),
        bytes[GHCB_PROTOCOL_OFFSET..GHCB_USAGE_OFFSET]
    );
    assert_eq!(
        snp::GhcbUsage::from_bits(GHCB_TEST_USAGE)
            .into_bits()
            .to_le_bytes(),
        bytes[GHCB_USAGE_OFFSET..]
    );
}

// Test: Convert legacy APIC destinations, x2APIC MSRs, and virtual MSIs.
// Expected: Routing IDs occupy wire fields without changing vector/base bits.
#[test]
fn apic_and_msi_destination_updates_preserve_other_message_bits() {
    let mut icr = apic::Icr::new().with_vector(0x42).with_xapic_mda(0x34);
    assert_eq!(icr.into_bits(), 0x3400_0000_0000_0042);
    assert_eq!(icr.xapic_mda(), 0x34);
    icr.set_xapic_mda(0x56);
    assert_eq!(icr.into_bits(), 0x5600_0000_0000_0042);
    assert_eq!(apic::ApicRegister::EOI.x2apic_msr(), X2APIC_EOI_MSR);
    assert_eq!(apic::ApicRegister::ICR0.x2apic_msr(), X2APIC_ICR0_MSR);
    let mut address = msi::MsiAddress::from_bits(MSI_ADDR_BASE_FLAGS).with_virt_destination(0x1234);
    assert_eq!(address.into_bits(), 0xfee3_424c);
    assert_eq!(address.virt_destination(), 0x1234);
    address.set_virt_destination(MSI_VIRT_DEST_MASK);
    assert_eq!(address.virt_destination(), MSI_VIRT_DEST_MASK);
    assert_eq!(
        address.into_bits() & MSI_ADDR_BASE_MASK,
        MSI_ADDR_BASE_FLAGS
    );
}

// Test: Decode CPUID vendor registers, compatibility flags, and Display output.
// Expected: Register order matches CPUID; invalid UTF-8 formats byte values.
#[test]
fn cpuid_vendors_preserve_register_order_and_diagnostics() {
    use cpuid::Vendor;
    for &(vendor, registers, intel, amd) in CPUID_VENDOR_CASES {
        let (ebx, ecx, edx) = vendor.to_ebx_ecx_edx();
        assert_eq!((ebx, ecx, edx), registers);
        assert_eq!(
            Vendor::from_ebx_ecx_edx(registers.0, registers.1, registers.2),
            vendor
        );
        assert_eq!(vendor.is_intel_compatible(), intel);
        assert_eq!(vendor.is_amd_compatible(), amd);
    }
    assert_eq!(format!("{}", Vendor::INTEL), "GenuineIntel");
    assert_eq!(format!("{:>14}", Vendor::AMD), "  AuthenticAMD");
    assert_eq!(
        format!("{}", Vendor([0xff; 12])),
        "[255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255]"
    );
}

// Test: Generate full-width segment and RFLAGS values from fuzzing input.
// Expected: High bits survive arbitrary generation for all register fields.
#[cfg(feature = "arbitrary")]
#[test]
fn arbitrary_segment_and_rflags_retain_full_width_fields() {
    use arbitrary::Arbitrary;
    use arbitrary::Unstructured;
    let bytes = [0xff; 64];
    assert_eq!(
        SegmentAttributes::arbitrary(&mut Unstructured::new(&bytes))
            .unwrap()
            .as_bits(),
        u16::MAX
    );
    let segment = SegmentRegister::arbitrary(&mut Unstructured::new(&bytes)).unwrap();
    assert_eq!(segment.base, u64::MAX);
    assert_eq!(segment.limit, u32::MAX);
    assert_eq!(segment.selector, u16::MAX);
    assert_eq!(segment.attributes.as_bits(), u16::MAX);
    assert_eq!(
        RFlags::arbitrary(&mut Unstructured::new(&bytes))
            .unwrap()
            .into_bits(),
        u64::MAX
    );
}

// Test: Generate CPUID vendors across byte seeds with Arbitrary.
// Expected: Both known architectural vendors and arbitrary byte vendors appear.
#[cfg(feature = "arbitrary")]
#[test]
fn arbitrary_cpuid_vendor_generates_known_and_other_values() {
    use arbitrary::Arbitrary;
    use arbitrary::Unstructured;
    let mut known = false;
    let mut other = false;
    for seed in 0..=255 {
        let bytes = [seed; 64];
        let vendor = cpuid::Vendor::arbitrary(&mut Unstructured::new(&bytes)).unwrap();
        if [
            cpuid::Vendor::INTEL,
            cpuid::Vendor::AMD,
            cpuid::Vendor::HYGON,
        ]
        .contains(&vendor)
        {
            known = true;
        } else {
            other = true;
        }
    }
    assert!(known && other);
}

// Test: Flip each bit of positive and negative canonical guest addresses.
// Expected: Payload bits stay valid; any broken sign-extension bit fails.
#[test]
fn canonical_validation_checks_every_sign_extension_bit() {
    for bits in PAGING_WIDTHS {
        for address in [CANONICAL_SAMPLE_ADDR, !CANONICAL_SAMPLE_ADDR] {
            for bit in 0..64 {
                let changed = address ^ (1_u64 << bit);
                assert_eq!(
                    is_canonical_address(changed, bits),
                    bit < bits - 1,
                    "{bits}-bit address {changed:#018x}, changed bit {bit}"
                );
            }
        }
    }
}

// Test: Relocate a PTE at zero, maximum, and high-bit physical boundaries.
// Expected: All 40 PFN bits survive while permissions and SW bits stay intact.
#[test]
fn page_relocation_retains_full_frame_width_and_software_bits() {
    let original = Pte::from_bits(PTE_SOFTWARE_SAMPLE);
    for (address, expected) in [
        (0, 0xdab0_0000_0000_0b6f),
        (PTE_MAX_FRAME_ADDR, 0xdabf_ffff_ffff_fb6f),
        (PTE_HIGH_BIT_ADDR, 0xdab8_0000_0000_0b6f),
    ] {
        let built = original.with_address(address);
        assert_eq!(built.address(), address);
        assert_eq!(built.into_bits(), expected);
        let mut updated = original;
        updated.set_address(address);
        assert_eq!(updated.address(), address);
        assert_eq!(updated.into_bits(), expected);
    }
}

// Test: Attempt unaligned and out-of-width relocations on an existing PTE.
// Expected: Rejected addresses panic without modifying the original mapping.
#[test]
fn pte_rejected_relocation_keeps_original_mapping() {
    for address in [1, 0xfff, PTE_OUT_OF_WIDTH_ADDR, u64::MAX] {
        let mut pte = Pte::from_bits(PTE_USER_RW_NX_INITIAL);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pte.set_address(address);
        }));
        assert!(result.is_err(), "accepted invalid address {address:#x}");
        assert_eq!(pte.into_bits(), PTE_USER_RW_NX_INITIAL);
    }
}

// Test: Decode and replace virtual MSI destinations across split boundaries,
//       including the ignored extension bit and values above 15-bit width.
// Expected: Routing IDs match wire fixtures; updates clear the ignored bit
//       and preserve base address, destination mode, and redirection hint.
#[test]
fn virtual_msi_destinations_preserve_routing_flags_and_width() {
    for &(destination, wire) in VIRTUAL_MSI_CASES {
        let decoded = msi::MsiAddress::from_bits(wire);
        assert_eq!(decoded.virt_destination(), destination & MSI_VIRT_DEST_MASK);
        let ignored_bit = msi::MsiAddress::from_bits(wire | MSI_ADDR_IGNORED_BIT);
        assert_eq!(
            ignored_bit.virt_destination(),
            destination & MSI_VIRT_DEST_MASK
        );
        let built =
            msi::MsiAddress::from_bits(MSI_ADDR_WITH_IGNORED).with_virt_destination(destination);
        assert_eq!(built.into_bits(), wire);
        let mut updated = msi::MsiAddress::from_bits(MSI_ADDR_MAX_DEST);
        updated.set_virt_destination(destination);
        assert_eq!(updated.into_bits(), wire);
    }
}
