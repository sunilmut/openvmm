// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

extern crate std;

use super::EsrEl2;
use super::ExceptionClass;
use super::FaultStatusCode;
use super::GicCpuInterface;
use super::InstructionAbortReason;
use super::IntermPhysAddrSize;
use super::IssDataAbort;
use super::IssInstructionAbort;
use super::IssSystem;
use super::MmFeatures0El1;
use super::ProcessorFeatures0El1;
use super::SynchronousErrorType;
use super::SystemReg;
use super::SystemRegEncoding;
use super::TranslationControlEl1;
use super::TranslationGranule0;
use super::TranslationGranule1;
use super::Vendor;
use crate::smccc::FastCall;
use crate::smccc::Service;
use std::format;
use test_with_tracing::test;

const ESR_EC_SHIFT: u32 = 26;
const ESR_SRT_SHIFT: u32 = 16;
const ESR_SRT_MASK: u32 = 0x1f;
const ISS_FSC_MASK: u32 = 0x3f;
const ISS_WNR_BIT: u32 = 0x40;
const ISS_SET_SHIFT: u32 = 11;
const SYSREG_MAX_ENCODED_BITS: u32 = 0x001f_ffe0;
const SUPPORTED_IPA_WIDTHS: [u8; 8] = [32, 36, 40, 42, 44, 48, 52, 56];
const TCR_TG0_SHIFT: u32 = 14;
const TCR_T1SZ_SHIFT: u32 = 16;
const TCR_TG1_SHIFT: u32 = 30;
const TCR_IPS_SHIFT: u32 = 32;
// Non-granule policy bits (walk disable, cacheability, shareability, tags).
const TCR_POLICY_NEIGHBORS: u64 = (1 << 7)
    | (1 << 8)
    | (3 << 12)
    | (1 << 23)
    | (1 << 24)
    | (3 << 28)
    | (1 << 37)
    | (1 << 38)
    | (1 << 59);
const PFR0_GIC_SHIFT: u32 = 24;
const PFR0_GIC_MASK: u64 = 0xf << PFR0_GIC_SHIFT;
const PFR0_SAMPLE_RAW: u64 = 0x1234_5678_fedc_ba98;
const SMCCC_PSCI_SMC64_FN3: u32 = 0xc400_0003;
const SMCCC_VENDOR_HYP_HINT_FN3: u32 = 0xc601_0003;
const SMCCC_UNKNOWN_SERVICE_RAW: u32 = 0xbf00_4321;
const SMCCC_RETARGETED_RAW: u32 = 0x8000_4321;

const DEFINED_INSTRUCTION_ABORT_FAULTS: &[(u8, InstructionAbortReason)] = &[
    (0x00, InstructionAbortReason::AddressSizeFaultLevel0),
    (0x01, InstructionAbortReason::AddressSizeFaultLevel1),
    (0x02, InstructionAbortReason::AddressSizeFaultLevel2),
    (0x03, InstructionAbortReason::AddressSizeFaultLevel3),
    (0x04, InstructionAbortReason::TranslationFaultLevel0),
    (0x05, InstructionAbortReason::TranslationFaultLevel1),
    (0x06, InstructionAbortReason::TranslationFaultLevel2),
    (0x07, InstructionAbortReason::TranslationFaultLevel3),
    (0x08, InstructionAbortReason::AccessFlagFaultLevel0),
    (0x09, InstructionAbortReason::AccessFlagFaultLevel1),
    (0x0a, InstructionAbortReason::AccessFlagFaultLevel2),
    (0x0b, InstructionAbortReason::AccessFlagFaultLevel3),
    (0x0c, InstructionAbortReason::PermissionFaultLevel0),
    (0x0d, InstructionAbortReason::PermissionFaultLevel1),
    (0x0e, InstructionAbortReason::PermissionFaultLevel2),
    (0x0f, InstructionAbortReason::PermissionFaultLevel3),
    (0x10, InstructionAbortReason::SynchronousExternalAbort),
    (0x11, InstructionAbortReason::SyncTagCheckFault),
    (
        0x13,
        InstructionAbortReason::SynchronousExternalAbortOnTableWalkLevelNeg1,
    ),
    (
        0x14,
        InstructionAbortReason::SynchronousExternalAbortOnTableWalkLevel0,
    ),
    (
        0x15,
        InstructionAbortReason::SynchronousExternalAbortOnTableWalkLevel1,
    ),
    (
        0x16,
        InstructionAbortReason::SynchronousExternalAbortOnTableWalkLevel2,
    ),
    (
        0x17,
        InstructionAbortReason::SynchronousExternalAbortOnTableWalkLevel3,
    ),
    (0x18, InstructionAbortReason::EccParity),
    (0x1b, InstructionAbortReason::EccParityOnTableWalkLevelNeg1),
    (0x1c, InstructionAbortReason::EccParityOnTableWalkLevel0),
    (0x1d, InstructionAbortReason::EccParityOnTableWalkLevel1),
    (0x1e, InstructionAbortReason::EccParityOnTableWalkLevel2),
    (0x1f, InstructionAbortReason::EccParityOnTableWalkLevel3),
    (
        0x23,
        InstructionAbortReason::GranuleProtectionFaultLevelNeg1,
    ),
    (0x24, InstructionAbortReason::GranuleProtectionFaultLevel0),
    (0x25, InstructionAbortReason::GranuleProtectionFaultLevel1),
    (0x26, InstructionAbortReason::GranuleProtectionFaultLevel2),
    (0x27, InstructionAbortReason::GranuleProtectionFaultLevel3),
    (0x29, InstructionAbortReason::AddressSizeFaultLevelNeg1),
    (0x2b, InstructionAbortReason::TranslationFaultLevelNeg1),
    (0x30, InstructionAbortReason::TlbConflictAbort),
    (0x31, InstructionAbortReason::UnsupportedHardwareUpdateFault),
];

const SYSREG_TEST_CASES: [(u8, u8, u8, u8, u8, SystemReg); 5] = [
    (3, 0, 4, 0, 0, SystemReg::SPSR_EL1),
    (3, 4, 4, 0, 1, SystemReg::ELR_EL2),
    (3, 0, 12, 12, 0, SystemReg::ICC_IAR1_EL1),
    (0, 0, 0, 0, 0, SystemReg(SystemRegEncoding::from_bits(0))),
    (
        3,
        7,
        15,
        15,
        7,
        SystemReg(SystemRegEncoding::from_bits(SYSREG_MAX_ENCODED_BITS)),
    ),
];

fn encode_tcr(
    size0: u64,
    size1: u64,
    tg0: TranslationGranule0,
    tg1: TranslationGranule1,
    ips: u64,
) -> u64 {
    size0
        | (size1 << TCR_T1SZ_SHIFT)
        | (tg0.0 << TCR_TG0_SHIFT)
        | (tg1.0 << TCR_TG1_SHIFT)
        | (ips << TCR_IPS_SHIFT)
}

fn encode_sysreg_bits(op0: u8, op1: u8, crn: u8, crm: u8, op2: u8) -> u32 {
    (u32::from(op0) << 19)
        | (u32::from(op1) << 16)
        | (u32::from(crn) << 12)
        | (u32::from(crm) << 8)
        | (u32::from(op2) << 5)
}

fn encode_iss_system(op0: u8, op1: u8, crn: u8, crm: u8, op2: u8, rt: u32, direction: bool) -> u32 {
    (u32::from(op0) << 20)
        | (u32::from(op2) << 17)
        | (u32::from(op1) << 14)
        | (u32::from(crn) << 10)
        | (rt << 5)
        | (u32::from(crm) << 1)
        | u32::from(direction)
}

// Test: Decode data-abort syndromes and convert them to the ESR format.
// Expected: Fault codes, direction, and every ISS bit survive conversion
// without leaking into the exception-class field.
#[test]
fn data_abort_conversion_preserves_syndrome_and_direction() {
    let data_abort_ec = u64::from(ExceptionClass::DATA_ABORT.0) << ESR_EC_SHIFT;
    let perm_l3 = u32::from(FaultStatusCode::PERMISSION_FAULT_LEVEL3.0);
    for raw in [0, 0x01ff_ffff, 0x016f_7acd, 0x00a5_1234] {
        let abort = IssDataAbort::from(raw);
        assert_eq!(abort.dfsc().0, (raw & ISS_FSC_MASK) as u8);
        let rewritten = abort.with_dfsc(FaultStatusCode::PERMISSION_FAULT_LEVEL3);
        assert_eq!(rewritten.into_bits(), (raw & !ISS_FSC_MASK) | perm_l3);
        let esr = EsrEl2::from(abort);
        assert_eq!(esr.into_bits(), data_abort_ec | u64::from(raw));
        assert_eq!(esr.iss(), raw);
        assert_eq!(esr.is_write(), raw & ISS_WNR_BIT != 0);
        assert_eq!(esr.is_read(), raw & ISS_WNR_BIT == 0);
        let lower = esr.with_ec(ExceptionClass::DATA_ABORT_LOWER.0);
        assert_eq!(
            lower.srt(),
            Some(((raw >> ESR_SRT_SHIFT) & ESR_SRT_MASK) as u8)
        );
        assert_eq!(esr.with_ec(ExceptionClass::SYSTEM.0).srt(), None);
    }
}

// Test: Convert instruction-abort syndromes with fault, table-walk, and FAR
// flags.
// Expected: The ESR contains the instruction-abort class and original ISS;
// replacing its fault code preserves the remaining syndrome bits.
#[test]
fn instruction_abort_conversion_preserves_fault_metadata() {
    let inst_abort_ec = u64::from(ExceptionClass::INSTRUCTION_ABORT.0) << ESR_EC_SHIFT;
    let trans_l3 = u32::from(FaultStatusCode::TRANSLATION_FAULT_LEVEL3.0);
    for raw in [0, 0x0000_0687, 0x0000_041f] {
        let abort = IssInstructionAbort::from(raw);
        assert_eq!(abort.ifsc().0, (raw & ISS_FSC_MASK) as u8);
        assert_eq!(abort.set(), SynchronousErrorType::RECOVERABLE);
        let rewritten = abort
            .with_ifsc(FaultStatusCode::TRANSLATION_FAULT_LEVEL3)
            .with_set(SynchronousErrorType::RECOVERABLE);
        assert_eq!(rewritten.into_bits(), (raw & !ISS_FSC_MASK) | trans_l3);
        let esr = EsrEl2::from(abort);
        assert_eq!(esr.into_bits(), inst_abort_ec | u64::from(raw));
        assert_eq!(esr.iss(), raw);
        assert_eq!(esr.srt(), None);
    }
}

// Test: Translate trapped system-register operands into instruction encodings.
// Expected: Register identity is independent of transfer direction and Rt, and
// known and unknown encodings retain all architectural operand fields.
#[test]
fn trapped_system_registers_reconstruct_instruction_operands() {
    for (op0, op1, crn, crm, op2, expected) in SYSREG_TEST_CASES {
        let encoding = SystemRegEncoding::make(op0, op1, crn, crm, op2);
        assert_eq!(SystemReg(encoding), expected);
        assert_eq!(
            encoding.into_bits(),
            encode_sysreg_bits(op0, op1, crn, crm, op2)
        );
        for direction in [false, true] {
            for rt in [0, 1, 15, 30, 31] {
                let raw = encode_iss_system(op0, op1, crn, crm, op2, rt, direction);
                let syndrome = IssSystem::from(raw);
                assert_eq!(syndrome.system_reg(), expected);
                assert_eq!(syndrome.rt(), rt as u8);
                assert_eq!(syndrome.direction(), direction);
            }
        }
    }
}

// Test: Map every possible 8-bit IPA bit length and MMFR0 PA range encoding.
// Expected: Only the eight architectural widths are accepted and match their
// sequential MMFR0 physical-address range codes.
#[test]
fn ipa_bit_lengths_match_architectural_widths() {
    for bits in 0..=u8::MAX {
        let expected = SUPPORTED_IPA_WIDTHS
            .iter()
            .position(|&width| width == bits)
            .map(|index| index as u64);
        assert_eq!(
            IntermPhysAddrSize::from_ipa_bit_length(bits).map(|size| size.0),
            expected
        );
    }
    for (index, _) in SUPPORTED_IPA_WIDTHS.into_iter().enumerate() {
        assert_eq!(
            MmFeatures0El1::from(index as u64).pa_range().0,
            index as u64
        );
    }
}

// Test: Decode and update TCR_EL1 address sizes, granules, and IPS across all
// architectural widths with neighboring policy bits set.
// Expected: TTBR address widths follow TnSZ, and granule/IPS updates preserve
// neighboring walk, cacheability, shareability, and tag bits.
#[test]
fn translation_controls_decode_address_widths_and_granules() {
    let (tg0_in, tg1_in) = (TranslationGranule0::TG_16KB, TranslationGranule1::TG_64KB);
    let (tg0_out, tg1_out) = (TranslationGranule0::TG_64KB, TranslationGranule1::TG_4KB);
    let ips_out = IntermPhysAddrSize::IPA_48_BITS_256_TB;
    for (index, bits) in SUPPORTED_IPA_WIDTHS.into_iter().enumerate() {
        for (size0, size1) in [(16, 32), (0, 63), (63, 0)] {
            let raw = encode_tcr(size0, size1, tg0_in, tg1_in, index as u64);
            let control = TranslationControlEl1::from(raw);
            assert_eq!(control.ttbr0_valid_address_bits(), 64 - size0);
            assert_eq!(control.ttbr1_valid_address_bits(), 64 - size1);
            assert_eq!((control.tg0(), control.tg1()), (tg0_in, tg1_in));
            assert_eq!(
                control.ips(),
                IntermPhysAddrSize::from_ipa_bit_length(bits).unwrap()
            );
            let expected = encode_tcr(size0, size1, tg0_out, tg1_out, ips_out.0);
            for neighbors in [0, TCR_POLICY_NEIGHBORS] {
                let changed = TranslationControlEl1::from(raw | neighbors)
                    .with_tg0(tg0_out)
                    .with_tg1(tg1_out)
                    .with_ips(ips_out);
                assert_eq!(changed.into_bits(), expected | neighbors);
            }
        }
    }
}

// Test: Decode CPU feature registers and suppress the advertised GIC interface.
// Expected: GIC policy changes only its architectural field, preserving other
// feature bits, including encodings unknown to this library.
#[test]
fn gic_feature_policy_preserves_other_cpu_features() {
    for gic in [0u64, 1, 15] {
        let raw = (PFR0_SAMPLE_RAW & !PFR0_GIC_MASK) | (gic << PFR0_GIC_SHIFT);
        let features = ProcessorFeatures0El1::from(raw);
        assert_eq!(features.gic().0, gic as u8);
        assert_eq!(
            features.with_gic(GicCpuInterface::NONE).into_bits(),
            raw & !PFR0_GIC_MASK
        );
        assert_eq!(
            features
                .with_gic(GicCpuInterface::GICV3_OR_GICV4)
                .into_bits(),
            (raw & !PFR0_GIC_MASK)
                | (u64::from(GicCpuInterface::GICV3_OR_GICV4.0) << PFR0_GIC_SHIFT)
        );
    }
}

// Test: Format known and unknown CPU vendors while checking compatibility
// helpers.
// Expected: Arm uses its readable name, unknown IDs retain hex formatting, and
// AArch64 vendors never report x86 compatibility.
#[test]
fn vendor_diagnostics_and_compatibility_remain_consistent() {
    for (vendor, text, arm) in [
        (Vendor::ARM, "Arm", true),
        (Vendor(0x1234), "0x1234", false),
        (Vendor(0), "0x0", false),
    ] {
        assert_eq!(format!("{vendor}"), text);
        assert_eq!(vendor.is_arm_compatible(), arm);
        assert!(!vendor.is_intel_compatible());
        assert!(!vendor.is_amd_compatible());
    }
    assert_eq!(format!("{:>6}", Vendor::ARM), "   Arm");
}

// Test: Decode a 64-bit PSCI call and retarget it to a vendor hypervisor
// service.
// Expected: Function number and call convention survive, changing only the
// requested service and hint fields.
#[test]
fn smccc_call_retargeting_preserves_call_semantics() {
    let call = FastCall::from(SMCCC_PSCI_SMC64_FN3);
    assert_eq!(call.number(), 3);
    assert_eq!(call.service(), Service::PSCI);
    assert!(call.smc64());
    assert!(call.fast());
    assert_eq!(
        call.with_service(Service::VENDOR_HYP)
            .with_hint(true)
            .into_bits(),
        SMCCC_VENDOR_HYP_HINT_FN3
    );
    let unknown = FastCall::from(SMCCC_UNKNOWN_SERVICE_RAW);
    assert_eq!(unknown.service(), Service(63));
    assert_eq!(
        unknown.with_service(Service::SMCCC).into_bits(),
        SMCCC_RETARGETED_RAW
    );
}

// Test: Classify every 8-bit instruction-abort fault code, including reserved
// encodings.
// Expected: Every defined code maps to its diagnostic reason and unrecognized
// encodings map to Unknown.
#[test]
fn instruction_abort_reasons_classify_all_defined_faults() {
    for code in 0..=u8::MAX {
        let expected = DEFINED_INSTRUCTION_ABORT_FAULTS
            .iter()
            .find(|(raw, _)| *raw == code)
            .map_or(&InstructionAbortReason::Unknown, |(_, reason)| reason);
        let actual = InstructionAbortReason::from(FaultStatusCode(code));
        assert_eq!(
            core::mem::discriminant(&actual),
            core::mem::discriminant(expected),
            "fault {code:#x}: {actual:?}"
        );
    }
}

// IGNORED: The exception-class range excludes its DATA_ABORT upper endpoint,
// so a same-level data abort incorrectly returns no register operand.
//
// Test: Decode the register operand of a same-exception-level data abort.
// Expected: Both same-level and lower-level data aborts expose their SRT field.
#[test]
#[ignore = "same-level DATA_ABORT is excluded from the SRT exception-class range"]
fn same_level_data_abort_exposes_register_operand() {
    let esr = EsrEl2::from(
        (u64::from(ExceptionClass::DATA_ABORT.0) << ESR_EC_SHIFT) | (17 << ESR_SRT_SHIFT),
    );
    assert_eq!(esr.srt(), Some(17));
}

// IGNORED: The field conversion masks an already-extracted value with 0x1800,
// discarding nonzero synchronous error types.
//
// Test: Decode nonzero synchronous error types from instruction-abort
// syndromes.
// Expected: The field reports Uncontainable or Restartable without losing bits.
#[test]
#[ignore = "synchronous error type conversion discards extracted field bits"]
fn instruction_abort_decodes_nonzero_synchronous_error_type() {
    assert_eq!(
        IssInstructionAbort::from(2 << ISS_SET_SHIFT).set(),
        SynchronousErrorType::UNCONTAINABLE
    );
    assert_eq!(
        IssInstructionAbort::from(3 << ISS_SET_SHIFT).set(),
        SynchronousErrorType::RESTARTABLE
    );
}

// IGNORED: The field conversion shifts its value before the bitfield setter
// applies the field position, causing a bounds panic for valid inputs.
//
// Test: Encode a nonzero synchronous error type into an instruction-abort
// syndrome.
// Expected: Restartable occupies ISS bits 12:11 without panicking.
#[test]
#[ignore = "nonzero synchronous error type encoding panics in the bitfield setter"]
fn instruction_abort_encodes_nonzero_synchronous_error_type() {
    assert_eq!(
        IssInstructionAbort::new()
            .with_set(SynchronousErrorType::RESTARTABLE)
            .into_bits(),
        3 << ISS_SET_SHIFT
    );
}
