// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for Hyper-V register value layouts and startup context mappings.

extern crate std;

use super::*;
use hypercall::HvRegisterAssoc;
use std::vec::Vec;

fn segment(selector: u16) -> HvX64SegmentRegister {
    HvX64SegmentRegister {
        base: u64::from(selector) << 32,
        limit: 0xfffff,
        selector,
        attributes: 0xc093,
    }
}

fn sample_initial_x64_context() -> hypercall::InitialVpContextX64 {
    hypercall::InitialVpContextX64 {
        rip: 0x1000,
        rsp: 0x2000,
        rflags: 0x202,
        cs: segment(8),
        ds: segment(16),
        es: segment(24),
        fs: segment(32),
        gs: segment(40),
        ss: segment(48),
        tr: segment(56),
        ldtr: segment(64),
        idtr: HvX64TableRegister {
            pad: [0; 3],
            limit: 0x7ff,
            base: 0x3000,
        },
        gdtr: HvX64TableRegister {
            pad: [0; 3],
            limit: 0x3ff,
            base: 0x4000,
        },
        efer: 0x500,
        cr0: 0x80010033,
        cr3: 0x5000,
        cr4: 0x620,
        msr_cr_pat: 0x0007040600070406,
    }
}

fn expected_initial_x64_assocs(
    ctx: &hypercall::InitialVpContextX64,
) -> [(HvX64RegisterName, HvRegisterValue); 18] {
    use HvX64RegisterName as R;
    [
        (R::Rip, ctx.rip.into()),
        (R::Rsp, ctx.rsp.into()),
        (R::Rflags, ctx.rflags.into()),
        (R::Cs, ctx.cs.into()),
        (R::Ds, ctx.ds.into()),
        (R::Es, ctx.es.into()),
        (R::Fs, ctx.fs.into()),
        (R::Gs, ctx.gs.into()),
        (R::Ss, ctx.ss.into()),
        (R::Tr, ctx.tr.into()),
        (R::Ldtr, ctx.ldtr.into()),
        (R::Idtr, ctx.idtr.into()),
        (R::Gdtr, ctx.gdtr.into()),
        (R::Efer, ctx.efer.into()),
        (R::Cr0, ctx.cr0.into()),
        (R::Cr3, ctx.cr3.into()),
        (R::Cr4, ctx.cr4.into()),
        (R::Pat, ctx.msr_cr_pat.into()),
    ]
}

fn assert_scalar_assoc(value: HvRegisterValue, aligned: AlignedU128, expected: u128) {
    let x64_name = HvX64RegisterName::from(HvAllArchRegisterName::VpIndex);
    let arm_name = HvArm64RegisterName::from(HvAllArchRegisterName::VpIndex);
    let owned = HvRegisterAssoc::from((x64_name, value));
    let borrowed = HvRegisterAssoc::from(&(arm_name, value));
    assert_eq!(owned.as_bytes(), borrowed.as_bytes());
    assert_eq!(
        &owned.as_bytes()[..16],
        &[3, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(&owned.as_bytes()[16..], expected.to_le_bytes());
    assert_eq!(aligned.as_ne_bytes(), expected.to_ne_bytes());
    assert_eq!(value.as_u128(), expected);
}

// Test: Serialize scalar register writes from every supported integer width.
// Expected: Values zero-extend to 128 bits with zero padding and shared IDs.
#[test]
fn scalar_register_associations_zero_extend_values_and_preserve_wire_layout() {
    let wide = 0xfedcba98765432100123456789abcdefu128;
    assert_scalar_assoc(0xabu8.into(), 0xabu8.into(), 0xab);
    assert_scalar_assoc(0xabcd_u16.into(), 0xabcd_u16.into(), 0xabcd);
    assert_scalar_assoc(0x89abcdefu32.into(), 0x89abcdefu32.into(), 0x89abcdef);
    let v64 = 0x0123456789abcdefu64;
    assert_scalar_assoc(v64.into(), v64.into(), u128::from(v64));
    assert_scalar_assoc(
        wide.into(),
        AlignedU128::from_ne_bytes(wide.to_ne_bytes()),
        wide,
    );
    let value = HvRegisterValue::from(wide);
    assert_eq!(value.as_u64(), 0x0123456789abcdef);
    assert_eq!(
        (value.as_u32(), value.as_u16(), value.as_u8()),
        (0x89abcdef, 0xcdef, 0xef)
    );
    assert_eq!(
        HvX64RegisterAccessInfo::new_source_value(value).as_bytes(),
        value.as_bytes()
    );
}

// Test: Serialize segment register values in both conversion directions.
// Expected: Architectural fields match hypercall ABI bytes without truncation.
#[test]
fn segment_register_value_matches_the_hypercall_abi() {
    let segment = HvX64SegmentRegister {
        base: 0x1122334455667788,
        limit: 0xaabbccdd,
        selector: 0x1234,
        attributes: 0xabcd,
    };
    let bytes = [
        0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0xdd, 0xcc, 0xbb, 0xaa, 0x34, 0x12, 0xcd,
        0xab,
    ];
    let value = HvRegisterValue::from(segment);
    assert_eq!(value.as_bytes(), &bytes);
    assert_eq!(value.as_segment(), segment);
    let decoded = HvRegisterValue::read_from_bytes(&bytes).unwrap();
    assert_eq!(HvX64SegmentRegister::from(decoded), segment);
}

// Test: Serialize descriptor-table register values in both directions.
// Expected: Padding, limit, and base occupy exact hypercall ABI byte slots.
#[test]
fn table_register_value_matches_the_hypercall_abi() {
    let table = HvX64TableRegister {
        pad: [0; 3],
        limit: 0x1234,
        base: 0x1122334455667788,
    };
    let bytes = [
        0, 0, 0, 0, 0, 0, 0x34, 0x12, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
    ];
    let value = HvRegisterValue::from(table);
    assert_eq!(value.as_bytes(), &bytes);
    assert_eq!(value.as_table(), table);
    let decoded = HvRegisterValue::read_from_bytes(&bytes).unwrap();
    assert_eq!(HvX64TableRegister::from(decoded), table);
}

// Test: Expand a nonuniform x64 startup context into VP register writes.
// Expected: Every field maps to its matching register name with zero padding.
#[test]
fn initial_x64_context_expands_every_field_into_its_matching_register() {
    let context = sample_initial_x64_context();
    let expected = expected_initial_x64_assocs(&context);
    let actual: Vec<_> = context.as_hv_register_assocs().collect();
    assert_eq!(actual.len(), expected.len());
    for (actual, (name, value)) in actual.iter().zip(expected) {
        assert_eq!(actual.name, HvRegisterName::from(name));
        assert_eq!(actual.pad, [0; 3]);
        assert_eq!(actual.value, value);
    }
}
