// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for TDCALL register marshalling, page operations, and Connect.

use super::*;
use test_with_tracing::test;
use zerocopy::FromZeros;

struct Stub<F>(F);

impl<F: FnMut(&TdcallInput) -> TdcallOutput> Tdcall for Stub<F> {
    fn tdcall(&mut self, input: &TdcallInput) -> TdcallOutput {
        self.0(input)
    }
}

fn output(code: TdCallResultCode) -> TdcallOutput {
    TdcallOutput {
        rax: TdCallResult::new().with_code(code).with_details(0x1234),
        rcx: 0,
        rdx: 0,
        r8: 0,
        r10: 0,
        r11: 0,
    }
}

fn registers(input: &TdcallInput) -> [u64; 10] {
    [
        input.rcx, input.rdx, input.r8, input.r9, input.r10, input.r11, input.r12, input.r13,
        input.r14, input.r15,
    ]
}

fn vmcall_regs(mask: u64, subfn: TdVmCallSubFunction, r12: u64, r13: u64) -> [u64; 10] {
    [mask, 0, 0, 0, 0, subfn as u64, r12, r13, 0, 0]
}

fn assert_release_classification(code: TdCallResultCode, res: Result<(), TdgPageReleaseError>) {
    match code {
        TdCallResultCode::SUCCESS => res.unwrap(),
        TdCallResultCode::EPT_ENTRY_FREE => {
            assert!(matches!(res, Err(TdgPageReleaseError::NotAllocated(c)) if c == code))
        }
        TdCallResultCode::EPT_ENTRY_STATE_INCORRECT => assert!(matches!(
            res,
            Err(TdgPageReleaseError::EntryStateInvalid { pending: true, mmio: true, result: c })
                if c == code
        )),
        TdCallResultCode::PAGE_SIZE_MISMATCH => assert!(matches!(
            res,
            Err(TdgPageReleaseError::PageSizeMismatch { expected_level: TdgMemPageLevel::Size4k, result: c })
                if c == code
        )),
        TdCallResultCode::OPERAND_INVALID => {
            assert!(matches!(res, Err(TdgPageReleaseError::Invalid(c)) if c == code))
        }
        _ => assert!(matches!(res, Err(TdgPageReleaseError::Unknown(c)) if c == code)),
    }
}

fn run_visibility_error_retry(shared: bool) {
    let start = 0x4000
        | if shared {
            TDX_SHARED_GPA_BOUNDARY_ADDRESS_BIT
        } else {
            0
        };
    let mut calls = 0;
    let mut call = Stub(|input: &TdcallInput| {
        calls += 1;
        assert!(calls <= 3 && input.leaf == TdCallLeaf::VP_VMCALL);
        assert_eq!(input.r11, TdVmCallSubFunction::MapGpa as u64);
        assert_eq!(input.r12, start + if calls == 2 { 0x1000 } else { 0 });
        assert_eq!(input.r13, if calls == 2 { 0x3000 } else { 0x4000 });
        let mut reply = output(TdCallResultCode::SUCCESS);
        if calls == 1 {
            reply.r10 = TdVmCallR10Result::RETRY.0;
            reply.r11 = start + 0x1000;
        } else if calls == 2 {
            reply.r10 = TdVmCallR10Result::OPERAND_INVALID.0;
        }
        reply
    });
    let range = MemoryRange::new(0x4000..0x8000);
    assert_eq!(
        tdcall_map_gpa(&mut call, range, shared),
        Err(TdVmCallR10Result::OPERAND_INVALID)
    );
    tdcall_map_gpa(&mut call, range, shared).unwrap();
    assert_eq!(calls, 3);
}

fn run_metadata_call(leaf: TdCallLeaf, code: TdCallResultCode) {
    let write = leaf == TdCallLeaf::VP_WR || leaf == TdCallLeaf::VM_WR;
    let expected_regs = [
        0,
        0x1234,
        if write { 0xabcd } else { 0 },
        if write { 0xff00 } else { 0 },
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    let mut call = Stub(|input: &TdcallInput| {
        assert_eq!((input.leaf, registers(input)), (leaf, expected_regs));
        let mut reply = output(code);
        reply.r8 = 0xfedc_ba98;
        reply
    });
    let field = TdxExtendedFieldCode::from(0x1234);
    let result = match leaf {
        TdCallLeaf::VP_RD => tdcall_vp_rd(&mut call, field),
        TdCallLeaf::VP_WR => tdcall_vp_wr(&mut call, field, 0xabcd, 0xff00),
        TdCallLeaf::VM_RD => tdcall_vm_rd(&mut call, field),
        TdCallLeaf::VM_WR => tdcall_vm_wr(&mut call, field, 0xabcd, 0xff00),
        TdCallLeaf::SYS_RD => tdcall_sys_rd(&mut call, 0x1234),
        _ => unreachable!(),
    };
    if code == TdCallResultCode::SUCCESS {
        assert_eq!(result.unwrap(), 0xfedc_ba98);
    } else {
        assert_eq!(u64::from(result.unwrap_err()), u64::from(output(code).rax));
    }
}

fn run_page_attributes_case(accept: bool, fail: bool) {
    let attributes = TdgMemPageGpaAttr::from(0x800f_0000);
    let mask = TdgMemPageAttrWriteR8::from(0x000f_0000);
    let (mut last_mapping, mut writes, mut accepted, mut reads) = (0, 0, 0, 0);
    let mut call = Stub(|input: &TdcallInput| {
        let mut reply = output(TdCallResultCode::SUCCESS);
        match input.leaf {
            TdCallLeaf::MEM_PAGE_ACCEPT => {
                assert!(accept && accepted == writes);
                let expected = if accepted == 0 { 0x200001 } else { 0x400000 };
                assert_eq!(registers(input), [expected, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
                accepted += 1;
            }
            TdCallLeaf::MEM_PAGE_ATTR_WR => {
                if accept {
                    assert_eq!(accepted, writes + 1);
                }
                assert_eq!(reads, if cfg!(debug_assertions) { writes } else { 0 });
                let expected = if writes == 0 { 0x200001 } else { 0x400000 };
                let regs = [expected, 0x800f_0000, 0x000f_0000, 0, 0, 0, 0, 0, 0, 0];
                assert_eq!(registers(input), regs);
                writes += 1;
                last_mapping = input.rcx;
                if fail {
                    reply.rax = TdCallResult::new().with_code(TdCallResultCode::OPERAND_INVALID);
                }
            }
            TdCallLeaf::MEM_PAGE_ATTR_RD => {
                assert_eq!(writes, reads + 1);
                reads += 1;
                assert_eq!(input.rcx, last_mapping & !0xfff);
                reply.rcx = last_mapping;
                reply.rdx = 0x800f_0000;
            }
            _ => panic!("unexpected call: {input:?}"),
        }
        reply
    });
    let range = MemoryRange::new(0x200000..0x401000);
    if accept {
        let res = accept_pages(
            &mut call,
            range,
            AcceptPagesAttributes::Set { attributes, mask },
        );
        if fail {
            assert!(matches!(
                res,
                Err(AcceptPagesError::Attributes(
                    TdCallResultCode::OPERAND_INVALID
                ))
            ));
        } else {
            res.unwrap();
        }
    } else {
        let res = set_page_attributes(&mut call, range, attributes, mask);
        assert_eq!(
            res,
            if fail {
                Err(TdCallResultCode::OPERAND_INVALID)
            } else {
                Ok(())
            }
        );
    }
    assert_eq!(writes, if fail { 1 } else { 2 });
    assert_eq!(accepted, if accept { writes } else { 0 });
    assert_eq!(
        reads,
        if !fail && cfg!(debug_assertions) {
            2
        } else {
            0
        }
    );
}

fn run_connect_leaf(leaf: TdCallLeaf, code: TdCallResultCode) {
    let function = TdxFunctionId::new()
        .with_requester_id(0xfedc)
        .with_requester_segment(0xab)
        .with_segment_valid(true);
    let expected = match leaf {
        TdCallLeaf::TDI_RD => [0x01ab_fedc, 5, 0, 0, 0, 0, 0, 0, 0, 0],
        TdCallLeaf::TDI_START => [0x01ab_fedc, 0xfedc_ba98_7654_3210, 0, 0, 0, 0, 0, 0, 0, 0],
        TdCallLeaf::DMAR_ACCEPT => [0x01ab_fedc, 3, 0, 0, 0, 0, 0, 0, 0, 0],
        TdCallLeaf::TDI_MMIO_ACCEPT => [
            0x1234_5000,
            0xfffe,
            0x01ab_fedc,
            0x8765_4321_0000_0001,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
        _ => unreachable!(),
    };
    let mut call = Stub(|input: &TdcallInput| {
        assert_eq!((input.leaf, registers(input)), (leaf, expected));
        let mut reply = output(code);
        reply.rcx = 0xfedc_ba98_7654_3210;
        reply.r8 = u64::MAX;
        reply
    });
    let result = match leaf {
        TdCallLeaf::TDI_RD => {
            tdcall_tdi_rd(&mut call, function, TdiRdField::GET_BIND_SESSION_ID, 0)
        }
        TdCallLeaf::TDI_START => {
            tdcall_tdi_start(&mut call, function, 0xfedc_ba98_7654_3210).map(|()| 0)
        }
        TdCallLeaf::DMAR_ACCEPT => {
            tdcall_dmar_accept(&mut call, function, DmarTarget::new().with_vm_idx(3)).map(|()| 0)
        }
        TdCallLeaf::TDI_MMIO_ACCEPT => tdcall_tdi_mmio_accept(
            &mut call,
            function,
            TdgTdiMmioAcceptRcx::new().with_gpa_page_number(0x12345),
            0xfffe,
            TdgTdiMmioAcceptR9::new()
                .with_range_size(1)
                .with_range_offset(0x8765_4321),
        )
        .map(|()| 0),
        _ => unreachable!(),
    };
    if code == TdCallResultCode::SUCCESS {
        assert_eq!(
            result.unwrap(),
            if leaf == TdCallLeaf::TDI_RD {
                0xfedc_ba98_7654_3210
            } else {
                0
            }
        );
    } else {
        assert_eq!(u64::from(result.unwrap_err()), u64::from(output(code).rax));
    }
}

fn run_port_io_case(size: u8, status: TdVmCallR10Result, write: bool) {
    let expected = [
        0xff00,
        0,
        0,
        0,
        0,
        30,
        size.into(),
        write.into(),
        0x3f8,
        if write { 0x1234_abcd } else { 0 },
    ];
    let mut call = Stub(|input: &TdcallInput| {
        assert_eq!(
            (input.leaf, registers(input)),
            (TdCallLeaf::VP_VMCALL, expected)
        );
        let mut reply = output(TdCallResultCode::SUCCESS);
        reply.r10 = status.0;
        reply.r11 = 0xffff_ffff_1234_abcd;
        reply
    });
    let result = if write {
        tdcall_io_out(&mut call, 0x3f8, 0x1234_abcd, size).map(|()| 0x1234_abcd)
    } else {
        tdcall_io_in(&mut call, 0x3f8, size)
    };
    let expected_res = if status == TdVmCallR10Result::SUCCESS {
        Ok(0x1234_abcd)
    } else {
        Err(status)
    };
    assert_eq!(result, expected_res);
}

fn run_visibility_partial_retry(shared: bool) {
    let bit = TDX_SHARED_GPA_BOUNDARY_ADDRESS_BIT;
    let start = 0x4000 | if shared { bit } else { 0 };
    let mut calls = 0;
    let mut call = Stub(|input: &TdcallInput| {
        calls += 1;
        assert!(calls <= 2);
        let expected = [
            0x3c00,
            0,
            0,
            0,
            0,
            TdVmCallSubFunction::MapGpa as u64,
            start + if calls == 1 { 0 } else { 0x1000 },
            if calls == 1 { 0x4000 } else { 0x3000 },
            0,
            0,
        ];
        assert_eq!(
            (input.leaf, registers(input)),
            (TdCallLeaf::VP_VMCALL, expected)
        );
        let mut reply = output(TdCallResultCode::SUCCESS);
        if calls == 1 {
            reply.r10 = TdVmCallR10Result::RETRY.0;
            reply.r11 = start + 0x1000;
        }
        reply
    });
    tdcall_map_gpa(
        &mut call,
        MemoryRange::new((0x4000 | bit)..(0x8000 | bit)),
        shared,
    )
    .unwrap();
    tdcall_map_gpa(&mut call, MemoryRange::new(0..0), shared).unwrap();
    assert_eq!(calls, 2);
}

// Test: Forward hypercalls through the TDX register ABI.
// Expected: Control and buffer GPAs reach the host unchanged and the result
// returns from R11 rather than the module status register.
#[test]
fn hypercall_marshalling_preserves_control_buffers_and_result() {
    let expected = [
        0xd04,
        0x1234_5000,
        0xabcd_6000,
        0,
        0x0234_0567_0000_3456,
        0,
        0,
        0,
        0,
        0,
    ];
    let mut call = Stub(|input: &TdcallInput| {
        assert_eq!(
            (input.leaf, registers(input)),
            (TdCallLeaf::VP_VMCALL, expected)
        );
        let mut reply = output(TdCallResultCode::SUCCESS);
        reply.r11 = 0x0042_0000_0000_0005;
        reply
    });
    let ctrl = hvdef::hypercall::Control::from(0x0234_0567_0000_3456);
    let result = tdcall_hypercall(&mut call, ctrl, 0x1234_5000, 0xabcd_6000);
    assert_eq!(u64::from(result), 0x0042_0000_0000_0005);
}

// Test: Read MSRs through a successful and rejected host VMCALL.
// Expected: Register mask and MSR index match ABI; host errors propagate.
#[test]
fn msr_read_marshals_operands_and_propagates_host_errors() {
    let expected = vmcall_regs(0x1c00, TdVmCallSubFunction::RdMsr, 0xc000_0080, 0);
    for status in [
        TdVmCallR10Result::SUCCESS,
        TdVmCallR10Result::OPERAND_INVALID,
    ] {
        let mut read = Stub(|input: &TdcallInput| {
            assert_eq!(
                (input.leaf, registers(input)),
                (TdCallLeaf::VP_VMCALL, expected)
            );
            let mut reply = output(TdCallResultCode::SUCCESS);
            reply.r10 = status.0;
            reply.r11 = 0xfedc_ba98_7654_3210;
            reply
        });
        let mut value = 0;
        let result = tdcall_rdmsr(&mut read, 0xc000_0080, &mut value);
        let want = (status == TdVmCallR10Result::SUCCESS)
            .then_some(())
            .ok_or(status);
        assert_eq!((result, value), (want, 0xfedc_ba98_7654_3210));
    }
}

// Test: Write MSRs through a successful and rejected host VMCALL.
// Expected: Register mask, index, and value match ABI; host errors propagate.
#[test]
fn msr_write_marshals_operands_and_propagates_host_errors() {
    let val = 0xfedc_ba98_7654_3210;
    let expected = vmcall_regs(0x3c00, TdVmCallSubFunction::WrMsr, 0xc000_0080, val);
    for status in [
        TdVmCallR10Result::SUCCESS,
        TdVmCallR10Result::OPERAND_INVALID,
    ] {
        let mut write = Stub(|input: &TdcallInput| {
            assert_eq!(
                (input.leaf, registers(input)),
                (TdCallLeaf::VP_VMCALL, expected)
            );
            let mut reply = output(TdCallResultCode::SUCCESS);
            reply.r10 = status.0;
            reply
        });
        let want = (status == TdVmCallR10Result::SUCCESS)
            .then_some(())
            .ok_or(status);
        assert_eq!(tdcall_wrmsr(&mut write, 0xc000_0080, val), want);
    }
}

// Test: Perform 1, 2, and 4-byte port IO with host success and align error.
// Expected: Direction, size, port, and data match ABI; reads take low 32 bits.
#[test]
fn port_io_marshals_width_direction_and_result() {
    for size in [1, 2, 4] {
        for status in [TdVmCallR10Result::SUCCESS, TdVmCallR10Result::ALIGN_ERROR] {
            for write in [false, true] {
                run_port_io_case(size, status, write);
            }
        }
    }
}

// Test: Access VP, VM, and global metadata with success and failure status.
// Expected: Operands match leaf ABI, old values return, and error bits stay.
#[test]
fn metadata_calls_preserve_operands_values_and_detailed_errors() {
    let leaves = [
        TdCallLeaf::VP_RD,
        TdCallLeaf::VP_WR,
        TdCallLeaf::VM_RD,
        TdCallLeaf::VM_WR,
        TdCallLeaf::SYS_RD,
    ];
    for code in [TdCallResultCode::SUCCESS, TdCallResultCode::OPERAND_INVALID] {
        for leaf in leaves {
            run_metadata_call(leaf, code);
        }
    }
}

// Test: Issue translation invalidation with success and operand error.
// Expected: Flags and list info marshal into RCX/RDX and errors retain detail.
#[test]
fn vp_invgla_preserves_inputs_and_detailed_errors() {
    for code in [TdCallResultCode::SUCCESS, TdCallResultCode::OPERAND_INVALID] {
        let mut call = Stub(|input: &TdcallInput| {
            assert_eq!(input.leaf, TdCallLeaf::VP_INVGLA);
            assert_eq!(registers(input), [1, 0x1234_5000, 0, 0, 0, 0, 0, 0, 0, 0]);
            output(code)
        });
        let result = tdcall_vp_invgla(
            &mut call,
            TdGlaVmAndFlags::from(1),
            TdxGlaListInfo::from(0x1234_5000),
        );
        if code == TdCallResultCode::SUCCESS {
            result.unwrap();
        } else {
            assert_eq!(u64::from(result.unwrap_err()), u64::from(output(code).rax));
        }
    }
}

// Test: Request an attestation report with success and operand error.
// Expected: Report pointer and 64-byte-aligned report data reach RCX/R12.
#[test]
fn mr_report_preserves_aligned_buffers_and_errors() {
    for code in [TdCallResultCode::SUCCESS, TdCallResultCode::OPERAND_INVALID] {
        let mut report = TdReport::new_zeroed();
        let address = core::ptr::from_mut(&mut report) as u64;
        let mut call = Stub(|input: &TdcallInput| {
            assert_eq!((input.leaf, input.rcx), (TdCallLeaf::MR_REPORT, address));
            assert!(input.r12 != 0 && input.r12.is_multiple_of(64));
            let mut regs = registers(input);
            regs[0] = 0;
            regs[6] = 0;
            assert_eq!(regs, [0; 10]);
            output(code)
        });
        let result = tdcall_mr_report(&mut call, &mut report);
        if code == TdCallResultCode::SUCCESS {
            result.unwrap();
        } else {
            assert_eq!(u64::from(result.unwrap_err()), u64::from(output(code).rax));
        }
    }
}

// Test: Map visibility across partial-progress retry, empty ranges, and error.
// Expected: Shared/private bit encodes in GPA, retry resumes cleanly, empty
// ranges make no calls, and GPA_INUSE returns directly.
#[test]
fn visibility_changes_resume_after_partial_progress() {
    run_visibility_partial_retry(false);
    run_visibility_partial_retry(true);
    let mut call = Stub(|_: &TdcallInput| {
        let mut reply = output(TdCallResultCode::SUCCESS);
        reply.r10 = TdVmCallR10Result::GPA_INUSE.0;
        reply
    });
    assert_eq!(
        tdcall_map_gpa(&mut call, MemoryRange::new(0..0x1000), false),
        Err(TdVmCallR10Result::GPA_INUSE)
    );
}

// Test: Release a page with every non-busy module error classification.
// Expected: Structured errors retain pending/mmio/level metadata and leaf ABI.
#[test]
fn page_release_returns_structured_error_information() {
    let rcx = TdgMemPageReleaseRcxResult::new()
        .with_pending(true)
        .with_mmio(true)
        .with_level(TdgMemPageLevel::Size4k)
        .into();
    let codes = [
        TdCallResultCode::SUCCESS,
        TdCallResultCode::EPT_ENTRY_FREE,
        TdCallResultCode::EPT_ENTRY_STATE_INCORRECT,
        TdCallResultCode::PAGE_SIZE_MISMATCH,
        TdCallResultCode::OPERAND_INVALID,
        TdCallResultCode::PAGE_ALREADY_ACCEPTED,
    ];
    for code in codes {
        let mut call = Stub(|input: &TdcallInput| {
            assert_eq!(input.leaf, TdCallLeaf::MEM_PAGE_RELEASE);
            assert_eq!(registers(input), [0x200001, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            TdcallOutput {
                rcx,
                ..output(code)
            }
        });
        assert_release_classification(code, tdcall_release_page(&mut call, 0x200, true));
    }
}

// Test: Accept and release a mixed range with a rejected large-page attempt.
// Expected: Size mismatch falls back locally to 4-KiB pages covering the range
// with no gaps or duplicate successful calls.
#[test]
fn page_ranges_fall_back_locally_from_large_to_small_pages() {
    for (release, leaf) in [
        (false, TdCallLeaf::MEM_PAGE_ACCEPT),
        (true, TdCallLeaf::MEM_PAGE_RELEASE),
    ] {
        let (mut calls, mut next, mut rejected) = (0, 0x200000u64, false);
        let mut call = Stub(|input: &TdcallInput| {
            calls += 1;
            assert!(calls <= 1027 && input.leaf == leaf && input.rcx & !0xfff == next);
            let large = input.rcx & 1 != 0;
            if next == 0x200000 && large && !rejected {
                rejected = true;
                return output(TdCallResultCode::PAGE_SIZE_MISMATCH);
            }
            assert!(!large || next.is_multiple_of(0x200000));
            next += if large { 0x200000 } else { 0x1000 };
            output(TdCallResultCode::SUCCESS)
        });
        let range = MemoryRange::new(0x200000..0x601000);
        if release {
            release_pages(&mut call, range).unwrap();
        } else {
            accept_pages(&mut call, range, AcceptPagesAttributes::None).unwrap();
        }
        assert!(next == 0x601000 && rejected);
    }
}

// Test: Accept a range when the module rejects its first page.
// Expected: Invalid and unknown errors stop range processing after 1 call.
#[test]
fn page_accept_errors_stop_range_processing() {
    for code in [
        TdCallResultCode::OPERAND_INVALID,
        TdCallResultCode::EPT_ENTRY_FREE,
    ] {
        let mut calls = 0;
        let mut call = Stub(|input: &TdcallInput| {
            calls += 1;
            assert_eq!(input.rcx, 0x1000);
            output(code)
        });
        let result = accept_pages(
            &mut call,
            MemoryRange::new(0x1000..0x3000),
            AcceptPagesAttributes::None,
        );
        match code {
            TdCallResultCode::OPERAND_INVALID => {
                assert!(matches!(result, Err(AcceptPagesError::Invalid(c)) if c == code))
            }
            _ => assert!(matches!(result, Err(AcceptPagesError::Unknown(c)) if c == code)),
        }
        assert_eq!(calls, 1);
    }
}

// Test: Set page attributes directly and while accepting newly private pages.
// Expected: Operands and masks reach the module, readback matches in debug
// builds, and attribute failures propagate.
#[test]
fn page_attributes_follow_acceptance_and_propagate_failures() {
    for accept in [false, true] {
        for fail in [false, true] {
            run_page_attributes_case(accept, fail);
        }
    }
}

// Test: Read page attributes when the module returns an operand error.
// Expected: Helper sends the requested GPA and returns OPERAND_INVALID.
#[test]
fn page_attribute_read_surfaces_module_errors() {
    let mut call = Stub(|input: &TdcallInput| {
        assert_eq!(input.leaf, TdCallLeaf::MEM_PAGE_ATTR_RD);
        assert_eq!(registers(input), [0x9000, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        output(TdCallResultCode::OPERAND_INVALID)
    });
    assert!(matches!(
        tdcall_page_attr_rd(&mut call, 0x9000),
        Err(TdCallResultCode::OPERAND_INVALID)
    ));
}

// Test: Fail a visibility change after partial progress, then retry the range.
// Expected: Host error returns unchanged and a fresh request starts at base
// with full length for both private and shared visibilities.
#[test]
fn visibility_error_after_progress_allows_fresh_retry() {
    run_visibility_error_retry(false);
    run_visibility_error_retry(true);
}

// Test: Read private MMIO mapping and attributes with high register bits set.
// Expected: RCX flags and all four VM attribute slots survive unmodified.
#[test]
fn page_attribute_read_preserves_mapping_and_all_vm_attributes() {
    let mut call = Stub(|input: &TdcallInput| {
        assert_eq!(input.leaf, TdCallLeaf::MEM_PAGE_ATTR_RD);
        assert_eq!(registers(input), [0x1234_5000, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut reply = output(TdCallResultCode::SUCCESS);
        reply.rcx = 0x6000_0000_1234_5000;
        reply.rdx = 0x8001_8002_8004_8008;
        reply.r8 = u64::MAX;
        reply
    });
    let result = tdcall_page_attr_rd(&mut call, 0x1234_5000).unwrap();
    assert_eq!(u64::from(result.mapping), 0x6000_0000_1234_5000);
    assert!(result.mapping.mmio() && result.mapping.pending());
    assert_eq!(result.mapping.gpa_page_number(), 0x12345);
    assert_eq!(u64::from(result.attributes), 0x8001_8002_8004_8008);
}

// Test: Invoke Connect leaves with segmented IDs and full-width operands.
// Expected: Inputs match leaf ABI, reads return RCX, and errors retain detail.
#[test]
fn connect_calls_preserve_full_operands_results_and_detailed_errors() {
    let codes = [
        TdCallResultCode::SUCCESS,
        TdCallResultCode::TDI_NOT_PRESENT,
        TdCallResultCode::OPERAND_INVALID,
    ];
    let leaves = [
        TdCallLeaf::TDI_RD,
        TdCallLeaf::TDI_START,
        TdCallLeaf::DMAR_ACCEPT,
        TdCallLeaf::TDI_MMIO_ACCEPT,
    ];
    for code in codes {
        for leaf in leaves {
            run_connect_leaf(leaf, code);
        }
    }
}

// IGNORED: An out-of-range retry GPA terminates the loop and returns success
// even though the host did not report a successful visibility change.
//
// Test: Return a retry GPA at or beyond the requested visibility range's end.
// Expected: The helper rejects invalid progress instead of reporting success.
#[test]
#[ignore = "MapGPA accepts an out-of-range retry GPA as successful completion"]
fn visibility_retry_past_end_returns_an_error() {
    for shared in [false, true] {
        for invalid_offset in [0x4000, 0x5000] {
            let mut call = Stub(|input: &TdcallInput| {
                let mut reply = output(TdCallResultCode::SUCCESS);
                reply.r10 = TdVmCallR10Result::RETRY.0;
                reply.r11 = input.r12 + invalid_offset;
                reply
            });
            assert!(
                tdcall_map_gpa(&mut call, MemoryRange::new(0x4000..0x8000), shared).is_err(),
                "invalid retry offset {invalid_offset:#x}, shared={shared}"
            );
        }
    }
}
