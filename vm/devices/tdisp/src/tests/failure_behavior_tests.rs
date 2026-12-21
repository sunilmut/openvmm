// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Additional unit tests for TDISP failure recovery, reports, and wire checks.

use crate::TdispHostDeviceInterface;
use crate::TdispHostDeviceTarget;
use crate::TdispHostDeviceTargetEmulator;
use crate::devicereport::TDI_REPORT_HEADER_SIZE;
use crate::devicereport::TdiReportStruct;
use crate::devicereport::TdispTdiReportInterfaceInfo;
use crate::devicereport::TdispTdiReportMmioFlags;
use crate::devicereport::TdispTdiReportMmioInterfaceInfo;
use crate::devicereport::deserialize_tdi_report;
use crate::devicereport::serialize_tdi_report;
use crate::serialize_proto::deserialize_command;
use crate::serialize_proto::deserialize_response;
use crate::serialize_proto::serialize_command;
use crate::serialize_proto::serialize_response;
use crate::test_helpers::NullTdispHostInterface;
use crate::test_helpers::TDISP_MOCK_DEVICE_ID;
use crate::test_helpers::TDISP_MOCK_GUEST_PROTOCOL;
use crate::test_helpers::new_null_tdisp_interface;
use parking_lot::Mutex;
use std::sync::Arc;
use tdisp_proto::GuestToHostCommand;
use tdisp_proto::GuestToHostResponse;
use tdisp_proto::TdispCommandRequestBind;
use tdisp_proto::TdispCommandRequestGetDeviceInterfaceInfo;
use tdisp_proto::TdispCommandRequestGetTdiReport;
use tdisp_proto::TdispCommandRequestModifyMmioRange;
use tdisp_proto::TdispCommandRequestStartTdi;
use tdisp_proto::TdispCommandRequestUnbind;
use tdisp_proto::TdispCommandResponseBind;
use tdisp_proto::TdispGuestOperationErrorCode;
use tdisp_proto::TdispGuestProtocolType;
use tdisp_proto::TdispGuestUnbindReason;
use tdisp_proto::TdispMmioRangeAction;
use tdisp_proto::TdispReportType;
use tdisp_proto::TdispTdiState;
use tdisp_proto::guest_to_host_command::Command;
use tdisp_proto::guest_to_host_response::Response;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Operation {
    Negotiate,
    Bind,
    Start,
    Unbind,
    Report,
    Mmio,
}

struct Host {
    inner: NullTdispHostInterface,
    fail: Option<Operation>,
    protocol: Option<i32>,
    calls: Vec<Operation>,
}

impl Host {
    fn check(&mut self, operation: Operation) -> anyhow::Result<()> {
        self.calls.push(operation);
        anyhow::ensure!(
            self.fail != Some(operation),
            "injected {operation:?} failure"
        );
        Ok(())
    }
}

impl TdispHostDeviceInterface for Host {
    fn tdisp_negotiate_protocol(
        &mut self,
        protocol: TdispGuestProtocolType,
    ) -> anyhow::Result<crate::TdispDeviceInterfaceInfo> {
        self.check(Operation::Negotiate)?;
        let mut info = self.inner.tdisp_negotiate_protocol(protocol)?;
        if let Some(value) = self.protocol {
            info.guest_protocol_type = value;
        }
        Ok(info)
    }
    fn tdisp_bind_device(&mut self) -> anyhow::Result<()> {
        self.check(Operation::Bind)?;
        self.inner.tdisp_bind_device()
    }
    fn tdisp_start_device(&mut self) -> anyhow::Result<()> {
        self.check(Operation::Start)?;
        self.inner.tdisp_start_device()
    }
    fn tdisp_unbind_device(&mut self) -> anyhow::Result<()> {
        self.check(Operation::Unbind)?;
        self.inner.tdisp_unbind_device()
    }
    fn tdisp_get_device_report(&mut self, report: TdispReportType) -> anyhow::Result<Vec<u8>> {
        self.check(Operation::Report)?;
        self.inner.tdisp_get_device_report(report)
    }
    fn tdisp_modify_mmio_range(
        &mut self,
        action: TdispMmioRangeAction,
        range_id: u16,
        gpa_base: u64,
        length: u64,
    ) -> anyhow::Result<()> {
        self.check(Operation::Mmio)?;
        self.inner
            .tdisp_modify_mmio_range(action, range_id, gpa_base, length)
    }
}

fn fixture() -> (TdispHostDeviceTargetEmulator, Arc<Mutex<Host>>) {
    let host = Arc::new(Mutex::new(Host {
        inner: NullTdispHostInterface {},
        fail: None,
        protocol: None,
        calls: Vec::new(),
    }));
    (
        TdispHostDeviceTargetEmulator::new(host.clone(), "fault-test"),
        host,
    )
}

fn dispatch_roundtrip(
    emulator: &mut TdispHostDeviceTargetEmulator,
    cmd: GuestToHostCommand,
) -> GuestToHostResponse {
    let decoded_cmd = deserialize_command(&serialize_command(&cmd)).unwrap();
    assert_eq!(decoded_cmd, cmd);
    let resp = emulator.tdisp_handle_guest_command(decoded_cmd).unwrap();
    let decoded_resp = deserialize_response(&serialize_response(&resp)).unwrap();
    assert_eq!(decoded_resp, resp);
    decoded_resp
}

fn negotiate_cmd(device_id: u64) -> GuestToHostCommand {
    GuestToHostCommand {
        device_id,
        command: Some(Command::GetDeviceInterfaceInfo(
            TdispCommandRequestGetDeviceInterfaceInfo {
                guest_protocol_type: TDISP_MOCK_GUEST_PROTOCOL as i32,
            },
        )),
    }
}

fn bind_cmd(device_id: u64) -> GuestToHostCommand {
    GuestToHostCommand {
        device_id,
        command: Some(Command::Bind(TdispCommandRequestBind {})),
    }
}

fn start_tdi_cmd(device_id: u64) -> GuestToHostCommand {
    GuestToHostCommand {
        device_id,
        command: Some(Command::StartTdi(TdispCommandRequestStartTdi {})),
    }
}

fn unbind_cmd(device_id: u64, reason: TdispGuestUnbindReason) -> GuestToHostCommand {
    GuestToHostCommand {
        device_id,
        command: Some(Command::Unbind(TdispCommandRequestUnbind {
            unbind_reason: reason as i32,
        })),
    }
}

fn get_tdi_report_cmd(device_id: u64, report_type: TdispReportType) -> GuestToHostCommand {
    GuestToHostCommand {
        device_id,
        command: Some(Command::GetTdiReport(TdispCommandRequestGetTdiReport {
            report_type: report_type as i32,
        })),
    }
}

fn modify_mmio_range_cmd(
    device_id: u64,
    action: TdispMmioRangeAction,
    range_id: u32,
    gpa_base: u64,
    range_len_bytes: u64,
) -> GuestToHostCommand {
    GuestToHostCommand {
        device_id,
        command: Some(Command::ModifyMmioRange(
            TdispCommandRequestModifyMmioRange {
                action: action as i32,
                range_id,
                gpa_base,
                range_len_bytes,
            },
        )),
    }
}

fn check(
    response: &GuestToHostResponse,
    result: TdispGuestOperationErrorCode,
    before: TdispTdiState,
    after: TdispTdiState,
) {
    assert_eq!(response.result, result as i32);
    assert_eq!(response.tdi_state_before, before as i32);
    assert_eq!(response.tdi_state_after, after as i32);
}

fn assert_empty_interface_report(
    emulator: &mut TdispHostDeviceTargetEmulator,
    device_id: u64,
    state: TdispTdiState,
) {
    let report = dispatch_roundtrip(
        emulator,
        get_tdi_report_cmd(device_id, TdispReportType::InterfaceReport),
    );
    check(&report, TdispGuestOperationErrorCode::Success, state, state);
    let Some(Response::GetTdiReport(report)) = report.response else {
        panic!("missing interface report")
    };
    assert_eq!(report.report_type, TdispReportType::InterfaceReport as i32);
    assert_eq!(report.report_buffer, [0; 16]);
    let parsed = deserialize_tdi_report(&report.report_buffer).unwrap();
    assert_eq!(parsed.interface_info.into_bits(), 0);
    assert_eq!(parsed.msi_x_message_control, 0);
    assert_eq!(parsed.lnr_control, 0);
    assert_eq!(parsed.tph_control, 0);
    assert!(parsed.mmio_interface_info.is_empty());
    assert!(parsed.device_specific_info.is_empty());
}

fn run_null_lifecycle_iteration(emulator: &mut TdispHostDeviceTargetEmulator) {
    let id = dispatch_roundtrip(
        emulator,
        get_tdi_report_cmd(99, TdispReportType::GuestDeviceId),
    );
    check(
        &id,
        TdispGuestOperationErrorCode::Success,
        TdispTdiState::Unlocked,
        TdispTdiState::Unlocked,
    );
    let Some(Response::GetTdiReport(id)) = id.response else {
        panic!("missing device identity")
    };
    assert_eq!(id.report_type, TdispReportType::GuestDeviceId as i32);
    assert_eq!(id.report_buffer, TDISP_MOCK_DEVICE_ID.to_le_bytes());
    check(
        &dispatch_roundtrip(emulator, bind_cmd(99)),
        TdispGuestOperationErrorCode::Success,
        TdispTdiState::Unlocked,
        TdispTdiState::Locked,
    );
    assert_empty_interface_report(emulator, 99, TdispTdiState::Locked);
    let mmio = modify_mmio_range_cmd(99, TdispMmioRangeAction::BlockMmioRange, 2, 0x8000, 0x1000);
    check(
        &dispatch_roundtrip(emulator, mmio),
        TdispGuestOperationErrorCode::Success,
        TdispTdiState::Locked,
        TdispTdiState::Locked,
    );
    check(
        &dispatch_roundtrip(emulator, start_tdi_cmd(99)),
        TdispGuestOperationErrorCode::Success,
        TdispTdiState::Locked,
        TdispTdiState::Run,
    );
    check(
        &dispatch_roundtrip(emulator, unbind_cmd(99, TdispGuestUnbindReason::Graceful)),
        TdispGuestOperationErrorCode::Success,
        TdispTdiState::Run,
        TdispTdiState::Unlocked,
    );
}

fn assert_failure_and_retry(operation: Operation) {
    let (mut emulator, host) = fixture();
    if operation != Operation::Negotiate {
        dispatch_roundtrip(&mut emulator, negotiate_cmd(1));
    }
    if !matches!(operation, Operation::Negotiate | Operation::Bind) {
        dispatch_roundtrip(&mut emulator, bind_cmd(1));
    }
    host.lock().fail = Some(operation);
    let mut expected_calls = host.lock().calls.clone();
    let command = match operation {
        Operation::Negotiate => negotiate_cmd(1),
        Operation::Bind => bind_cmd(1),
        Operation::Start => start_tdi_cmd(1),
        Operation::Unbind => unbind_cmd(1, TdispGuestUnbindReason::Graceful),
        Operation::Report => get_tdi_report_cmd(1, TdispReportType::InterfaceReport),
        Operation::Mmio => {
            modify_mmio_range_cmd(1, TdispMmioRangeAction::BlockMmioRange, 2, 0x8000, 0x1000)
        }
    };
    let before = if matches!(operation, Operation::Negotiate | Operation::Bind) {
        TdispTdiState::Unlocked
    } else {
        TdispTdiState::Locked
    };
    let after = if operation == Operation::Unbind {
        TdispTdiState::Unlocked
    } else {
        before
    };
    let response = dispatch_roundtrip(&mut emulator, command.clone());
    check(
        &response,
        TdispGuestOperationErrorCode::HostFailedToProcessCommand,
        before,
        after,
    );
    expected_calls.push(operation);
    assert_eq!(host.lock().calls, expected_calls);
    assert_eq!(
        matches!(response.response, Some(Response::Unbind(_))),
        operation == Operation::Unbind
    );
    if operation != Operation::Unbind {
        assert!(response.response.is_none());
    }
    host.lock().fail = None;
    let retry = dispatch_roundtrip(&mut emulator, command);
    let retry_after = match operation {
        Operation::Bind => TdispTdiState::Locked,
        Operation::Start => TdispTdiState::Run,
        _ => after,
    };
    check(
        &retry,
        TdispGuestOperationErrorCode::Success,
        after,
        retry_after,
    );
    expected_calls.push(operation);
    assert_eq!(host.lock().calls, expected_calls);
    match (operation, retry.response) {
        (Operation::Negotiate, Some(Response::GetDeviceInterfaceInfo(r))) => {
            let info = r.interface_info.unwrap();
            assert_eq!(info.guest_protocol_type, TDISP_MOCK_GUEST_PROTOCOL as i32);
            assert_eq!(
                (info.supported_features, info.tdisp_device_id),
                (0xDEAD, 99)
            );
        }
        (Operation::Report, Some(Response::GetTdiReport(r))) => {
            assert_eq!(r.report_type, TdispReportType::InterfaceReport as i32);
            assert_eq!(r.report_buffer, [0; 16]);
        }
        (Operation::Bind, Some(Response::Bind(_)))
        | (Operation::Start, Some(Response::StartTdi(_)))
        | (Operation::Unbind, Some(Response::Unbind(_)))
        | (Operation::Mmio, Some(Response::ModifyMmioRange(_))) => {}
        (op, resp) => panic!("wrong retry payload for {op:?}: {resp:?}"),
    }
}

// PCIe DEVICE_INTERFACE_REPORT fixture: 16-byte header, two 16-byte ranges,
// 4-byte vendor length, and 6 vendor bytes.
const PCIE_REPORT: &[u8] = &[
    0x02, 0x00, 0x00, 0x00, 0x01, 0x80, 0x34, 0x12, 0x23, 0x01, 0xcd, 0xab, 0x02, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0xf0, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00,
    0x06, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00,
];

fn pcie_two_range_report() -> TdiReportStruct {
    TdiReportStruct {
        interface_info: TdispTdiReportInterfaceInfo::new().with_generate_dma_without_pasid(true),
        msi_x_message_control: 0x8001,
        lnr_control: 0x1234,
        tph_control: 0xabcd_0123,
        mmio_interface_info: vec![
            TdispTdiReportMmioInterfaceInfo {
                first_4k_page_offset: 0xf000_0000,
                num_4k_pages: 16,
                flags: TdispTdiReportMmioFlags::new(),
                range_id: 0,
            },
            TdispTdiReportMmioInterfaceInfo {
                first_4k_page_offset: 0x1_f001_0000,
                num_4k_pages: 1,
                flags: TdispTdiReportMmioFlags::new()
                    .with_range_maps_msix_table(true)
                    .with_is_non_tee_mem(true),
                range_id: 4,
            },
        ],
        device_specific_info: vec![0xde, 0xad, 0xbe, 0xef, 0x00, 0x00],
    }
}

// Test: Run 16 complete guest lifecycles against the public null provider.
// Expected: States remain accurate after history rollover, device identity
//       stays stable, and interface reports contain no MMIO ranges.
#[test]
fn null_provider_supports_repeated_guest_lifecycles_and_reports() {
    let mut emulator = new_null_tdisp_interface("initial-name");
    emulator.set_debug_device_id("assigned-name");
    emulator.reset();
    check(
        &dispatch_roundtrip(&mut emulator, negotiate_cmd(99)),
        TdispGuestOperationErrorCode::Success,
        TdispTdiState::Unlocked,
        TdispTdiState::Unlocked,
    );
    for _ in 0..16 {
        run_null_lifecycle_iteration(&mut emulator);
    }
}

// Test: Fail each backend operation individually and retry after recovery.
// Expected: Guests receive HostFailedToProcessCommand with the right state
//       and can retry cleanly once the backend stops failing.
#[test]
fn backend_failures_remain_visible_and_allow_guest_retry() {
    for operation in [
        Operation::Negotiate,
        Operation::Bind,
        Operation::Start,
        Operation::Unbind,
        Operation::Report,
        Operation::Mmio,
    ] {
        assert_failure_and_retry(operation);
    }
}

// Test: Send state-changing commands before negotiating a guest protocol.
// Expected: Every command returns InvalidDeviceState without calling backend.
#[test]
fn unnegotiated_commands_never_reach_the_backend() {
    for command in [
        bind_cmd(1),
        start_tdi_cmd(1),
        unbind_cmd(1, TdispGuestUnbindReason::Graceful),
        get_tdi_report_cmd(1, TdispReportType::InterfaceReport),
        modify_mmio_range_cmd(1, TdispMmioRangeAction::BlockMmioRange, 0, 0x8000, 0x1000),
    ] {
        let (mut emulator, host) = fixture();
        let response = dispatch_roundtrip(&mut emulator, command);
        check(
            &response,
            TdispGuestOperationErrorCode::InvalidDeviceState,
            TdispTdiState::Unlocked,
            TdispTdiState::Unlocked,
        );
        assert!(host.lock().calls.is_empty());
    }
}

// Test: Negotiate against a backend returning an invalid or unknown protocol.
// Expected: Invalid replies are rejected explicitly and do not prevent retry.
#[test]
fn invalid_backend_protocols_do_not_poison_negotiation_retry() {
    for protocol in [TdispGuestProtocolType::Invalid as i32, i32::MAX] {
        let (mut emulator, host) = fixture();
        host.lock().protocol = Some(protocol);
        let response = dispatch_roundtrip(&mut emulator, negotiate_cmd(1));
        check(
            &response,
            TdispGuestOperationErrorCode::InvalidGuestProtocolRequest,
            TdispTdiState::Unlocked,
            TdispTdiState::Unlocked,
        );
        host.lock().protocol = None;
        let retry = dispatch_roundtrip(&mut emulator, negotiate_cmd(1));
        assert_eq!(retry.result, TdispGuestOperationErrorCode::Success as i32);
    }
}

fn unknown_enum_cases() -> [(Command, TdispGuestOperationErrorCode); 3] {
    [
        (
            Command::GetDeviceInterfaceInfo(TdispCommandRequestGetDeviceInterfaceInfo {
                guest_protocol_type: i32::MAX,
            }),
            TdispGuestOperationErrorCode::InvalidGuestProtocolRequest,
        ),
        (
            Command::GetTdiReport(TdispCommandRequestGetTdiReport {
                report_type: i32::MAX,
            }),
            TdispGuestOperationErrorCode::InvalidGuestAttestationReportType,
        ),
        (
            Command::Unbind(TdispCommandRequestUnbind {
                unbind_reason: i32::MAX,
            }),
            TdispGuestOperationErrorCode::InvalidGuestUnbindReason,
        ),
    ]
}

// Test: Send unknown discriminants for protocol, report, and unbind enums.
// Expected: Wire decode rejects them with validation errors; direct dispatch
//       returns the typed error code without leaving Locked or calling host.
#[test]
fn unknown_guest_enum_values_are_rejected_at_the_wire_boundary() {
    let (mut emulator, host) = fixture();
    dispatch_roundtrip(&mut emulator, negotiate_cmd(1));
    dispatch_roundtrip(&mut emulator, bind_cmd(1));
    let calls = host.lock().calls.clone();
    for (cmd, error) in unknown_enum_cases() {
        let command = GuestToHostCommand {
            device_id: 1,
            command: Some(cmd),
        };
        let err = deserialize_command(&serialize_command(&command)).unwrap_err();
        assert!(format!("{err:#}").contains("proto validation"), "{err:#}");
        let resp = emulator.tdisp_handle_guest_command(command).unwrap();
        check(&resp, error, TdispTdiState::Locked, TdispTdiState::Locked);
        assert!(resp.response.is_none());
    }
    assert_eq!(host.lock().calls, calls);
}

// Test: Query an unsupported null-provider report and parse truncated vendor
//       length headers in an interface report.
// Expected: Both operations return descriptive errors.
#[test]
fn unsupported_reports_and_truncated_vendor_lengths_return_errors() {
    let err = NullTdispHostInterface {}
        .tdisp_get_device_report(TdispReportType::Invalid)
        .unwrap_err();
    assert!(err.to_string().contains("no Invalid report"), "{err}");
    for extra in 1..4 {
        let mut bytes = vec![0; TDI_REPORT_HEADER_SIZE + extra];
        *bytes.last_mut().unwrap() = 1;
        let err = deserialize_tdi_report(&bytes).unwrap_err();
        assert!(
            err.to_string().contains("DEVICE_SPECIFIC_INFO_LEN"),
            "{err}"
        );
    }
}

fn step(
    dev: &mut TdispHostDeviceTargetEmulator,
    cmd: GuestToHostCommand,
    result: TdispGuestOperationErrorCode,
    before: TdispTdiState,
    after: TdispTdiState,
) {
    check(&dispatch_roundtrip(dev, cmd), result, before, after);
}

// Test: Interleave two devices while one hits start and state errors.
// Expected: Failure and teardown affect only the failing device; the peer
//       keeps running while the failed device recovers cleanly.
#[test]
fn device_failures_do_not_interrupt_another_devices_lifecycle() {
    use TdispGuestOperationErrorCode::HostFailedToProcessCommand as HostFail;
    use TdispGuestOperationErrorCode::InvalidDeviceState as BadState;
    use TdispGuestOperationErrorCode::Success as OkCode;
    use TdispTdiState::*;
    let (mut first, first_host) = fixture();
    let (mut second, _) = fixture();
    for (dev, id) in [(&mut first, 11), (&mut second, 22)] {
        step(dev, negotiate_cmd(id), OkCode, Unlocked, Unlocked);
        step(dev, bind_cmd(id), OkCode, Unlocked, Locked);
    }
    first_host.lock().fail = Some(Operation::Start);
    step(&mut first, start_tdi_cmd(11), HostFail, Locked, Locked);
    step(&mut second, start_tdi_cmd(22), OkCode, Locked, Run);
    step(&mut first, bind_cmd(11), BadState, Locked, Unlocked);
    assert_empty_interface_report(&mut second, 22, Run);
    first_host.lock().fail = None;
    step(&mut first, bind_cmd(11), OkCode, Unlocked, Locked);
    step(&mut first, start_tdi_cmd(11), OkCode, Locked, Run);
    let unbind = unbind_cmd(22, TdispGuestUnbindReason::Graceful);
    step(&mut second, unbind, OkCode, Run, Unlocked);
    assert_empty_interface_report(&mut first, 11, Run);
}

// Test: Serialize a two-range report with a 64-bit offset and binary vendor
//       payload.
// Expected: Output matches the independently constructed PCIe layout bytes.
#[test]
fn report_serialization_matches_independent_pcie_bytes() {
    assert_eq!(serialize_tdi_report(&pcie_two_range_report()), PCIE_REPORT);
}

fn mmio_fields(info: &TdispTdiReportMmioInterfaceInfo) -> (u64, u32, u16, u16) {
    (
        info.first_4k_page_offset,
        info.num_4k_pages,
        info.flags.into_bits(),
        info.range_id,
    )
}

// Test: Decode the independent PCIe report fixture and overwrite the input.
// Expected: All controls, ordered MMIO ranges, and binary vendor data decode
//       accurately and remain owned after zeroing the input buffer.
#[test]
fn independent_pcie_report_decodes_to_complete_owned_payload() {
    let mut bytes = PCIE_REPORT.to_vec();
    let parsed = deserialize_tdi_report(&bytes).unwrap();
    bytes.fill(0);
    assert_eq!(parsed.interface_info.into_bits(), 0x0002);
    assert_eq!(parsed.msi_x_message_control, 0x8001);
    assert_eq!(parsed.lnr_control, 0x1234);
    assert_eq!(parsed.tph_control, 0xabcd_0123);
    assert_eq!(parsed.mmio_interface_info.len(), 2);
    assert_eq!(
        mmio_fields(&parsed.mmio_interface_info[0]),
        (0xf000_0000, 16, 0, 0)
    );
    assert_eq!(
        mmio_fields(&parsed.mmio_interface_info[1]),
        (0x1_f001_0000, 1, 5, 4)
    );
    assert_eq!(parsed.device_specific_info, [0xde, 0xad, 0xbe, 0xef, 0, 0]);
}

fn sample_metadata_responses() -> [GuestToHostResponse; 2] {
    [
        GuestToHostResponse {
            result: TdispGuestOperationErrorCode::Success as i32,
            tdi_state_before: TdispTdiState::Unlocked as i32,
            tdi_state_after: TdispTdiState::Locked as i32,
            response: Some(Response::Bind(TdispCommandResponseBind {})),
        },
        GuestToHostResponse {
            result: TdispGuestOperationErrorCode::HostFailedToProcessCommand as i32,
            tdi_state_before: TdispTdiState::Locked as i32,
            tdi_state_after: TdispTdiState::Unlocked as i32,
            response: None,
        },
    ]
}

// Test: Decode otherwise valid success and error responses with unknown result
//       or TDI state discriminants.
// Expected: Valid responses round-trip, while every invalid metadata field
//       fails protobuf validation.
#[test]
fn unknown_response_metadata_is_rejected_even_without_a_success_payload() {
    for response in sample_metadata_responses() {
        let valid = deserialize_response(&serialize_response(&response)).unwrap();
        assert_eq!(valid, response);
        for invalid in [-1, i32::MAX] {
            for field in 0..3 {
                let mut malformed = response.clone();
                match field {
                    0 => malformed.result = invalid,
                    1 => malformed.tdi_state_before = invalid,
                    _ => malformed.tdi_state_after = invalid,
                }
                let err = deserialize_response(&serialize_response(&malformed)).unwrap_err();
                assert!(format!("{err:#}").contains("proto validation"), "{err:#}");
            }
        }
    }
}
