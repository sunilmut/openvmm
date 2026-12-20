// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

const VENDOR_BIDIRECTIONAL_OPCODE: u8 = 0xc3;
const COMMAND_CID: u16 = 0x1234;
const COMMAND_NSID: u32 = 0x89ab_cdef;
const COMMAND_MPTR: u64 = 0x0123_4567_89ab_cdef;
const COMMAND_DPTR: [u64; 2] = [0xfedc_ba98_7654_3210, 0x1234_5678_9abc_def0];
const COMMAND_CDW10: u32 = 0xfedc_ba98;
const COMMAND_CDW11: u32 = 0x7654_3210;
const COMMAND_RW_CDW12: u32 = 0xc000_ffff;
const COMMAND_RW_NLB_Z: u16 = 0xffff;

const COMPLETION_DW0: u32 = 0x1234_5678;
const COMPLETION_DW1: u32 = 0x89ab_cdef;
const COMPLETION_SQHD: u16 = 0x4321;
const COMPLETION_SQID: u16 = 0x8765;
const COMPLETION_CID: u16 = 0xcba9;
const UNKNOWN_STATUS_CODE_TYPE: StatusCodeType = StatusCodeType(6);

const TDISP_TI_WIRE: u32 = 0x0643_5b01;
const TDISP_CU: u8 = 0x9a;
const TDISP_VU: u8 = 0xbc;
const TDISP_AQA: u32 = 0x0123_0456;
const TDISP_ASQ: u32 = 0x1234_5678;
const TDISP_ACQ: u32 = 0x89ab_cdef;
const TDISP_HASH_BYTE: u8 = 0xa5;

const CC_WIRE: u32 = 0xa56f_bade;
const CC_SHN_MASK: u32 = 0x3 << 14;
const CC_IOCQES_MASK: u32 = 0xf << 20;
const CSTS_WIRE: u32 = 0xf0ff_fffe;
const CSTS_SHST_MASK: u32 = 0x3 << 2;
const AQA_WIRE: u32 = 0xa123_b456;
const AQA_RESERVED_MASK: u32 = 0xf000_f000;

const ASYNC_EVENT_WIRE: u32 = 0xa5c3_255a;
const ASYNC_EVENT_SMART_WARNINGS: u8 = 0x5a;
const ASYNC_EVENT_NS_ATTR_BIT: u32 = 1 << 8;
const ASYNC_EVENT_FW_ACT_BIT: u32 = 1 << 9;
const GET_FEATURES_WIRE: u32 = 0xffed_030b;
const GET_FEATURES_SEL_MASK: u32 = 0x7 << 8;

const RESERVATION_REG_WIRE: u32 = 0x8123_4569;
const RESERVATION_REG_MUTABLE_MASK: u32 = 0xc000_000f;

fn encode_command_wire(
    opcode: u8,
    cid: u16,
    nsid: u32,
    mptr: u64,
    dptr: [u64; 2],
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
) -> [u8; size_of::<Command>()] {
    let mut bytes = [0u8; size_of::<Command>()];
    bytes[0] = opcode;
    bytes[2..4].copy_from_slice(&cid.to_le_bytes());
    bytes[4..8].copy_from_slice(&nsid.to_le_bytes());
    bytes[16..24].copy_from_slice(&mptr.to_le_bytes());
    bytes[24..32].copy_from_slice(&dptr[0].to_le_bytes());
    bytes[32..40].copy_from_slice(&dptr[1].to_le_bytes());
    bytes[40..44].copy_from_slice(&cdw10.to_le_bytes());
    bytes[44..48].copy_from_slice(&cdw11.to_le_bytes());
    bytes[48..52].copy_from_slice(&cdw12.to_le_bytes());
    bytes
}

fn encode_completion_wire(
    dw0: u32,
    dw1: u32,
    sqhd: u16,
    sqid: u16,
    cid: u16,
    wire_status: u16,
) -> [u8; size_of::<Completion>()] {
    let mut bytes = [0u8; size_of::<Completion>()];
    bytes[0..4].copy_from_slice(&dw0.to_le_bytes());
    bytes[4..8].copy_from_slice(&dw1.to_le_bytes());
    bytes[8..10].copy_from_slice(&sqhd.to_le_bytes());
    bytes[10..12].copy_from_slice(&sqid.to_le_bytes());
    bytes[12..14].copy_from_slice(&cid.to_le_bytes());
    bytes[14..16].copy_from_slice(&wire_status.to_le_bytes());
    bytes
}

const OPCODE_DIRECTION_CASES: [(u8, bool, bool); 7] = [
    (nvm::NvmOpcode::FLUSH.0, false, false),
    (nvm::NvmOpcode::WRITE.0, true, false),
    (nvm::NvmOpcode::READ.0, false, true),
    (nvm::NvmOpcode::DSM.0, true, false),
    (AdminOpcode::SECURITY_SEND.0, true, false),
    (AdminOpcode::SECURITY_RECEIVE.0, false, true),
    (VENDOR_BIDIRECTIONAL_OPCODE, true, true),
];

const COMPLETION_STATUS_CASES: [(u16, bool, u8, StatusCodeType, u8, bool, bool); 4] = [
    (0x0001, true, 0x00, StatusCodeType::GENERIC, 0, false, false),
    (
        0xd503,
        true,
        0x81,
        StatusCodeType::MEDIA_ERROR,
        1,
        true,
        true,
    ),
    (
        0x7eaa,
        false,
        0x55,
        StatusCodeType::VENDOR_SPECIFIC,
        3,
        true,
        false,
    ),
    (
        0x8d54,
        false,
        0xaa,
        UNKNOWN_STATUS_CODE_TYPE,
        0,
        false,
        true,
    ),
];

// Test: Decode command queue bytes with mixed-width fields and opcodes.
// Expected: IDs, addresses, and command words round-trip, and transfer
//           directions match no-data, write, read, and bidirectional opcodes.
#[test]
fn command_wire_identity_and_transfer_direction() {
    for (opcode, from_host, to_host) in OPCODE_DIRECTION_CASES {
        let bytes = encode_command_wire(
            opcode,
            COMMAND_CID,
            COMMAND_NSID,
            COMMAND_MPTR,
            COMMAND_DPTR,
            COMMAND_CDW10,
            COMMAND_CDW11,
            COMMAND_RW_CDW12,
        );
        let cmd = Command::read_from_bytes(&bytes).unwrap();
        assert_eq!((cmd.cdw0.cid(), cmd.nsid), (COMMAND_CID, COMMAND_NSID));
        assert_eq!((cmd.mptr, cmd.dptr), (COMMAND_MPTR, COMMAND_DPTR));
        assert_eq!((cmd.cdw10, cmd.cdw11), (COMMAND_CDW10, COMMAND_CDW11));
        let rw = nvm::Cdw12ReadWrite::from(cmd.cdw12);
        assert_eq!(rw.nlb_z(), COMMAND_RW_NLB_Z);
        assert!(rw.fua() && rw.lr());
        let dir = Opcode(cmd.cdw0.opcode());
        assert_eq!(dir.transfer_host_to_controller(), from_host);
        assert_eq!(dir.transfer_controller_to_host(), to_host);
        assert_eq!(cmd.as_bytes(), &bytes);
    }
}

// Test: Decode completions with phase/retry flags and known/unknown statuses.
// Expected: Queue IDs and status code/type stay distinct from flags, and
//           unknown statuses preserve their exact wire representation.
#[test]
fn completion_wire_status_is_independent_of_flags() {
    for (wire_status, phase, code, kind, crd, more, dnr) in COMPLETION_STATUS_CASES {
        let bytes = encode_completion_wire(
            COMPLETION_DW0,
            COMPLETION_DW1,
            COMPLETION_SQHD,
            COMPLETION_SQID,
            COMPLETION_CID,
            wire_status,
        );
        let cpl = Completion::read_from_bytes(&bytes).unwrap();
        assert_eq!(
            (cpl.sqhd, cpl.sqid, cpl.cid),
            (COMPLETION_SQHD, COMPLETION_SQID, COMPLETION_CID)
        );
        assert_eq!((cpl.dw0, cpl.dw1), (COMPLETION_DW0, COMPLETION_DW1));
        let status = Status(cpl.status.status());
        assert_eq!(
            (status.status_code(), status.status_code_type()),
            (code, kind)
        );
        assert_eq!(cpl.status.phase(), phase);
        assert_eq!(cpl.status.crd(), crd);
        assert_eq!(cpl.status.more(), more);
        assert_eq!(cpl.status.dnr(), dnr);
        assert_eq!(cpl.as_bytes(), &bytes);
    }
}

// Test: Decode a TDISP report with distinct controller fields and hash bytes.
// Expected: Reported TI fields keep their bit positions, while queue
//           registers and the complete SHA-384 digest remain intact.
#[test]
fn tdisp_report_wire_fields_do_not_overlap() {
    let mut bytes = [0u8; size_of::<tdisp::NvmeTdispInfo>()];
    bytes[0..4].copy_from_slice(&tdisp::TNI_NVME.to_le_bytes());
    bytes[4..8].copy_from_slice(&TDISP_TI_WIRE.to_le_bytes());
    bytes[8..10].copy_from_slice(&[TDISP_CU, TDISP_VU]);
    bytes[12..16].copy_from_slice(&TDISP_AQA.to_le_bytes());
    bytes[16..20].copy_from_slice(&TDISP_ASQ.to_le_bytes());
    bytes[20..24].copy_from_slice(&TDISP_ACQ.to_le_bytes());
    bytes[36..84].copy_from_slice(&[TDISP_HASH_BYTE; 48]);
    let report = tdisp::NvmeTdispInfo::read_from_bytes(&bytes).unwrap();
    let ti = report.tdisp_information();
    assert_eq!(report.tni, tdisp::TNI_NVME);
    assert_eq!(ti.ver(), tdisp::NVME_TDISP_INFO_VERSION);
    assert!(ti.acps() && ti.env() && ti.stv());
    assert_eq!((ti.shnv(), ti.shstv()), (2, 1));
    assert_eq!(
        (ti.cssv(), ti.mpsv(), ti.iosqesv(), ti.iocqesv()),
        (3, 4, 6, 0)
    );
    assert_eq!((report.cu, report.vu), (TDISP_CU, TDISP_VU));
    assert_eq!(
        (report.aqa, report.asq, report.acq),
        (TDISP_AQA, TDISP_ASQ, TDISP_ACQ)
    );
    assert_eq!(report.queue_hash, [TDISP_HASH_BYTE; 48]);
    assert_eq!(report.as_bytes(), &bytes);
}

// Test: Decode and update controller configuration, status, and queue sizes
//       from register words with nonzero reserved bits.
// Expected: Independent enable, shutdown, and queue fields keep their NVMe
//           bit positions while unrelated and reserved bits stay unchanged.
#[test]
fn controller_register_updates_preserve_unrelated_bits() {
    let cc = Cc::from(CC_WIRE);
    assert!(!cc.en());
    assert_eq!(cc.css(), ((CC_WIRE >> 4) & 7) as u8);
    assert_eq!(cc.iosqes(), ((CC_WIRE >> 16) & 15) as u8);
    let cc = cc.with_en(true).with_shn(2).with_iocqes(6);
    let expected = (CC_WIRE | 1) & !CC_SHN_MASK & !CC_IOCQES_MASK | (2 << 14) | (6 << 20);
    assert_eq!(u32::from(cc), expected);

    let csts = Csts::from(CSTS_WIRE).with_rdy(true).with_shst(2);
    assert_eq!(
        u32::from(csts),
        ((CSTS_WIRE | 1) & !CSTS_SHST_MASK) | (2 << 2)
    );
    assert!(csts.cfs());

    let aqa = Aqa::from(AQA_WIRE);
    assert_eq!((aqa.asqs_z(), aqa.acqs_z()), (0x456, 0x123));
    let aqa = aqa.with_asqs_z(0xabc).with_acqs_z(0x789);
    assert_eq!(u32::from(aqa), (AQA_WIRE & AQA_RESERVED_MASK) | 0x0789_0abc);
}

// Test: Change named asynchronous-event notices in a controller feature word
//       containing unknown higher-revision event bits.
// Expected: Set/Get Features keep opaque upper bits and all other notices
//           when one notice is enabled and another is disabled.
#[test]
fn asynchronous_event_feature_preserves_unknown_notices() {
    let events = Cdw11FeatureAsyncEventConfig::from(ASYNC_EVENT_WIRE);
    assert_eq!(
        events.smart_health_critical_warnings(),
        ASYNC_EVENT_SMART_WARNINGS
    );
    assert!(events.namespace_attribute_notices());
    assert!(!events.firmware_activation_notices());
    assert!(events.telemetry_log_notices());
    assert!(events.lba_status_info_alert_notices());
    let events = events
        .with_namespace_attribute_notices(false)
        .with_firmware_activation_notices(true);
    assert_eq!(
        u32::from(events),
        (ASYNC_EVENT_WIRE & !ASYNC_EVENT_NS_ATTR_BIT) | ASYNC_EVENT_FW_ACT_BIT
    );

    let get = Cdw10GetFeatures::from(GET_FEATURES_WIRE);
    assert_eq!((get.fid(), get.sel()), (Feature::ASYNC_EVENT_CONFIG.0, 3));
    assert_eq!(
        u32::from(get.with_sel(5)),
        (GET_FEATURES_WIRE & !GET_FEATURES_SEL_MASK) | (5 << 8)
    );
}

// Test: Decode reservation-register actions and change persist-through-power-
//       loss without overwriting an existing reserved payload.
// Expected: Action, ignore-key, and persistence occupy distinct NVMe fields;
//           all unrelated command bits survive updates.
#[test]
fn reservation_register_preserves_command_bits() {
    let register = nvm::Cdw10ReservationRegister::from(RESERVATION_REG_WIRE);
    assert_eq!(
        register.rrega(),
        nvm::ReservationRegisterAction::UNREGISTER.0
    );
    assert!(register.iekey());
    assert_eq!(
        register.cptpl(),
        nvm::ChangePersistThroughPowerLoss::CLEAR.0
    );
    let register = register
        .with_rrega(nvm::ReservationRegisterAction::REPLACE.0)
        .with_iekey(false)
        .with_cptpl(nvm::ChangePersistThroughPowerLoss::SET.0);
    assert_eq!(
        u32::from(register),
        (RESERVATION_REG_WIRE & !RESERVATION_REG_MUTABLE_MASK) | 0xc000_0002
    );
}
