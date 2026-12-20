// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;
use zerocopy::FromZeros;

const NO_RESERVATION_TYPE: nvm::ReservationType = nvm::ReservationType(0);
const INVALID_RESERVATION_TYPE: nvm::ReservationType = nvm::ReservationType(7);
const SAS_TRANSPORT_PREFIX: [u8; 4] = [6, 0, 0, 0];

const TEST_GENERATION: u32 = 0xfedc_ba98;
const OWNER_CONTROLLER_ID: u16 = 0xabcd;
const OWNER_KEY: u64 = 0xfedc_ba98_7654_3210;
const PEER_CONTROLLER_ID: u16 = 17;
const PEER_KEY: u64 = 0x0123_4567_89ab_cdef;
const SECOND_CONTROLLER_ID: u16 = 19;
const SECOND_KEY: u64 = 123;
const THIRD_CONTROLLER_ID: u16 = 20;
const THIRD_KEY: u64 = 456;
const SAS_CONTROLLER_ID_BASE: u16 = 0x8100;
const SAS_KEY_BASE: u64 = 0xfedc_ba98_7654_3200;

const HOST_ID_PATTERN_A: [u8; 16] = [0xa5; 16];
const HOST_ID_PATTERN_B: [u8; 16] = [0x5a; 16];
const SAS_PAYLOAD_SHORT: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0];
const SAS_PAYLOAD_PRIMARY: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
const SAS_PAYLOAD_SECONDARY: [u8; 12] = [21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32];
const NEAR_SAS_HOST_ID: [u8; 16] = [6, 0, 0, 1, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 0, 0];

const RCSTS_NOT_HOLDER: u8 = 0x00;
const RCSTS_HOLDER: u8 = 0x01;
const RCSTS_HIGH_BIT_ONLY: u8 = 0x80;
const RCSTS_NONCANONICAL_CLEAR: u8 = 0xfe;
const RCSTS_NONCANONICAL_SET: u8 = 0xff;

const RESERVATION_TYPE_MAPPINGS: [(pr::ReservationType, nvm::ReservationType); 6] = [
    (
        pr::ReservationType::WriteExclusive,
        nvm::ReservationType::WRITE_EXCLUSIVE,
    ),
    (
        pr::ReservationType::ExclusiveAccess,
        nvm::ReservationType::EXCLUSIVE_ACCESS,
    ),
    (
        pr::ReservationType::WriteExclusiveRegistrantsOnly,
        nvm::ReservationType::WRITE_EXCLUSIVE_REGISTRANTS_ONLY,
    ),
    (
        pr::ReservationType::ExclusiveAccessRegistrantsOnly,
        nvm::ReservationType::EXCLUSIVE_ACCESS_REGISTRANTS_ONLY,
    ),
    (
        pr::ReservationType::WriteExclusiveAllRegistrants,
        nvm::ReservationType::WRITE_EXCLUSIVE_ALL_REGISTRANTS,
    ),
    (
        pr::ReservationType::ExclusiveAccessAllRegistrants,
        nvm::ReservationType::EXCLUSIVE_ACCESS_ALL_REGISTRANTS,
    ),
];

const NEAR_SAS_PREFIXES: [[u8; 4]; 4] = [[7, 0, 0, 0], [6, 1, 0, 0], [6, 0, 1, 0], [6, 0, 0, 1]];

const REPORT_FLAG_CASES: [(nvm::ReservationType, Option<pr::ReservationType>, u8, bool); 6] = [
    (NO_RESERVATION_TYPE, None, RCSTS_HIGH_BIT_ONLY, false),
    (NO_RESERVATION_TYPE, None, RCSTS_NONCANONICAL_CLEAR, false),
    (
        nvm::ReservationType::EXCLUSIVE_ACCESS,
        Some(pr::ReservationType::ExclusiveAccess),
        RCSTS_NOT_HOLDER,
        false,
    ),
    (
        nvm::ReservationType::EXCLUSIVE_ACCESS,
        Some(pr::ReservationType::ExclusiveAccess),
        RCSTS_HOLDER,
        true,
    ),
    (
        nvm::ReservationType::EXCLUSIVE_ACCESS,
        Some(pr::ReservationType::ExclusiveAccess),
        RCSTS_HIGH_BIT_ONLY,
        false,
    ),
    (
        nvm::ReservationType::EXCLUSIVE_ACCESS,
        Some(pr::ReservationType::ExclusiveAccess),
        RCSTS_NONCANONICAL_SET,
        true,
    ),
];

const PTPLS_CASES: [(u8, bool); 5] = [
    (0x00, false),
    (0x01, true),
    (0x02, true),
    (0x80, true),
    (0xff, true),
];

fn make_report_header(
    generation: u32,
    rtype: nvm::ReservationType,
    regctl: u16,
    ptpls: u8,
) -> nvm::ReservationReport {
    let mut header = nvm::ReservationReport::new_zeroed();
    header.generation = generation;
    header.rtype = rtype;
    header.regctl = regctl.into();
    header.ptpls = ptpls;
    header
}

fn make_controller(
    cntlid: u16,
    rkey: u64,
    rcsts: u8,
    hostid: [u8; 16],
) -> nvm::RegisteredControllerExtended {
    let mut controller = nvm::RegisteredControllerExtended::new_zeroed();
    controller.cntlid = cntlid;
    controller.rkey = rkey;
    controller.rcsts = rcsts.into();
    controller.hostid = hostid;
    controller
}

fn host_id_with_prefix(prefix: [u8; 4], payload: [u8; 12]) -> [u8; 16] {
    let mut host_id = [0; 16];
    host_id[..4].copy_from_slice(&prefix);
    host_id[4..].copy_from_slice(&payload);
    host_id
}

fn stripped_host_id(payload: [u8; 12]) -> [u8; 16] {
    let mut host_id = [0; 16];
    host_id[..12].copy_from_slice(&payload);
    host_id
}

fn assert_controller_matches(
    actual: &pr::RegisteredController,
    source: &nvm::RegisteredControllerExtended,
    holds_reservation: bool,
    expected_host_id: &[u8; 16],
) {
    assert_eq!(actual.controller_id, source.cntlid);
    assert_eq!(actual.key, source.rkey);
    assert_eq!(actual.holds_reservation, holds_reservation);
    assert_eq!(actual.host_id, expected_host_id);
}

// Test: Translate all six reservation access modes in both directions.
// Expected: Each wire type preserves its access policy; reserved and future
//           types are rejected rather than granting a different reservation.
#[test]
fn reservation_type_access_policies() {
    for (policy, wire) in RESERVATION_TYPE_MAPPINGS {
        assert_eq!(to_nvme_reservation_type(policy), wire);
        assert_eq!(from_nvme_reservation_type(wire).unwrap(), policy);
    }
    for value in 0..=u8::MAX {
        let wire = nvm::ReservationType(value);
        if RESERVATION_TYPE_MAPPINGS.iter().all(|(_, v)| *v != wire) {
            assert!(from_nvme_reservation_type(wire).is_err());
        }
    }
}

// Test: Decode every combination of reservation capability bits.
// Expected: Independent capabilities retain their meaning, and the reserved
//           high bit cannot enable any supported reservation policy.
#[test]
fn reservation_capability_bits_are_independent() {
    for bits in 0..=u8::MAX {
        let actual = from_nvme_reservation_capabilities(bits.into());
        assert_eq!(
            [
                actual.persist_through_power_loss,
                actual.write_exclusive,
                actual.exclusive_access,
                actual.write_exclusive_registrants_only,
                actual.exclusive_access_registrants_only,
                actual.write_exclusive_all_registrants,
                actual.exclusive_access_all_registrants,
            ],
            core::array::from_fn(|bit| bits & (1 << bit) != 0),
        );
    }
}

// Test: Decode empty reports and reject reports with invalid reservation types.
// Expected: Zero-valued headers decode with no reservation or persistence,
//           while invalid reservation types fail report translation.
#[test]
fn empty_and_invalid_reservation_reports() {
    let header = nvm::ReservationReport::new_zeroed();
    let empty = from_nvme_reservation_report(&header, &[]).unwrap();
    assert_eq!(empty.reservation_type, None);
    assert!(empty.controllers.is_empty());
    assert!(!empty.persist_through_power_loss);

    let invalid_header = make_report_header(TEST_GENERATION, INVALID_RESERVATION_TYPE, 1, 1);
    let controller = make_controller(
        OWNER_CONTROLLER_ID,
        OWNER_KEY,
        RCSTS_HOLDER,
        HOST_ID_PATTERN_B,
    );
    assert!(from_nvme_reservation_report(&invalid_header, &[controller]).is_err());
}

// Test: Decode extended reports with ordinary and SAS-form host identifiers.
// Expected: Keys, ownership, generation, and persistence survive translation,
//           and only the exact SAS prefix is stripped from host identifiers.
#[test]
fn extended_report_identity_and_reservation() {
    let sas_host = host_id_with_prefix(SAS_TRANSPORT_PREFIX, SAS_PAYLOAD_SHORT);
    let header = make_report_header(
        TEST_GENERATION,
        nvm::ReservationType::EXCLUSIVE_ACCESS_ALL_REGISTRANTS,
        3,
        1,
    );
    let input = [
        make_controller(OWNER_CONTROLLER_ID, OWNER_KEY, RCSTS_HOLDER, sas_host),
        make_controller(SECOND_CONTROLLER_ID, SECOND_KEY, 0, NEAR_SAS_HOST_ID),
        make_controller(THIRD_CONTROLLER_ID, THIRD_KEY, 0, HOST_ID_PATTERN_B),
    ];
    let report = from_nvme_reservation_report(&header, &input).unwrap();
    assert_eq!(report.generation, TEST_GENERATION);
    assert_eq!(
        report.reservation_type,
        Some(pr::ReservationType::ExclusiveAccessAllRegistrants)
    );
    assert!(report.persist_through_power_loss);
    assert_eq!(report.controllers.len(), input.len());
    let expected_hosts = [
        stripped_host_id(SAS_PAYLOAD_SHORT),
        NEAR_SAS_HOST_ID,
        HOST_ID_PATTERN_B,
    ];
    for (idx, (actual, src)) in report.controllers.iter().zip(&input).enumerate() {
        assert_controller_matches(actual, src, idx == 0, &expected_hosts[idx]);
    }
}

// Test: Translate mixed SAS-form identifiers and near-prefix identifiers.
// Expected: Exact SAS prefixes lose only the four-byte transport prefix and
//           gain four trailing zeroes; all twelve payload bytes and other
//           clients survive intact.
#[test]
fn sas_host_id_correction_preserves_payload_and_other_clients() {
    let hosts = [
        host_id_with_prefix(SAS_TRANSPORT_PREFIX, SAS_PAYLOAD_PRIMARY),
        host_id_with_prefix(SAS_TRANSPORT_PREFIX, SAS_PAYLOAD_SECONDARY),
        host_id_with_prefix(NEAR_SAS_PREFIXES[0], SAS_PAYLOAD_PRIMARY),
        host_id_with_prefix(NEAR_SAS_PREFIXES[1], SAS_PAYLOAD_PRIMARY),
        host_id_with_prefix(NEAR_SAS_PREFIXES[2], SAS_PAYLOAD_PRIMARY),
        host_id_with_prefix(NEAR_SAS_PREFIXES[3], SAS_PAYLOAD_PRIMARY),
    ];
    let controllers: [_; 6] = core::array::from_fn(|i| {
        let id = SAS_CONTROLLER_ID_BASE + i as u16;
        let key = SAS_KEY_BASE + i as u64;
        make_controller(id, key, u8::from(i == 1), hosts[i])
    });
    let header = make_report_header(0, nvm::ReservationType::EXCLUSIVE_ACCESS, 6, 0);
    let report = from_nvme_reservation_report(&header, &controllers).unwrap();
    assert_eq!(report.controllers.len(), hosts.len());
    let mut expected_hosts = hosts;
    expected_hosts[0] = stripped_host_id(SAS_PAYLOAD_PRIMARY);
    expected_hosts[1] = stripped_host_id(SAS_PAYLOAD_SECONDARY);
    for (i, (actual, src)) in report.controllers.iter().zip(&controllers).enumerate() {
        assert_controller_matches(actual, src, i == 1, &expected_hosts[i]);
    }
}

// Test: Decode registration-only and active reports with noncanonical flags.
// Expected: Nonzero persistence is enabled, only ownership bit zero is used,
//           and registrations, full-width metadata, and peers are preserved.
#[test]
fn report_flags_preserve_registrations_and_peers() {
    let peer = make_controller(PEER_CONTROLLER_ID, PEER_KEY, 0, HOST_ID_PATTERN_B);
    for (rtype, reservation, status, holds) in REPORT_FLAG_CASES {
        for (ptpls, persistent) in PTPLS_CASES {
            let header = make_report_header(u32::MAX, rtype, 2, ptpls);
            let client = make_controller(OWNER_CONTROLLER_ID, u64::MAX, status, HOST_ID_PATTERN_A);
            let report = from_nvme_reservation_report(&header, &[client, peer]).unwrap();
            assert_eq!(report.generation, u32::MAX);
            assert_eq!(report.reservation_type, reservation);
            assert_eq!(report.persist_through_power_loss, persistent);
            assert_eq!(report.controllers.len(), 2);
            assert_controller_matches(&report.controllers[0], &client, holds, &HOST_ID_PATTERN_A);
            assert_controller_matches(&report.controllers[1], &peer, false, &HOST_ID_PATTERN_B);
        }
    }
}
