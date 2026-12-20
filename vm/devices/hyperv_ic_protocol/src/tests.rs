// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::timesync::TIMESYNC_VERSION_3;
use crate::timesync::TIMESYNC_VERSION_4;
use crate::timesync::TimesyncFlags;
use crate::timesync::TimesyncMessage;
use crate::timesync::TimesyncMessageV4;
use test_with_tracing::test;
use zerocopy::FromZeros;

const FUTURE_TIMESYNC_MAJOR: u16 = 4;
const FUTURE_TIMESYNC_MINOR: u16 = 1;
const FUTURE_TIMESYNC_VERSION: Version = Version::new(FUTURE_TIMESYNC_MAJOR, FUTURE_TIMESYNC_MINOR);
const OPAQUE_ERROR_STATUS: Status = Status(0x8000_0005);
const TEST_TRANSACTION_ID: u8 = 0xa7;
const HEADER_MESSAGE_SIZE: u16 = 24;
const HEADER_STATUS_OFFSET: usize = 12;
const HEADER_FLAGS_OFFSET: usize = 17;
const FLAG_TRANSACTION_AND_REQUEST: u8 = 0x03;

const IC_RESPONSE_WIRE: [u8; 20] = [
    3, 0, 0, 0, 4, 0, 4, 0, 1, 0, 24, 0, 5, 0, 0, 0x80, 0xa7, 0x05, 0, 0,
];
const NEGOTIATE_REQUEST_WIRE: [u8; 28] = [
    2, 0, 3, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, 4, 0, 1, 0, 4, 0, 0, 0, 3, 0, 0, 0,
];
const NEGOTIATE_REPLY_WIRE: [u8; 16] = [1, 0, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 4, 0, 1, 0];
const EXPECTED_NEGOTIATE_VERSIONS: [Version; 5] = [
    FRAMEWORK_VERSION_3,
    FRAMEWORK_VERSION_1,
    FUTURE_TIMESYNC_VERSION,
    TIMESYNC_VERSION_4,
    TIMESYNC_VERSION_3,
];

const PARENT_TIME_SAMPLE: u64 = 0x0123_4567_89ab_cdef;
const CHILD_OR_REF_TIME_SAMPLE: u64 = 0xfedc_ba98_7654_3210;
const ROUND_TRIP_TIME_SAMPLE: u64 = 0x8877_6655_4433_2211;
const TEST_LEAP_INDICATOR: u8 = 1;
const TEST_STRATUM: u8 = 7;

const LEGACY_TIMESYNC_WIRE: [u8; 28] = [
    0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x01, 0, 0, 0,
];
const V4_TIMESYNC_WIRE: [u8; 24] = [
    0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
    0x02, 0x01, 0x07, 0, 0, 0, 0, 0,
];

// Test: Decode an independently framed IC response and emit a request using
//       asymmetric version components and a nonzero transaction ID.
// Expected: Protocol versions, status, and directional flags retain their wire
//           positions; version display distinguishes major and minor fields.
#[test]
fn common_header_wire_interoperability() {
    let mut header = Header::read_from_bytes(&IC_RESPONSE_WIRE).unwrap();
    assert_eq!(header.framework_version, FRAMEWORK_VERSION_3);
    assert_eq!(
        header.message_version,
        Version::new(FUTURE_TIMESYNC_MAJOR, FUTURE_TIMESYNC_MINOR)
    );
    assert_eq!(header.framework_version.to_string(), "3.0");
    assert_eq!(header.message_version.to_string(), "4.1");
    assert_eq!(header.message_type, MessageType::TIME_SYNC);
    assert_eq!(header.message_size, HEADER_MESSAGE_SIZE);
    assert_eq!(header.status, OPAQUE_ERROR_STATUS);
    assert_eq!(header.transaction_id, TEST_TRANSACTION_ID);
    assert!(header.flags.transaction());
    assert!(header.flags.response());
    assert!(!header.flags.request());
    header.status = Status::SUCCESS;
    header.flags = HeaderFlags::new().with_transaction(true).with_request(true);
    let mut expected = IC_RESPONSE_WIRE;
    expected[HEADER_STATUS_OFFSET..HEADER_STATUS_OFFSET + size_of::<Status>()].fill(0);
    expected[HEADER_FLAGS_OFFSET] = FLAG_TRANSACTION_AND_REQUEST;
    assert_eq!(header.as_bytes(), expected);
}

// Test: Decode a peer's version negotiation payload with multiple framework
//       and message versions, then emit a single-pair negotiation reply.
// Expected: Counts partition the trailing version list, ordering preserves
//           minor versions, and the reply encodes chosen versions in order.
#[test]
fn negotiation_payload_wire_interoperability() {
    let (message, rest) = NegotiateMessage::read_from_prefix(&NEGOTIATE_REQUEST_WIRE).unwrap();
    assert_eq!(message.framework_version_count, 2);
    assert_eq!(message.message_version_count, 3);
    let versions: Vec<_> = rest
        .chunks_exact(size_of::<Version>())
        .map(|bytes| Version::read_from_bytes(bytes).unwrap())
        .collect();
    assert_eq!(versions, EXPECTED_NEGOTIATE_VERSIONS);
    assert!(versions[2] > versions[3]);
    assert!(versions[3] > versions[0]);
    let reply = NegotiateMessage {
        framework_version_count: 1,
        message_version_count: 1,
        reserved: 0,
    };
    let output = [
        reply.as_bytes(),
        versions[0].as_bytes(),
        versions[2].as_bytes(),
    ]
    .concat();
    assert_eq!(output, NEGOTIATE_REPLY_WIRE);
}

// Test: Emit a legacy timesync message with distinct 64-bit timestamps and the
//       sync flag set.
// Expected: Parent, child, and round-trip timestamps and flags occupy their
//           exact little-endian wire positions without overlap.
#[test]
fn legacy_time_sample_wire_interoperability() {
    let legacy = TimesyncMessage {
        parent_time: PARENT_TIME_SAMPLE.into(),
        child_time: CHILD_OR_REF_TIME_SAMPLE.into(),
        round_trip_time: ROUND_TRIP_TIME_SAMPLE.into(),
        flags: TimesyncFlags::new().with_sync(true),
        reserved: [0; 3],
    };
    assert_eq!(legacy.as_bytes(), LEGACY_TIMESYNC_WIRE);
}

// Test: Decode an independently framed v4 timesync sample and re-emit it from
//       a zeroed struct.
// Expected: Full-width parent and VM reference timestamps, sample flag, leap
//           indicator, and stratum roundtrip through the exact v4 wire layout.
#[test]
fn v4_time_sample_wire_interoperability() {
    let sample = TimesyncMessageV4::read_from_bytes(&V4_TIMESYNC_WIRE).unwrap();
    assert_eq!(sample.parent_time.get(), PARENT_TIME_SAMPLE);
    assert_eq!(sample.vm_reference_time, CHILD_OR_REF_TIME_SAMPLE);
    assert!(!sample.flags.sync());
    assert!(sample.flags.sample());
    assert_eq!(sample.leap_indicator, TEST_LEAP_INDICATOR);
    assert_eq!(sample.stratum, TEST_STRATUM);
    let mut emitted = TimesyncMessageV4::new_zeroed();
    emitted.parent_time = sample.parent_time;
    emitted.vm_reference_time = sample.vm_reference_time;
    emitted.flags = TimesyncFlags::new().with_sample(true);
    emitted.leap_indicator = TEST_LEAP_INDICATOR;
    emitted.stratum = TEST_STRATUM;
    assert_eq!(emitted.as_bytes(), V4_TIMESYNC_WIRE);
}
