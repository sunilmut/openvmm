// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use guid::guid;
use test_with_tracing::test;
use zerocopy::FromBytes;

const WIRE_LEVEL_ERROR: u8 = 2;
const WIRE_LEVEL_WARNING: u8 = 3;
const WIRE_LEVEL_INFORMATION: u8 = 4;
const WIRE_LEVEL_VERBOSE: u8 = 5;
const HIGH_TIMESTAMP: u64 = u64::MAX - 17;
const BOUNDARY_TIMESTAMP: u64 = 1;
const ACTIVITY_ID: Guid = guid!("01234567-89ab-cdef-0123-456789abcdef");
const RELATED_ID: Guid = guid!("fedcba98-7654-3210-fedc-ba9876543210");
const CORRELATION_ID: Guid = guid!("11112222-3333-4444-5555-666677778888");
const BINARY_PARTS: [&[u8]; 4] = [b"n\0\xff", b"t\n\x80", b"{\"x\":1}\0", b"\xff\0\r\n"];
const REGION_TAGS: [u8; 4] = [0x11, 0x22, 0x33, 0x44];
const REGION_LIMITS: [usize; 4] = [
    TRACE_LOGGING_NAME_MAX_SIZE,
    TRACE_LOGGING_TARGET_MAX_SIZE,
    TRACE_LOGGING_FIELDS_MAX_SIZE,
    TRACE_LOGGING_MESSAGE_MAX_SIZE,
];
const METADATA_CASES: &[(LogType, LogLevel, u8, [Option<Guid>; 3])] = &[
    (
        LogType::EVENT,
        LogLevel::ERROR,
        WIRE_LEVEL_ERROR,
        [Some(ACTIVITY_ID), None, None],
    ),
    (
        LogType::SPAN_ENTER,
        LogLevel::VERBOSE,
        WIRE_LEVEL_VERBOSE,
        [None, Some(RELATED_ID), None],
    ),
    (
        LogType::SPAN_EXIT,
        LogLevel::WARNING,
        WIRE_LEVEL_WARNING,
        [None, None, Some(CORRELATION_ID)],
    ),
    (
        LogType::EVENT,
        LogLevel::INFORMATION,
        WIRE_LEVEL_INFORMATION,
        [Some(ACTIVITY_ID), Some(RELATED_ID), Some(CORRELATION_ID)],
    ),
];

fn assert_parts(buffer: &[u8], expected: [&[u8]; 4]) -> TraceLoggingNotificationHeader {
    let (header, payload) = TraceLoggingNotificationHeader::read_from_prefix(buffer).unwrap();
    assert_eq!(payload, expected.concat());
    let mut offset = 0;
    for (description, part) in [
        &header.name,
        &header.target,
        &header.fields,
        &header.message,
    ]
    .into_iter()
    .zip(expected)
    {
        assert_eq!(usize::from(description.offset), offset);
        assert_eq!(usize::from(description.size), part.len());
        offset += part.len();
    }
    assert_eq!(header.mbz0, 0);
    header
}

fn assert_header_metadata(
    header: &TraceLoggingNotificationHeader,
    log_type: LogType,
    expected_level: u8,
    expected_kmsg: bool,
    ids: [Option<Guid>; 3],
    timestamp: u64,
) {
    assert_eq!(header.log_type, log_type);
    assert_eq!(header.level, expected_level);
    assert_eq!(header.flags.kmsg(), expected_kmsg);
    assert_eq!(header.flags.mbz0(), 0);
    assert_eq!(header.activity_id, ids[0].unwrap_or(Guid::ZERO));
    assert_eq!(header.related_activity_id, ids[1].unwrap_or(Guid::ZERO));
    assert_eq!(header.correlation_id, ids[2].unwrap_or(Guid::ZERO));
    assert_eq!(header.timestamp, timestamp);
}

fn tagged_payload(tag: u8, len: usize) -> Vec<u8> {
    [tag, 0, 0xff].into_iter().cycle().take(len).collect()
}

// Test: Emit an empty event with optional byte fields absent or empty.
// Expected: Both forms produce a header-only record with zero-length regions,
//           zeroed identifiers, and the requested severity and timestamp.
#[test]
fn absent_and_empty_fields_emit_a_header_only_record() {
    for empty in [None, Some(&[][..])] {
        let buffer = build_tracelogging_notification_buffer(
            LogType::EVENT,
            LogLevel::INFORMATION,
            LogFlags::new(),
            None,
            None,
            None,
            empty,
            empty,
            empty,
            &[],
            0,
        );
        let header = assert_parts(&buffer, [&[], &[], &[], &[]]);
        assert_header_metadata(
            &header,
            LogType::EVENT,
            WIRE_LEVEL_INFORMATION,
            false,
            [None; 3],
            0,
        );
    }
}

// Test: Emit events and span transitions with distinct activity identifiers,
//       severity, flags, a full-width timestamp, and embedded binary bytes.
// Expected: Metadata stays independent and the four byte regions follow their
//           declared order without terminators, padding, or text conversion.
#[test]
fn metadata_and_binary_regions_survive_wire_construction() {
    for &(log_type, level, expected_level, ids) in METADATA_CASES {
        let buffer = build_tracelogging_notification_buffer(
            log_type,
            level,
            LogFlags::new().with_kmsg(true),
            ids[0],
            ids[1],
            ids[2],
            Some(BINARY_PARTS[0]),
            Some(BINARY_PARTS[1]),
            Some(BINARY_PARTS[2]),
            BINARY_PARTS[3],
            HIGH_TIMESTAMP,
        );
        let header = assert_parts(&buffer, BINARY_PARTS);
        assert_header_metadata(&header, log_type, expected_level, true, ids, HIGH_TIMESTAMP);
    }
}

// Test: Supply every byte region just below, at, and above its protocol limit.
// Expected: Each region keeps only its permitted prefix, and truncating an
//           earlier region never shifts later offsets by discarded bytes.
#[test]
fn each_region_limit_is_enforced_without_offset_drift() {
    for lengths in [
        REGION_LIMITS.map(|limit| limit - 1),
        REGION_LIMITS,
        REGION_LIMITS.map(|limit| limit + 1),
    ] {
        let inputs: [Vec<u8>; 4] =
            std::array::from_fn(|i| tagged_payload(REGION_TAGS[i], lengths[i]));
        let buffer = build_tracelogging_notification_buffer(
            LogType::EVENT,
            LogLevel::VERBOSE,
            LogFlags::new(),
            None,
            None,
            None,
            Some(&inputs[0]),
            Some(&inputs[1]),
            Some(&inputs[2]),
            &inputs[3],
            BOUNDARY_TIMESTAMP,
        );
        let expected = std::array::from_fn(|i| &inputs[i][..lengths[i].min(REGION_LIMITS[i])]);
        assert_parts(&buffer, expected);
    }
}
