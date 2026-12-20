// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use std::collections::HashMap;
use std::time::Duration;
use test_with_tracing::test;

const UNKNOWN_ERRNO: i32 = -1234;
const ALL_PERMISSION_BITS: mode_t = 0o7777;
const UNKNOWN_FILE_TYPE_MODES: [mode_t; 4] = [0, 0o030000, 0o150000, 0o170000];
const LOW_MAJOR_MASK: u32 = 0xfff;
const SMALL_DEV_MAJOR: u32 = 1;
const SMALL_DEV_MINOR: u32 = 2;
const SMALL_DEV_ENCODED: u64 = 0x102;
const EXTENDED_DEV_MAJOR: u32 = 0x1234;
const EXTENDED_DEV_MINOR: u32 = 0x5678;
const EXTENDED_DEV_ENCODED: u64 = 0x0000_1000_0562_3478;
const MAJOR32_EXTENDED_ENCODED: dev_t = 0x23400;
const HIGH_MAJOR_BOUNDARY: u32 = 0x1000;
const HIGH_MAJOR_ENCODED: dev_t = 0x1000_0000_0000;
const HIGH_MINOR_BOUNDARY: u32 = 0x100;
const HIGH_MINOR_ENCODED: dev_t = 0x10_0000;
const SAMPLE_BLOCK_SIZE: u32 = 4096;
const SAMPLE_LINK_COUNT: u32 = 7;
const SAMPLE_UID: uid_t = 1001;
const SAMPLE_GID: gid_t = 1002;
const SAMPLE_FILE_MODE: u16 = (S_IFREG as u16) | 0o754;
const SAMPLE_INODE: ino_t = 0x1234_5678_9abc_def0;
const SAMPLE_FILE_SIZE: u64 = 0x2_0000_0001;
const SAMPLE_BLOCK_COUNT: u64 = 0x1_0000_0001;
const SAMPLE_DURATION_SECS: u64 = 1_234_567;
const MAX_SUBSEC_NANOS: u32 = 999_999_999;
const PRE_EPOCH_1900_SECS: i64 = -2_208_988_800;
const POST_2038_SECS: i64 = 2_147_483_648;
const YEAR_2100_SECS: i64 = 4_102_444_800;
const INVALID_NAME_FF: &[u8] = b"dir/bad\xff";
const INVALID_NAME_FE: &[u8] = b"dir/bad\xfe";

fn stat_ex_timestamp(seconds: i64, nanoseconds: u32) -> StatExTimestamp {
    StatExTimestamp {
        seconds,
        nanoseconds,
        _rsvd: 0,
    }
}

fn timespec(seconds: usize, nanoseconds: usize) -> Timespec {
    Timespec {
        seconds,
        nanoseconds,
    }
}

// Test: Translate portable I/O failures into Linux filesystem error codes.
// Expected: Supported error kinds map to matching Linux errnos; unclassified
//           failures fall back to EINVAL.
#[test]
fn io_errors_keep_filesystem_and_network_failure_semantics() {
    for (kind, expected) in [
        (io::ErrorKind::NotFound, Error::ENOENT),
        (io::ErrorKind::PermissionDenied, Error::EACCES),
        (io::ErrorKind::ConnectionRefused, Error::ECONNREFUSED),
        (io::ErrorKind::ConnectionReset, Error::ECONNRESET),
        (io::ErrorKind::ConnectionAborted, Error::ECONNABORTED),
        (io::ErrorKind::NotConnected, Error::ENOTCONN),
        (io::ErrorKind::AddrInUse, Error::EADDRINUSE),
        (io::ErrorKind::AddrNotAvailable, Error::EADDRNOTAVAIL),
        (io::ErrorKind::BrokenPipe, Error::EPIPE),
        (io::ErrorKind::AlreadyExists, Error::EEXIST),
        (io::ErrorKind::WouldBlock, Error::EAGAIN),
        (io::ErrorKind::TimedOut, Error::ETIMEDOUT),
        (io::ErrorKind::Interrupted, Error::EINTR),
        (io::ErrorKind::InvalidData, Error::EINVAL),
    ] {
        assert_eq!(
            Error::from(io::Error::new(kind, "test failure")),
            expected,
            "{kind:?}"
        );
    }
}

// Test: Format known and unknown Linux error values via Display and Debug.
// Expected: Known codes show their Linux name and unknown codes preserve their
//           numeric value.
#[test]
fn error_reports_preserve_unknown_codes_and_named_diagnostics() {
    let known = Error::from_lx(ENOENT);
    assert_eq!(known.value(), ENOENT);
    assert_eq!(known.to_string(), "ENOENT (2)");
    assert_eq!(format!("{known:?}"), "Error(ENOENT (2))");
    let unknown = Error::from_lx(UNKNOWN_ERRNO);
    assert_eq!(unknown.value(), UNKNOWN_ERRNO);
    assert_eq!(unknown.to_string(), "Unknown error (-1234)");
    assert_eq!(format!("{unknown:?}"), "Error(Unknown error (-1234))");
}

// Test: Capture errno immediately after a failed empty-pathname metadata call.
// Expected: Error::last_os_error reports the Linux ENOENT failure.
#[test]
#[cfg(target_os = "linux")]
fn last_os_error_matches_the_failed_filesystem_operation() {
    let original = std::fs::metadata("").unwrap_err();
    let captured = Error::last_os_error();
    assert_eq!(original.raw_os_error(), Some(ENOENT));
    assert_eq!(captured, Error::ENOENT);
}

// Test: Classify every Linux file type with permissions set and unknown types.
// Expected: Exactly the matching predicate returns true; permissions are
//           ignored and unknown file types match none.
#[test]
fn mode_classification_is_exclusive_and_ignores_permissions() {
    let predicates: [fn(mode_t) -> bool; 7] = [
        s_isreg, s_isdir, s_ischr, s_isblk, s_isfifo, s_issock, s_islnk,
    ];
    let file_types = [
        S_IFREG, S_IFDIR, S_IFCHR, S_IFBLK, S_IFIFO, S_IFSOCK, S_IFLNK,
    ];
    for (expected, mode) in file_types.into_iter().enumerate() {
        for permissions in [0, ALL_PERMISSION_BITS] {
            for (index, predicate) in predicates.iter().enumerate() {
                assert_eq!(predicate(mode | permissions), index == expected);
            }
        }
    }
    for mode in UNKNOWN_FILE_TYPE_MODES {
        assert!(
            predicates
                .iter()
                .all(|predicate| !predicate(mode | ALL_PERMISSION_BITS))
        );
    }
}

// Test: Encode and decode device IDs across low-major and low-minor boundaries.
// Expected: Linux ABI golden vectors match and round-trip without losing bits.
#[test]
#[cfg(target_pointer_width = "64")]
fn device_number_encoding_matches_linux_vectors_and_round_trips() {
    for (major, minor_value, expected) in [
        (0, 0, 0),
        (SMALL_DEV_MAJOR, SMALL_DEV_MINOR, SMALL_DEV_ENCODED),
        (EXTENDED_DEV_MAJOR, EXTENDED_DEV_MINOR, EXTENDED_DEV_ENCODED),
        (u32::MAX, u32::MAX, u64::MAX),
    ] {
        let encoded = make_dev(major, minor_value);
        assert_eq!(encoded as u64, expected);
        assert_eq!(major64(encoded), major);
        assert_eq!(minor(encoded), minor_value);
        assert_eq!(major32(encoded), major & LOW_MAJOR_MASK);
    }
    assert_eq!(make_major32(EXTENDED_DEV_MAJOR), MAJOR32_EXTENDED_ENCODED);
    assert_eq!(make_major64(HIGH_MAJOR_BOUNDARY), HIGH_MAJOR_ENCODED);
    assert_eq!(make_minor(HIGH_MINOR_BOUNDARY), HIGH_MINOR_ENCODED);
}

// Test: Convert subsecond durations and utimens sentinels between timestamp
//       representations.
// Expected: Precision and UTIME_NOW/UTIME_OMIT sentinels round-trip cleanly
//           with reserved fields zeroed.
#[test]
fn timestamp_conversion_preserves_duration_and_utime_intent() {
    let duration = Duration::new(SAMPLE_DURATION_SECS, MAX_SUBSEC_NANOS);
    let expected_ts = timespec(SAMPLE_DURATION_SECS as usize, MAX_SUBSEC_NANOS as usize);
    let time = Timespec::from(&duration);
    assert_eq!(time, expected_ts);
    let timestamp = StatExTimestamp::from(time);
    assert_eq!(
        timestamp,
        stat_ex_timestamp(SAMPLE_DURATION_SECS as i64, MAX_SUBSEC_NANOS)
    );
    assert_eq!(Timespec::from(timestamp), expected_ts);
    for (time, expected) in [(Timespec::now(), UTIME_NOW), (Timespec::omit(), UTIME_OMIT)] {
        let timestamp = StatExTimestamp::from(time);
        assert_eq!(timestamp, stat_ex_timestamp(0, expected as u32));
        assert_eq!(Timespec::from(timestamp), timespec(0, expected));
    }
}

// Test: Convert a populated StatEx result into the platform Stat structure.
// Expected: Device IDs, ownership, mode, and sizes are preserved without
//           truncation.
#[test]
fn stat_conversion_preserves_filesystem_metadata() {
    let mut statx = StatEx::new_zeroed();
    statx.block_size = SAMPLE_BLOCK_SIZE;
    statx.link_count = SAMPLE_LINK_COUNT;
    statx.uid = SAMPLE_UID;
    statx.gid = SAMPLE_GID;
    statx.mode = SAMPLE_FILE_MODE;
    statx.inode_id = SAMPLE_INODE;
    statx.file_size = SAMPLE_FILE_SIZE;
    statx.block_count = SAMPLE_BLOCK_COUNT;
    statx.dev_major = EXTENDED_DEV_MAJOR;
    statx.dev_minor = EXTENDED_DEV_MINOR;
    statx.rdev_major = SMALL_DEV_MAJOR;
    statx.rdev_minor = SMALL_DEV_MINOR;
    let stat = Stat::from(statx);
    assert_eq!(stat.device_nr, EXTENDED_DEV_ENCODED);
    assert_eq!(stat.device_nr_special, SMALL_DEV_ENCODED);
    assert_eq!(stat.inode_nr, SAMPLE_INODE);
    assert_eq!(stat.link_count as u32, SAMPLE_LINK_COUNT);
    assert_eq!(
        (stat.uid, stat.gid, stat.mode),
        (SAMPLE_UID, SAMPLE_GID, u32::from(SAMPLE_FILE_MODE))
    );
    assert_eq!(
        (stat.file_size, stat.block_count, stat.block_size as u32),
        (SAMPLE_FILE_SIZE, SAMPLE_BLOCK_COUNT, SAMPLE_BLOCK_SIZE)
    );
}

// Test: Convert StatEx access, write, and change timestamps into Stat.
// Expected: All three timestamps map independently to their Stat fields.
#[test]
fn stat_conversion_preserves_all_three_timestamps() {
    let mut statx = StatEx::new_zeroed();
    statx.access_time = stat_ex_timestamp(11, 12);
    statx.write_time = stat_ex_timestamp(21, 22);
    statx.change_time = stat_ex_timestamp(31, 32);
    let stat = Stat::from(statx);
    assert_eq!(stat.access_time, timespec(11, 12));
    assert_eq!(stat.write_time, timespec(21, 22));
    assert_eq!(stat.change_time, timespec(31, 32));
}

// Test: Grow and reuse a raw filename, then look up distinct invalid-UTF8
//       entries by borrowed LxStr keys.
// Expected: Reallocation preserves bytes and hash lookups distinguish raw keys.
#[test]
fn filename_storage_and_borrowed_lookup_preserve_non_unicode_bytes() {
    let mut name = LxString::with_capacity(1);
    name.reserve(8);
    name.push("dir/");
    name.reserve_exact(4);
    name.push(LxStr::from_bytes(b"bad\xff"));
    name.shrink_to_fit();
    assert_eq!(name.as_bytes(), INVALID_NAME_FF);
    let mut files = HashMap::new();
    files.insert(name.clone(), 1);
    files.insert(LxStr::from_bytes(INVALID_NAME_FE).to_owned(), 2);
    assert_eq!(files.get(LxStr::from_bytes(INVALID_NAME_FF)), Some(&1));
    assert_eq!(files.get(LxStr::from_bytes(INVALID_NAME_FE)), Some(&2));
    name.clear();
    name.push(String::from("new"));
    name.push(LxString::from("/file"));
    assert_eq!(name.as_bytes(), b"new/file");
    assert_eq!(files.get(LxStr::from_bytes(INVALID_NAME_FF)), Some(&1));
}

// Test: Collect Unicode chars into LxString and compare owned/borrowed forms.
// Expected: UTF-8 bytes, conversions, and symmetric comparisons all agree.
#[test]
fn unicode_collection_and_text_comparisons_agree_across_owned_and_borrowed_forms() {
    let name: LxString = ['a', '\u{e9}', '\u{1f642}'].into_iter().collect();
    let expected = "a\u{e9}\u{1f642}";
    assert_eq!(name.as_bytes(), expected.as_bytes());
    assert!(expected == name);
    assert!(*expected == name);
    assert!(name == *expected);
    assert!(expected == name.as_lx_str());
    assert!(*expected == *name.as_lx_str());
    let borrowed: &LxStr = name.as_ref();
    assert_eq!(LxString::from(borrowed).into_vec(), expected.as_bytes());
}

// Test: Convert timestamps before 1970 and past the signed 2038 boundary.
// Expected: 64-bit Stat retains signed seconds and nanoseconds; converting back
//           to StatExTimestamp neither clamps negatives nor narrows seconds.
#[test]
#[cfg(target_pointer_width = "64")]
fn stat_timestamps_preserve_pre_epoch_and_post_2038_values() {
    for (seconds, nanoseconds) in [
        (-1i64, MAX_SUBSEC_NANOS),
        (PRE_EPOCH_1900_SECS, 0),
        (POST_2038_SECS, 1),
        (YEAR_2100_SECS, 123_456_789),
    ] {
        let expected = stat_ex_timestamp(seconds, nanoseconds);
        let mut statx = StatEx::new_zeroed();
        statx.access_time = stat_ex_timestamp(seconds, nanoseconds);
        let stat = Stat::from(statx);
        assert_eq!(
            stat.access_time.seconds.to_ne_bytes(),
            seconds.to_ne_bytes()
        );
        assert_eq!(stat.access_time.nanoseconds as u64, u64::from(nanoseconds));
        assert_eq!(StatExTimestamp::from(stat.access_time), expected);
    }
}
