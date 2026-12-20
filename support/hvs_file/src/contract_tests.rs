// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::defs::DEFAULT_DATA_ALIGNMENT;
use crate::defs::FILE_OBJECT_THRESHOLD;
use crate::reader::HvsFileReader;
use crate::reader::ReadError;
use crate::reader::ValueType;
use crate::writer::HvsFileWriter;
use std::cell::RefCell;
use std::io;
use std::io::Cursor;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use std::rc::Rc;
use test_with_tracing::test;

const HEADER_COPY_STRIDE: usize = DEFAULT_DATA_ALIGNMENT as usize;
const FIRST_OBJECT_TABLE_OFFSET: usize = 2 * HEADER_COPY_STRIDE;
const HEADER_SIG_OFFSET: usize = 0;
const HEADER_CHECKSUM_OFFSET: usize = 4;
const TRUNCATED_IMAGE_LEN: usize = 16;
const SAMPLE_UINT: u64 = 0xfedc_ba98_7654_3210;
const MAX_KEY_NAME_BYTES: usize = 254;
const OVERSIZED_KEY_NAME_BYTES: usize = 255;
const FILE_OBJECT_MIN: usize = FILE_OBJECT_THRESHOLD as usize;
const BLOB_BOUNDARY_SIZES: [usize; 5] = [
    0,
    FILE_OBJECT_MIN - 1,
    FILE_OBJECT_MIN,
    FILE_OBJECT_MIN + 1,
    HEADER_COPY_STRIDE + 1,
];
const SHORT_IO_CHUNK: usize = 7;
const INJECTED_IO_MESSAGE: &str = "injected hvs_file I/O failure";

fn image() -> Vec<u8> {
    let mut writer = HvsFileWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.add_uint("/value", SAMPLE_UINT);
    writer.finish().unwrap().into_inner()
}

fn build_file_object_image(first: &[u8], peer: &[u8], inline: &[u8], value: u64) -> Vec<u8> {
    let mut writer = HvsFileWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.add_array("/first", first).unwrap();
    writer.add_array("/peer", peer).unwrap();
    writer.add_array("/inline", inline).unwrap();
    writer.add_uint("/value", value);
    writer.finish().unwrap().into_inner()
}

fn expected_prefix_calls(operation: Operation) -> Vec<Operation> {
    if operation == Operation::Seek {
        vec![Operation::Seek]
    } else {
        vec![Operation::Seek, operation]
    }
}

// Test: Corrupt signature or checksum in either redundant header copy.
// Expected: The remaining valid header copy still opens and exposes the key.
#[test]
fn single_corrupt_redundant_header_recovers_value() {
    let original = image();
    for copy in [0, HEADER_COPY_STRIDE] {
        for field in [HEADER_SIG_OFFSET, HEADER_CHECKSUM_OFFSET] {
            let mut bytes = original.clone();
            bytes[copy + field] ^= 1;
            let reader = HvsFileReader::open(Cursor::new(bytes)).unwrap();
            assert_eq!(reader.read_uint("/value").unwrap(), SAMPLE_UINT);
        }
    }
}

// Test: Corrupt both redundant headers, corrupt the first object table, and
//       open a truncated buffer.
// Expected: Open returns BadHeaderChecksum, BadHeaderSignature,
//       BadObjectTableSignature, and UnexpectedEof respectively.
#[test]
fn corrupt_headers_object_table_and_truncation_return_typed_errors() {
    let original = image();
    let mut bad_crc = original.clone();
    bad_crc[HEADER_CHECKSUM_OFFSET] ^= 1;
    bad_crc[HEADER_COPY_STRIDE + HEADER_CHECKSUM_OFFSET] ^= 1;
    assert!(matches!(
        HvsFileReader::open(Cursor::new(bad_crc)),
        Err(ReadError::BadHeaderChecksum)
    ));

    let mut bad_sig = original.clone();
    bad_sig[HEADER_SIG_OFFSET] ^= 1;
    bad_sig[HEADER_COPY_STRIDE + HEADER_SIG_OFFSET] ^= 1;
    assert!(matches!(
        HvsFileReader::open(Cursor::new(bad_sig)),
        Err(ReadError::BadHeaderSignature(_))
    ));

    let mut bad_table = original;
    bad_table[FIRST_OBJECT_TABLE_OFFSET] ^= 1;
    assert!(matches!(
        HvsFileReader::open(Cursor::new(bad_table)),
        Err(ReadError::BadObjectTableSignature(_))
    ));
    assert!(matches!(
        HvsFileReader::open(Cursor::new(vec![0; TRUNCATED_IMAGE_LEN])),
        Err(ReadError::Io(err)) if err.kind() == io::ErrorKind::UnexpectedEof
    ));
}

fn wrong_type<T>(result: Result<T, ReadError>, expected: &str, actual: ValueType) {
    match result {
        Err(ReadError::WrongKeyType {
            expected: e,
            actual: a,
        }) => {
            assert_eq!(e, expected);
            assert_eq!(a, actual);
        }
        _ => panic!("expected wrong key type"),
    }
}

fn missing<T>(result: Result<T, ReadError>) {
    assert!(matches!(result, Err(ReadError::KeyNotFound(path)) if path == "/missing"));
}

// Test: All typed readers encounter another type and an absent path.
// Expected: They report requested vs actual types instead of reinterpreting
//       bytes, and signed/unsigned extremes and Unicode survive losslessly.
#[test]
fn typed_reads_do_not_reinterpret_other_values() {
    let mut writer = HvsFileWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.add_int("/int", i64::MIN);
    writer.add_uint("/uint", u64::MAX);
    writer.add_string("/string", "guest β 🚀\0suffix");
    writer.add_bool("/bool", true);
    writer.add_array("/array", &[0xff, 0, 7]).unwrap();
    let mut reader = HvsFileReader::open(writer.finish().unwrap()).unwrap();
    assert_eq!(reader.read_int("/int").unwrap(), i64::MIN);
    assert_eq!(reader.read_uint("/uint").unwrap(), u64::MAX);
    assert_eq!(reader.read_string("/string").unwrap(), "guest β 🚀\0suffix");
    assert_eq!(reader.value_type("/array"), Some(ValueType::Array));
    assert_eq!(reader.value_type("/missing"), None);
    wrong_type(reader.read_int("/uint"), "Int", ValueType::UInt);
    wrong_type(reader.read_uint("/int"), "UInt", ValueType::Int);
    wrong_type(reader.read_string("/bool"), "String", ValueType::Bool);
    wrong_type(reader.read_bool("/string"), "Bool", ValueType::String);
    wrong_type(reader.read_array("/int"), "Array", ValueType::Int);
    missing(reader.read_int("/missing"));
    missing(reader.read_uint("/missing"));
    missing(reader.read_string("/missing"));
    missing(reader.read_bool("/missing"));
    missing(reader.read_array("/missing"));
    assert_eq!(
        reader.keys().collect::<Vec<_>>(),
        ["/array", "/bool", "/int", "/string", "/uint"]
    );
}

// Test: Store maximum UTF-8 leaf and nested key names and reject oversized
//       names at both positions.
// Expected: 254-byte UTF-8 names round-trip intact and 255-byte names fail
//       with InvalidInput.
#[test]
fn key_name_utf8_boundaries_and_oversized_rejection() {
    let mut writer = HvsFileWriter::new(Cursor::new(Vec::new())).unwrap();
    let leaf = format!("/{}", "é".repeat(MAX_KEY_NAME_BYTES / 2));
    let nested = format!("/{}/child", "n".repeat(MAX_KEY_NAME_BYTES));
    writer.add_uint(&leaf, 17);
    writer.add_uint(&nested, 23);
    let reader = HvsFileReader::open(writer.finish().unwrap()).unwrap();
    assert_eq!(reader.read_uint(&leaf).unwrap(), 17);
    assert_eq!(reader.read_uint(&nested).unwrap(), 23);

    for path in [
        format!("/{}", "x".repeat(OVERSIZED_KEY_NAME_BYTES)),
        format!("/{}/child", "x".repeat(OVERSIZED_KEY_NAME_BYTES)),
    ] {
        let mut w = HvsFileWriter::new(Cursor::new(Vec::new())).unwrap();
        w.add_uint(&path, 1);
        assert!(matches!(w.finish(), Err(e) if e.kind() == io::ErrorKind::InvalidInput));
    }
}

// Test: Store byte arrays across empty, inline, threshold, and multi-page
//       file-object sizes.
// Expected: Every array round-trips with exact length and bytes without
//       leaking alignment padding.
#[test]
fn blob_storage_inline_and_file_object_boundaries() {
    let mut writer = HvsFileWriter::new(Cursor::new(Vec::new())).unwrap();
    let expected: Vec<_> = BLOB_BOUNDARY_SIZES
        .into_iter()
        .map(|len| {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let path = format!("/blob/{len}");
            writer.add_array(&path, &data).unwrap();
            (path, data)
        })
        .collect();
    let mut reader = HvsFileReader::open(writer.finish().unwrap()).unwrap();
    for (path, data) in expected {
        assert_eq!(reader.read_array(&path).unwrap(), data);
    }
}

// Test: A file with valid outer headers has a key entry shorter than its name.
// Expected: Public open rejects the reversed payload span rather than
//       panicking during key-table parsing.
// IGNORED: Enabled reproduction panics in reader.rs on a backwards byte slice;
//       the public reader does not validate span ordering before slicing.
#[test]
#[ignore = "product bug: malformed key entry panics during public file open"]
fn malformed_key_payload_span_is_rejected() {
    let mut bytes = image();
    let table_offset = u64::from_le_bytes(
        bytes[FIRST_OBJECT_TABLE_OFFSET + 13..FIRST_OBJECT_TABLE_OFFSET + 21]
            .try_into()
            .unwrap(),
    ) as usize;
    let entry_offset = table_offset + 10;
    bytes[entry_offset + 2..entry_offset + 6].copy_from_slice(&21u32.to_le_bytes());
    assert!(HvsFileReader::open(Cursor::new(bytes)).is_err());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Operation {
    Read,
    Write,
    Seek,
}

#[derive(Default)]
struct IoControl {
    failure: Option<(Operation, usize, io::ErrorKind)>,
    calls: Vec<Operation>,
    failures: usize,
}

impl IoControl {
    fn arm(&mut self, operation: Operation, successes: usize, kind: io::ErrorKind) {
        self.failure = Some((operation, successes, kind));
        self.calls.clear();
        self.failures = 0;
    }

    fn attempt(&mut self, operation: Operation) -> io::Result<()> {
        self.calls.push(operation);
        if let Some((target, remaining, kind)) = &mut self.failure {
            if *target == operation {
                if *remaining == 0 {
                    let kind = *kind;
                    self.failure = None;
                    self.failures += 1;
                    return Err(io::Error::new(kind, INJECTED_IO_MESSAGE));
                }
                *remaining -= 1;
            }
        }
        Ok(())
    }
}

struct ControlledCursor {
    cursor: Cursor<Vec<u8>>,
    control: Rc<RefCell<IoControl>>,
    chunk: usize,
}

impl ControlledCursor {
    fn new(bytes: Vec<u8>, chunk: usize) -> Self {
        Self {
            cursor: Cursor::new(bytes),
            control: Rc::new(RefCell::new(IoControl::default())),
            chunk,
        }
    }
}

impl Read for ControlledCursor {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.control.borrow_mut().attempt(Operation::Read)?;
        let len = buf.len().min(self.chunk);
        self.cursor.read(&mut buf[..len])
    }
}

impl Write for ControlledCursor {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.control.borrow_mut().attempt(Operation::Write)?;
        self.cursor.write(&buf[..buf.len().min(self.chunk)])
    }

    fn flush(&mut self) -> io::Result<()> {
        self.cursor.flush()
    }
}

impl Seek for ControlledCursor {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.control.borrow_mut().attempt(Operation::Seek)?;
        self.cursor.seek(pos)
    }
}

fn assert_injected_error(error: io::Error) {
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), INJECTED_IO_MESSAGE);
}

fn assert_injected_read<T>(result: Result<T, ReadError>) {
    match result {
        Err(ReadError::Io(error)) => assert_injected_error(error),
        _ => panic!("expected the injected reader I/O error"),
    }
}

// Test: Fail the initial seek or read when opening an HvsFileReader.
// Expected: Open returns the exact injected I/O error and performs no extra
//       operations after the failure.
#[test]
fn reader_open_propagates_seek_and_read_errors() {
    for operation in [Operation::Seek, Operation::Read] {
        let cursor = ControlledCursor::new(image(), usize::MAX);
        let control = cursor.control.clone();
        control
            .borrow_mut()
            .arm(operation, 0, io::ErrorKind::PermissionDenied);
        assert_injected_read(HvsFileReader::open(cursor));
        assert_eq!(control.borrow().calls, expected_prefix_calls(operation));
        assert_eq!(control.borrow().failures, 1);
    }
}

// Test: Fail the seek or read of a deferred file-object array once, then read
//       inline keys, peers, and retry the failed array.
// Expected: The failure propagates cleanly without poisoning later reads or
//       causing extra I/O on inline keys.
#[test]
fn reader_file_object_errors_do_not_poison_later_values() {
    let first = vec![0x35; FILE_OBJECT_MIN + 1];
    let peer = vec![0xc7; HEADER_COPY_STRIDE + 1];
    let inline = [3, 1, 4];
    let original = build_file_object_image(&first, &peer, &inline, SAMPLE_UINT);

    for operation in [Operation::Seek, Operation::Read] {
        let cursor = ControlledCursor::new(original.clone(), usize::MAX);
        let control = cursor.control.clone();
        let mut reader = HvsFileReader::open(cursor).unwrap();
        control
            .borrow_mut()
            .arm(operation, 0, io::ErrorKind::PermissionDenied);
        assert_injected_read(reader.read_array("/first"));
        let expected = expected_prefix_calls(operation);
        assert_eq!(control.borrow().calls, expected);
        assert_eq!(control.borrow().failures, 1);
        assert_eq!(reader.read_array("/inline").unwrap(), inline);
        assert_eq!(control.borrow().calls, expected);
        assert_eq!(reader.read_uint("/value").unwrap(), SAMPLE_UINT);
        assert_eq!(reader.read_array("/peer").unwrap(), peer);
        assert_eq!(reader.read_array("/first").unwrap(), first);
        assert_eq!(
            reader.keys().collect::<Vec<_>>(),
            ["/first", "/inline", "/peer", "/value"]
        );
    }
}

// Test: Fail the initial seek during HvsFileWriter::new header reservation.
// Expected: Construction returns the injected error after that single seek.
#[test]
fn writer_new_propagates_reservation_seek_error() {
    let cursor = ControlledCursor::new(Vec::new(), usize::MAX);
    let control = cursor.control.clone();
    control
        .borrow_mut()
        .arm(Operation::Seek, 0, io::ErrorKind::PermissionDenied);
    match HvsFileWriter::new(cursor) {
        Err(error) => assert_injected_error(error),
        Ok(_) => panic!("expected the injected reservation error"),
    }
    assert_eq!(control.borrow().calls, [Operation::Seek]);
}

const BLOB_FAILURE_CASES: &[(Operation, usize, &[Operation])] = &[
    (Operation::Seek, 0, &[Operation::Seek]),
    (Operation::Write, 0, &[Operation::Seek, Operation::Write]),
    (
        Operation::Write,
        1,
        &[Operation::Seek, Operation::Write, Operation::Write],
    ),
];

// Test: Fail file-object blob seek, payload write, or alignment padding write.
// Expected: Each failure reports the original error, omits the failed key,
//       and preserves previously accepted peers and subsequent additions.
#[test]
fn writer_blob_io_failures_preserve_accepted_keys() {
    let peer = vec![0xc7; FILE_OBJECT_MIN];
    let later = vec![0x35; HEADER_COPY_STRIDE + 1];
    let failed = vec![0xaa; FILE_OBJECT_MIN + 1];
    for &(op, ok_count, expected) in BLOB_FAILURE_CASES {
        let cursor = ControlledCursor::new(Vec::new(), usize::MAX);
        let control = cursor.control.clone();
        let mut writer = HvsFileWriter::new(cursor).unwrap();
        writer.add_array("/peer", &peer).unwrap();
        writer.add_uint("/value", 29);
        control
            .borrow_mut()
            .arm(op, ok_count, io::ErrorKind::PermissionDenied);
        assert_injected_error(writer.add_array("/failed", &failed).unwrap_err());
        assert_eq!(control.borrow().calls, expected);
        writer.add_array("/later", &later).unwrap();
        let mut reader = HvsFileReader::open(writer.finish().unwrap()).unwrap();
        assert!(!reader.contains_key("/failed"));
        assert_eq!(reader.read_uint("/value").unwrap(), 29);
        assert_eq!(reader.read_array("/peer").unwrap(), peer);
        assert_eq!(reader.read_array("/later").unwrap(), later);
    }
}

// Test: Fail seek or write during HvsFileWriter::finish.
// Expected: Finish propagates the exact injected error and stops further I/O.
#[test]
fn writer_finish_propagates_seek_and_write_errors() {
    for operation in [Operation::Seek, Operation::Write] {
        let cursor = ControlledCursor::new(Vec::new(), usize::MAX);
        let control = cursor.control.clone();
        let mut writer = HvsFileWriter::new(cursor).unwrap();
        writer.add_uint("/value", 29);
        control
            .borrow_mut()
            .arm(operation, 0, io::ErrorKind::PermissionDenied);
        match writer.finish() {
            Err(error) => assert_injected_error(error),
            Ok(_) => panic!("expected the injected finalization error"),
        }
        assert_eq!(control.borrow().calls, expected_prefix_calls(operation));
        assert_eq!(control.borrow().failures, 1);
    }
}

// Test: Limit reads/writes to 7-byte chunks and interrupt each direction once.
// Expected: Retries preserve complete inline and file-object payloads without
//       corrupting neighboring scalar values.
#[test]
fn short_and_interrupted_io_preserves_complete_values() {
    let cursor = ControlledCursor::new(Vec::new(), SHORT_IO_CHUNK);
    let control = cursor.control.clone();
    let mut writer = HvsFileWriter::new(cursor).unwrap();
    let large: Vec<u8> = (0..FILE_OBJECT_MIN + 1).map(|i| (i % 251) as u8).collect();
    let inline: Vec<u8> = (0..127).rev().collect();
    control
        .borrow_mut()
        .arm(Operation::Write, 0, io::ErrorKind::Interrupted);
    writer.add_array("/large", &large).unwrap();
    assert_eq!(control.borrow().failures, 1);
    writer.add_array("/inline", &inline).unwrap();
    writer.add_string("/string", "short β 🚀");
    writer.add_uint("/value", u64::MAX);
    let cursor = writer.finish().unwrap();
    control
        .borrow_mut()
        .arm(Operation::Read, 0, io::ErrorKind::Interrupted);
    let mut reader = HvsFileReader::open(cursor).unwrap();
    assert_eq!(control.borrow().failures, 1);
    assert_eq!(reader.read_uint("/value").unwrap(), u64::MAX);
    assert_eq!(reader.read_string("/string").unwrap(), "short β 🚀");
    assert_eq!(reader.read_array("/inline").unwrap(), inline);
    assert_eq!(reader.read_array("/large").unwrap(), large);
    assert_eq!(
        reader.keys().collect::<Vec<_>>(),
        ["/inline", "/large", "/string", "/value"]
    );
}
