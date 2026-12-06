// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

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

fn image() -> Vec<u8> {
    let mut writer = HvsFileWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.add_uint("/value", 0xfedc_ba98_7654_3210);
    writer.finish().unwrap().into_inner()
}

// Test: Either redundant header has a corrupt signature or checksum, or both fail.
// Expected: One valid copy still exposes the original key; no valid copies return
//       the specific header error, and an invalid first object table is rejected.
#[test]
fn redundant_headers_recover_without_accepting_two_bad_copies() {
    let original = image();
    for copy in [0, 4096] {
        for field in [0, 4] {
            let mut bytes = original.clone();
            bytes[copy + field] ^= 1;
            let reader = HvsFileReader::open(Cursor::new(bytes)).unwrap();
            assert_eq!(reader.read_uint("/value").unwrap(), 0xfedc_ba98_7654_3210);
        }
    }
    let mut bytes = original.clone();
    bytes[4] ^= 1;
    bytes[4100] ^= 1;
    assert!(matches!(
        HvsFileReader::open(Cursor::new(bytes)),
        Err(ReadError::BadHeaderChecksum)
    ));
    let mut bytes = original.clone();
    bytes[0] ^= 1;
    bytes[4096] ^= 1;
    assert!(matches!(
        HvsFileReader::open(Cursor::new(bytes)),
        Err(ReadError::BadHeaderSignature(_))
    ));
    let mut bytes = original;
    bytes[8192] ^= 1;
    assert!(matches!(
        HvsFileReader::open(Cursor::new(bytes)),
        Err(ReadError::BadObjectTableSignature(_))
    ));
    assert!(matches!(
        HvsFileReader::open(Cursor::new(vec![0; 16])),
        Err(ReadError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof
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
// Expected: They identify the requested and actual types instead of interpreting
//       unrelated bytes, and signed/unsigned extremes and Unicode remain lossless.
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

// Test: Names reach their UTF-8 byte capacity and blobs cross inline/file boundaries.
// Expected: The largest encodable leaf/node names preserve their complete paths,
//       oversized names fail with InvalidInput, and alignment never leaks padding.
#[test]
fn key_name_and_blob_storage_boundaries() {
    let mut writer = HvsFileWriter::new(Cursor::new(Vec::new())).unwrap();
    let leaf = format!("/{}", "é".repeat(127));
    let nested = format!("/{}/child", "n".repeat(254));
    writer.add_uint(&leaf, 17);
    writer.add_uint(&nested, 23);
    let mut expected = Vec::new();
    for len in [0, 2047, 2048, 2049, 4097] {
        let data = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let path = format!("/blob/{len}");
        writer.add_array(&path, &data).unwrap();
        expected.push((path, data));
    }
    let mut reader = HvsFileReader::open(writer.finish().unwrap()).unwrap();
    assert_eq!(reader.read_uint(&leaf).unwrap(), 17);
    assert_eq!(reader.read_uint(&nested).unwrap(), 23);
    for (path, data) in expected {
        assert_eq!(reader.read_array(&path).unwrap(), data);
    }
    for path in [
        format!("/{}", "x".repeat(255)),
        format!("/{}/child", "x".repeat(255)),
    ] {
        let mut writer = HvsFileWriter::new(Cursor::new(Vec::new())).unwrap();
        writer.add_uint(&path, 1);
        assert!(
            matches!(writer.finish(), Err(error) if error.kind() == io::ErrorKind::InvalidInput)
        );
    }
}

// Test: A file with valid outer headers has a key entry shorter than its name.
// Expected: Public open rejects the reversed payload span rather than panicking;
//       no caller-side validation precedes the public reader's key-table parsing.
// IGNORED: Enabled reproduction panics in reader.rs on a backwards byte slice.
//       The public reader does not validate entry/name span ordering before slicing.
#[test]
#[ignore = "product bug: malformed key entry panics during public file open"]
fn malformed_key_payload_span_is_rejected() {
    let mut bytes = image();
    let table_offset = u64::from_le_bytes(bytes[8205..8213].try_into().unwrap()) as usize;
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
                    return Err(io::Error::new(kind, "injected hvs_file I/O failure"));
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

fn injected(error: io::Error) {
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), "injected hvs_file I/O failure");
}

fn injected_read<T>(result: Result<T, ReadError>) {
    match result {
        Err(ReadError::Io(error)) => injected(error),
        _ => panic!("expected the injected reader I/O error"),
    }
}

// Test: Fail initial reads/seeks and deferred file-object reads/seeks once.
// Expected: Public operations preserve the exact I/O error, stop at the failure,
//       and subsequent reads recover both the affected array and unaffected peers.
#[test]
fn reader_io_failures_do_not_poison_later_values() {
    for operation in [Operation::Seek, Operation::Read] {
        let cursor = ControlledCursor::new(image(), usize::MAX);
        let control = cursor.control.clone();
        control
            .borrow_mut()
            .arm(operation, 0, io::ErrorKind::PermissionDenied);
        injected_read(HvsFileReader::open(cursor));
        let expected = if operation == Operation::Seek {
            vec![Operation::Seek]
        } else {
            vec![Operation::Seek, Operation::Read]
        };
        assert_eq!(control.borrow().calls, expected);
        assert_eq!(control.borrow().failures, 1);
    }

    let first = vec![0x35; 2049];
    let peer = vec![0xc7; 4097];
    let mut writer = HvsFileWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.add_array("/first", &first).unwrap();
    writer.add_array("/peer", &peer).unwrap();
    writer.add_array("/inline", &[3, 1, 4]).unwrap();
    writer.add_uint("/value", 0xfedc_ba98_7654_3210);
    let original = writer.finish().unwrap().into_inner();

    for operation in [Operation::Seek, Operation::Read] {
        let cursor = ControlledCursor::new(original.clone(), usize::MAX);
        let control = cursor.control.clone();
        let mut reader = HvsFileReader::open(cursor).unwrap();
        control
            .borrow_mut()
            .arm(operation, 0, io::ErrorKind::PermissionDenied);
        injected_read(reader.read_array("/first"));
        let expected = if operation == Operation::Seek {
            vec![Operation::Seek]
        } else {
            vec![Operation::Seek, Operation::Read]
        };
        assert_eq!(control.borrow().calls, expected);
        assert_eq!(control.borrow().failures, 1);
        assert_eq!(reader.read_array("/inline").unwrap(), [3, 1, 4]);
        assert_eq!(control.borrow().calls, expected);
        assert_eq!(reader.read_uint("/value").unwrap(), 0xfedc_ba98_7654_3210);
        assert_eq!(reader.read_array("/peer").unwrap(), peer);
        assert_eq!(reader.read_array("/first").unwrap(), first);
        assert_eq!(
            reader.keys().collect::<Vec<_>>(),
            ["/first", "/inline", "/peer", "/value"]
        );
    }
}

// Test: Fail writer reservation, blob seek/data/padding, and finalization I/O.
// Expected: Each operation reports the original error without further I/O;
//       failed blobs add no key, while accepted peers and later additions survive.
#[test]
fn writer_io_failures_preserve_accepted_keys() {
    let cursor = ControlledCursor::new(Vec::new(), usize::MAX);
    let control = cursor.control.clone();
    control
        .borrow_mut()
        .arm(Operation::Seek, 0, io::ErrorKind::PermissionDenied);
    match HvsFileWriter::new(cursor) {
        Err(error) => injected(error),
        Ok(_) => panic!("expected the injected reservation error"),
    }
    assert_eq!(control.borrow().calls, [Operation::Seek]);

    let peer = vec![0xc7; 2048];
    let later = vec![0x35; 4097];
    for (operation, successes, expected) in [
        (Operation::Seek, 0, vec![Operation::Seek]),
        (Operation::Write, 0, vec![Operation::Seek, Operation::Write]),
        (
            Operation::Write,
            1,
            vec![Operation::Seek, Operation::Write, Operation::Write],
        ),
    ] {
        let cursor = ControlledCursor::new(Vec::new(), usize::MAX);
        let control = cursor.control.clone();
        let mut writer = HvsFileWriter::new(cursor).unwrap();
        writer.add_array("/peer", &peer).unwrap();
        writer.add_uint("/value", 29);
        control
            .borrow_mut()
            .arm(operation, successes, io::ErrorKind::PermissionDenied);
        injected(writer.add_array("/failed", &vec![0xaa; 2049]).unwrap_err());
        assert_eq!(control.borrow().calls, expected);
        assert_eq!(control.borrow().failures, 1);
        writer.add_array("/later", &later).unwrap();
        let mut reader = HvsFileReader::open(writer.finish().unwrap()).unwrap();
        assert!(!reader.contains_key("/failed"));
        assert_eq!(
            reader.keys().collect::<Vec<_>>(),
            ["/later", "/peer", "/value"]
        );
        assert_eq!(reader.read_uint("/value").unwrap(), 29);
        assert_eq!(reader.read_array("/peer").unwrap(), peer);
        assert_eq!(reader.read_array("/later").unwrap(), later);
    }

    for operation in [Operation::Seek, Operation::Write] {
        let cursor = ControlledCursor::new(Vec::new(), usize::MAX);
        let control = cursor.control.clone();
        let mut writer = HvsFileWriter::new(cursor).unwrap();
        writer.add_uint("/value", 29);
        control
            .borrow_mut()
            .arm(operation, 0, io::ErrorKind::PermissionDenied);
        match writer.finish() {
            Err(error) => injected(error),
            Ok(_) => panic!("expected the injected finalization error"),
        }
        let expected = if operation == Operation::Seek {
            vec![Operation::Seek]
        } else {
            vec![Operation::Seek, Operation::Write]
        };
        assert_eq!(control.borrow().calls, expected);
        assert_eq!(control.borrow().failures, 1);
    }
}

// Test: Limit successful reads/writes to seven bytes and interrupt each direction.
// Expected: Write/read retries preserve complete inline and file-object payloads,
//       with no loss, duplication, or corruption of neighboring scalar values.
#[test]
fn short_and_interrupted_io_preserves_complete_values() {
    let cursor = ControlledCursor::new(Vec::new(), 7);
    let control = cursor.control.clone();
    let mut writer = HvsFileWriter::new(cursor).unwrap();
    let large: Vec<u8> = (0..2049).map(|i| (i % 251) as u8).collect();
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
