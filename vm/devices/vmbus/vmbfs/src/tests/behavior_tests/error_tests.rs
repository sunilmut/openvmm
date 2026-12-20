// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for malformed VMBFS wire messages, backing errors, and ordering.

use super::*;
use crate::backing::FileError;
use crate::backing::FileInfo;
use crate::backing::VmbfsIo;
use std::io;
use std::io::Seek;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use test_with_tracing::test;

fn channel() -> (VmbfsChannel<FlatRingMem>, MessagePipe<FlatRingMem>) {
    let (host, guest) = vmbus_channel::connected_async_channels(65536);
    (
        VmbfsChannel {
            state: State::VersionRequest,
            pipe: MessagePipe::new(host).unwrap(),
            buf: vec![0; protocol::MAX_MESSAGE_SIZE],
        },
        MessagePipe::new(guest).unwrap(),
    )
}

fn malformed_message_cases() -> Vec<(Vec<u8>, &'static str)> {
    let mut cases = Vec::new();
    for len in 0..size_of::<protocol::MessageHeader>() {
        cases.push((vec![0; len], "short"));
    }
    for (ty, required) in [
        (
            protocol::MessageType::VERSION_REQUEST,
            size_of::<protocol::VersionRequest>(),
        ),
        (
            protocol::MessageType::READ_FILE_REQUEST,
            size_of::<protocol::ReadFileRequest>(),
        ),
    ] {
        for len in 0..required {
            cases.push((packet(ty, &vec![0; len]), "short"));
        }
    }
    for ty in [0, 2, 4, 6, 7, 8, u32::MAX] {
        cases.push((packet(protocol::MessageType(ty), &[]), "type"));
    }
    for (path, expected) in [
        (vec![1], "unaligned"),
        (vec![0, 0], "nul"),
        (vec![0, 0xd8], "utf16"),
    ] {
        cases.push((
            packet(protocol::MessageType::GET_FILE_INFO_REQUEST, &path),
            expected,
        ));
    }
    cases
}

// Test: Decode truncated headers/bodies, invalid types, and malformed paths.
// Expected: Every invalid wire frame returns its specific typed DeviceError.
#[async_test]
async fn malformed_wire_messages_return_typed_errors(driver: DefaultDriver) {
    for (wire, expected) in malformed_message_cases() {
        let (mut host, mut guest) = channel();
        guest.try_send(&wire).unwrap();
        let error = with_timeout(&driver, host.read_message())
            .await
            .unwrap_err();
        let matched = match expected {
            "short" => matches!(error, DeviceError::TooShort),
            "type" => matches!(error, DeviceError::InvalidMessageType(_)),
            "unaligned" => matches!(error, DeviceError::Unaligned),
            "nul" => matches!(error, DeviceError::NullTerminatorInPath),
            "utf16" => matches!(error, DeviceError::InvalidUtf16Path),
            _ => unreachable!(),
        };
        assert!(matched, "unexpected error for {expected}: {error:?}");
    }
}

// Test: Decode a valid UTF-16LE path containing supplementary Unicode and
//       Windows backslashes.
// Expected: Supplementary Unicode survives and backslashes normalize to '/'.
#[async_test]
async fn unicode_paths_normalize_separators(driver: DefaultDriver) {
    let (mut host, mut guest) = channel();
    guest
        .try_send(&packet(
            protocol::MessageType::GET_FILE_INFO_REQUEST,
            &path_bytes("\\folder\\\u{1f642}.bin"),
        ))
        .unwrap();
    assert!(matches!(
        with_timeout(&driver, host.read_message()).await.unwrap(),
        Request::GetFileInfo(path) if path == "/folder/\u{1f642}.bin"
    ));
}

#[derive(InspectMut)]
struct FaultBacking {
    #[inspect(skip)]
    reads: Arc<AtomicUsize>,
}

impl VmbfsIo for FaultBacking {
    fn file_info(&mut self, path: &str) -> Result<FileInfo, FileError> {
        if path == "/dir" {
            Ok(FileInfo {
                directory: true,
                file_size: 0,
            })
        } else {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "file denied").into())
        }
    }

    fn read_file(&mut self, _path: &str, _offset: u64, buf: &mut [u8]) -> Result<(), FileError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        buf.fill(0x5a);
        Err(io::Error::new(io::ErrorKind::PermissionDenied, "read denied").into())
    }
}

// Test: Query directory and permission-denied metadata on FaultBacking.
// Expected: Directory flags and ERROR status map cleanly with zero file size.
#[async_test]
async fn backing_file_info_reports_directory_and_denied_status(driver: DefaultDriver) {
    let mut device = VmbfsDevice::new(Box::new(FaultBacking {
        reads: Arc::new(AtomicUsize::new(0)),
    }));
    let (mut host, mut guest) = channel();
    for (path, status, directory) in [
        ("/dir", protocol::Status::SUCCESS, true),
        ("/denied", protocol::Status::ERROR, false),
    ] {
        host.handle_get_file_info(&mut device, path).unwrap();
        let reply = receive(&driver, &mut guest).await;
        let (_, body) = protocol::MessageHeader::read_from_prefix(&reply).unwrap();
        let (info, tail) = protocol::GetFileInfoResponse::read_from_prefix(body).unwrap();
        assert!(tail.is_empty());
        assert_eq!((info.status, info.file_size), (status, 0));
        assert_eq!(
            (info.flags.directory(), info.flags.rdma_capable()),
            (directory, false)
        );
    }
}

// Test: Let a failing backing dirty its read buffer, then issue an oversized
//       read one byte past MAX_READ_SIZE.
// Expected: Failed reads emit no scratch bytes; oversized reads return
//       ReadTooLarge without calling the backing or sending a response.
#[async_test]
async fn failed_and_oversized_reads_never_leak_or_call_backing(driver: DefaultDriver) {
    let reads = Arc::new(AtomicUsize::new(0));
    let mut device = VmbfsDevice::new(Box::new(FaultBacking {
        reads: reads.clone(),
    }));
    let (mut host, mut guest) = channel();
    host.handle_read_file(&mut device, "/denied", 0, 64)
        .unwrap();
    let reply = receive(&driver, &mut guest).await;
    let (header, body) = protocol::MessageHeader::read_from_prefix(&reply).unwrap();
    assert_eq!(
        header.message_type,
        protocol::MessageType::READ_FILE_RESPONSE
    );
    let (response, data) = protocol::ReadFileResponse::read_from_prefix(body).unwrap();
    assert_eq!(response.status, protocol::Status::ERROR);
    assert!(data.is_empty());
    assert_eq!(reads.load(Ordering::Relaxed), 1);
    let oversized = protocol::MAX_READ_SIZE as u32 + 1;
    assert!(matches!(
        host.handle_read_file(&mut device, "/denied", 0, oversized),
        Err(DeviceError::ReadTooLarge)
    ));
    assert_eq!(reads.load(Ordering::Relaxed), 1);
    assert!(guest.recv(&mut [0; 32]).now_or_never().is_none());
}

async fn assert_wire_read(
    driver: &DefaultDriver,
    device: &mut VmbfsDevice,
    host: &mut VmbfsChannel<FlatRingMem>,
    guest: &mut MessagePipe<FlatRingMem>,
    offset: u64,
    expected: &[u8],
) {
    let request = protocol::ReadFileRequest {
        byte_count: expected.len() as u32,
        offset: offset.into(),
    };
    guest
        .try_send(&packet(
            protocol::MessageType::READ_FILE_REQUEST,
            &[request.as_bytes(), &path_bytes("/hello.bin")].concat(),
        ))
        .unwrap();
    let Request::ReadFile {
        byte_count,
        offset,
        path,
    } = with_timeout(driver, host.read_message()).await.unwrap()
    else {
        panic!("expected a file read request");
    };
    host.handle_read_file(device, &path, offset, byte_count)
        .unwrap();
    let reply = receive(driver, guest).await;
    let body = [
        protocol::ReadFileResponse {
            status: protocol::Status::SUCCESS,
        }
        .as_bytes(),
        expected,
    ]
    .concat();
    assert_eq!(
        reply,
        packet(protocol::MessageType::READ_FILE_RESPONSE, &body)
    );
}

// Test: Read alternating sparse-file offsets above and below 4 GiB with
//       matching low 32 bits through real message rings.
// Expected: Replies return exact bytes at each full 64-bit offset without
//       32-bit aliasing or stale cursor reuse.
#[async_test]
async fn sparse_file_wire_reads_preserve_full_width_absolute_offsets(driver: DefaultDriver) {
    let high_offset = (1u64 << 32) + 7;
    let mut file = tempfile::tempfile().unwrap();
    file.seek(io::SeekFrom::Start(7)).unwrap();
    file.write_all(b"lower123").unwrap();
    file.seek(io::SeekFrom::Start(high_offset)).unwrap();
    file.write_all(b"UPPER\0\x81\xff").unwrap();
    let backing = single_file_backing::VmbfsSingleFileBacking::new("hello.bin", file).unwrap();
    let mut device = VmbfsDevice::new(Box::new(backing));
    let (mut host, mut guest) = channel();
    for (offset, expected) in [
        (high_offset, &b"UPPER\0\x81\xff"[..]),
        (7, &b"lower123"[..]),
        (high_offset, &b"UPPER\0\x81\xff"[..]),
    ] {
        assert_wire_read(
            &driver,
            &mut device,
            &mut host,
            &mut guest,
            offset,
            expected,
        )
        .await;
    }
}

fn queue_out_of_order(guest: &mut MessagePipe<FlatRingMem>, negotiate_first: bool) {
    let version = packet(
        protocol::MessageType::VERSION_REQUEST,
        &0x0001_0000u32.to_le_bytes(),
    );
    if negotiate_first {
        guest.try_send(&version).unwrap();
        guest.try_send(&version).unwrap();
    } else {
        guest
            .try_send(&packet(
                protocol::MessageType::GET_FILE_INFO_REQUEST,
                &path_bytes("/dir"),
            ))
            .unwrap();
    }
}

// Test: Request file information before negotiation, or negotiate twice.
// Expected: Out-of-order requests return UnexpectedMessage with no file reply;
//       an accepted first negotiation still emits its exact success reply.
#[async_test]
async fn negotiation_rejects_out_of_order_requests(driver: DefaultDriver) {
    for negotiate_first in [false, true] {
        let mut device = VmbfsDevice::new(Box::new(FaultBacking {
            reads: Arc::new(AtomicUsize::new(0)),
        }));
        let (mut host, mut guest) = channel();
        queue_out_of_order(&mut guest, negotiate_first);
        let result = StopTask::run_unstoppable(async |stop| {
            let check = stop.check_handle().unwrap();
            with_timeout(&driver, host.process_inner(&mut device, &check)).await
        })
        .await;
        assert!(matches!(result, Err(DeviceError::UnexpectedMessage)));
        if negotiate_first {
            assert_eq!(
                receive(&driver, &mut guest).await,
                vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            );
        }
        assert!(guest.recv(&mut [0; 32]).now_or_never().is_none());
    }
}
