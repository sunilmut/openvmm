// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral unit tests for VMBFS negotiation, file queries, and reads.

use super::*;
use std::io::Write;
use test_with_tracing::test;
use vmbus_ring::FlatRingMem;

mod backing_tests;
mod error_tests;
mod lifecycle_tests;

struct FileWorker {
    device: VmbfsDevice,
    channel: VmbfsChannel<FlatRingMem>,
}

impl AsyncRun<()> for FileWorker {
    async fn run(&mut self, stop: &mut StopTask<'_>, _: &mut ()) -> Result<(), Cancelled> {
        let check = stop.check_handle()?;
        stop.until_stopped(self.channel.process(&mut self.device, &check))
            .await?
    }
}

fn packet(ty: protocol::MessageType, body: &[u8]) -> Vec<u8> {
    [
        protocol::MessageHeader {
            message_type: ty,
            reserved: 0,
        }
        .as_bytes(),
        body,
    ]
    .concat()
}

fn path_bytes(path: &str) -> Vec<u8> {
    path.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

async fn receive<M: RingMem + Unpin>(driver: &DefaultDriver, pipe: &mut MessagePipe<M>) -> Vec<u8> {
    let mut buffer = vec![0; protocol::MAX_MESSAGE_SIZE];
    let len = with_timeout(driver, pipe.recv(&mut buffer)).await.unwrap();
    buffer.truncate(len);
    buffer
}

async fn start(driver: &DefaultDriver) -> (TaskControl<FileWorker, ()>, MessagePipe<FlatRingMem>) {
    let (host, guest) = vmbus_channel::connected_async_channels(65536);
    let mut file = tempfile::tempfile().unwrap();
    let data: Vec<u8> = (0..protocol::MAX_READ_SIZE + 64)
        .map(|index| index as u8)
        .collect();
    file.write_all(&data).unwrap();
    let backing = single_file_backing::VmbfsSingleFileBacking::new("hello.bin", file).unwrap();
    let mut task = TaskControl::new(FileWorker {
        device: VmbfsDevice::new(Box::new(backing)),
        channel: VmbfsChannel {
            state: State::VersionRequest,
            pipe: MessagePipe::new(host).unwrap(),
            buf: vec![0; protocol::MAX_MESSAGE_SIZE],
        },
    });
    task.insert(driver, "vmbfs-behavior", ());
    assert!(task.start());
    let mut guest = MessagePipe::new(guest).unwrap();
    guest
        .try_send(&packet(
            protocol::MessageType::VERSION_REQUEST,
            &u32::MAX.to_le_bytes(),
        ))
        .unwrap();
    assert_eq!(
        receive(driver, &mut guest).await,
        vec![2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]
    );
    guest
        .try_send(&packet(
            protocol::MessageType::VERSION_REQUEST,
            protocol::VersionRequest {
                requested_version: protocol::Version::WIN10,
            }
            .as_bytes(),
        ))
        .unwrap();
    assert_eq!(
        receive(driver, &mut guest).await,
        vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    (task, guest)
}

async fn assert_file_info(
    driver: &DefaultDriver,
    guest: &mut MessagePipe<FlatRingMem>,
    path: &str,
    status: protocol::Status,
    size: u64,
) {
    guest
        .try_send(&packet(
            protocol::MessageType::GET_FILE_INFO_REQUEST,
            &path_bytes(path),
        ))
        .unwrap();
    let reply = receive(driver, guest).await;
    let (header, body) = protocol::MessageHeader::read_from_prefix(&reply).unwrap();
    assert_eq!(
        header.message_type,
        protocol::MessageType::GET_FILE_INFO_RESPONSE
    );
    assert_eq!(header.reserved, 0);
    let (info, tail) = protocol::GetFileInfoResponse::read_from_prefix(body).unwrap();
    assert!(tail.is_empty());
    assert_eq!((info.status, info.file_size), (status, size));
    assert!(!info.flags.directory() && !info.flags.rdma_capable());
}

async fn assert_file_read(
    driver: &DefaultDriver,
    guest: &mut MessagePipe<FlatRingMem>,
    path: &str,
    offset: u64,
    count: u32,
    status: protocol::Status,
) {
    let request = protocol::ReadFileRequest {
        byte_count: count,
        offset: offset.into(),
    };
    guest
        .try_send(&packet(
            protocol::MessageType::READ_FILE_REQUEST,
            &[request.as_bytes(), &path_bytes(path)].concat(),
        ))
        .unwrap();
    let reply = receive(driver, guest).await;
    let (header, body) = protocol::MessageHeader::read_from_prefix(&reply).unwrap();
    assert_eq!(
        header.message_type,
        protocol::MessageType::READ_FILE_RESPONSE
    );
    assert_eq!(header.reserved, 0);
    let (response, data) = protocol::ReadFileResponse::read_from_prefix(body).unwrap();
    assert_eq!(response.status, status);
    let expected = if status == protocol::Status::SUCCESS {
        (0..count)
            .map(|index| offset.wrapping_add(index as u64) as u8)
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    assert_eq!(data, expected);
}

// Test: Retry an unsupported version with WIN10 and query present/missing
//       file metadata over real rings.
// Expected: Present files return exact size and flags; missing files return
//       NOT_FOUND with zero size and no trailing bytes.
#[async_test]
async fn negotiated_file_info_returns_exact_wire_metadata(driver: DefaultDriver) {
    let (mut task, mut guest) = start(&driver).await;
    let file_len = (protocol::MAX_READ_SIZE + 64) as u64;
    assert_file_info(
        &driver,
        &mut guest,
        "/hello.bin",
        protocol::Status::SUCCESS,
        file_len,
    )
    .await;
    assert_file_info(
        &driver,
        &mut guest,
        "/missing",
        protocol::Status::NOT_FOUND,
        0,
    )
    .await;
    stop_with_timeout(&mut task, &driver).await;
}

// Test: Read offset data across max payload, zero-byte, exact/partial EOF, and
//       missing-file requests over real rings.
// Expected: Successful reads return exact bytes; failures return empty data
//       and do not poison subsequent reads.
#[async_test]
async fn negotiated_file_reads_handle_boundaries_and_errors(driver: DefaultDriver) {
    let (mut task, mut guest) = start(&driver).await;
    let max = protocol::MAX_READ_SIZE as u64;
    let cases = [
        ("/hello.bin", 7, 31, protocol::Status::SUCCESS),
        ("/hello.bin", 7, 0, protocol::Status::SUCCESS),
        ("/hello.bin", 64, max as u32, protocol::Status::SUCCESS),
        ("/hello.bin", max + 64, 0, protocol::Status::SUCCESS),
        ("/hello.bin", max + 63, 2, protocol::Status::END_OF_FILE),
        ("/hello.bin", max + 64, 1, protocol::Status::END_OF_FILE),
        ("/missing", 0, 1, protocol::Status::NOT_FOUND),
        ("/hello.bin", 3, 11, protocol::Status::SUCCESS),
    ];
    for (path, offset, count, status) in cases {
        assert_file_read(&driver, &mut guest, path, offset, count, status).await;
    }
    stop_with_timeout(&mut task, &driver).await;
}
