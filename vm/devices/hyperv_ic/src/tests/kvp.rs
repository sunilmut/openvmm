// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for KVP exchange, enumeration, limits, clients, and restore.

use crate::kvp::KvpIc;
use crate::test_helpers::Guest;
use crate::test_helpers::Worker;
use crate::test_helpers::start;
use futures::FutureExt;
use hyperv_ic_protocol::MessageType;
use hyperv_ic_protocol::Status;
use hyperv_ic_protocol::kvp as proto;
use hyperv_ic_resources::kvp as r;
use mesh::rpc::RpcSend;
use pal_async::DefaultDriver;
use pal_async::async_test;
use task_control::TaskControl;
use test_with_tracing::test;
use vmbus_channel::test_helpers::stop_with_timeout;
use vmbus_channel::test_helpers::with_timeout;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::Immutable;
use zerocopy::IntoBytes;

pub(super) async fn connected(
    driver: &DefaultDriver,
    version: hyperv_ic_protocol::Version,
) -> (
    TaskControl<Worker<KvpIc>, ()>,
    Guest,
    mesh::Sender<r::KvpRpc>,
    mesh::OneshotReceiver<()>,
) {
    let (send, recv) = mesh::channel();
    let (task, mut guest) = start(driver, KvpIc::new(recv));
    let ready = send.call_failable(r::KvpConnectRpc::WaitForGuest, ());
    guest.negotiate(version).await;
    let (rpc, disconnected) = with_timeout(driver, ready).await.unwrap();
    (task, guest, rpc, disconnected)
}

fn text_bytes(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

pub(super) fn body<T: FromBytes>(bytes: &[u8], operation: proto::KvpOperation) -> T {
    let (header, _) = proto::KvpHeader::read_from_prefix(bytes).unwrap();
    assert_eq!(header.operation, operation);
    T::read_from_prefix(&bytes[align_of::<T>().max(2)..])
        .unwrap()
        .0
}

pub(super) fn packet<T: IntoBytes + Immutable>(
    operation: proto::KvpOperation,
    value: &T,
) -> Vec<u8> {
    let header = proto::KvpHeader {
        operation,
        pool: proto::KvpPool::GUEST,
    };
    let mut bytes = vec![0; align_of::<T>().max(2)];
    bytes[..2].copy_from_slice(header.as_bytes());
    bytes.extend_from_slice(value.as_bytes());
    bytes
}

fn enumerate_response(value: r::Value) -> proto::MessageEnumerate {
    let mut response = proto::MessageEnumerate::new_zeroed();
    let key: Vec<_> = "item".encode_utf16().chain([0]).collect();
    response.value.key[..key.len()].copy_from_slice(&key);
    response.value.key_size = (key.len() * 2) as u32;
    let (kind, bytes) = match value {
        r::Value::String(text) => (proto::ValueType::STRING, text_bytes(&text)),
        r::Value::U32(value) => (proto::ValueType::DWORD, value.to_le_bytes().to_vec()),
        r::Value::U64(value) => (proto::ValueType::QWORD, value.to_le_bytes().to_vec()),
    };
    response.value.value_type = kind;
    response.value.value_size = bytes.len() as u32;
    response.value.value[..bytes.len()].copy_from_slice(&bytes);
    response
}

async fn check_set_value(
    driver: &DefaultDriver,
    guest: &mut Guest,
    rpc: &mesh::Sender<r::KvpRpc>,
    pool: r::KvpPool,
    wire_pool: proto::KvpPool,
    value: r::Value,
) {
    let result = rpc.call_failable(
        r::KvpRpc::Set,
        r::SetParams {
            pool,
            key: "key \u{1f680}".into(),
            value: value.clone(),
        },
    );
    let frame = guest.receive(MessageType::KVP_EXCHANGE).await;
    let header = proto::KvpHeader::read_from_prefix(&frame.body).unwrap().0;
    assert_eq!(header.pool, wire_pool);
    let message: proto::MessageGetSet = body(&frame.body, proto::KvpOperation::SET);
    let expected_key = text_bytes("key \u{1f680}");
    assert_eq!(message.value.key_size as usize, expected_key.len());
    assert_eq!(
        &message.value.key.as_bytes()[..expected_key.len()],
        expected_key
    );
    let (kind, expected) = match value {
        r::Value::String(ref text) => (proto::ValueType::STRING, text_bytes(text)),
        r::Value::U32(value) => (proto::ValueType::DWORD, value.to_le_bytes().to_vec()),
        r::Value::U64(value) => (proto::ValueType::QWORD, value.to_le_bytes().to_vec()),
    };
    assert_eq!(message.value.value_type, kind);
    assert_eq!(message.value.value_size as usize, expected.len());
    assert_eq!(&message.value.value[..expected.len()], expected);
    assert!(
        message.value.key.as_bytes()[expected_key.len()..]
            .iter()
            .all(|&b| b == 0)
    );
    assert!(
        message.value.value[expected.len()..]
            .iter()
            .all(|&b| b == 0)
    );
    assert_eq!(frame.body.len(), size_of::<proto::KvpMessage>());
    guest.respond(&frame, Status::SUCCESS, &[]).await;
    with_timeout(driver, result).await.unwrap();
}

async fn check_delete_and_empty_set(
    driver: &DefaultDriver,
    guest: &mut Guest,
    rpc: &mesh::Sender<r::KvpRpc>,
) {
    for status in [Status::SUCCESS, Status::FAIL] {
        let result = rpc.call_failable(
            r::KvpRpc::Delete,
            r::DeleteParams {
                pool: r::KvpPool::Guest,
                key: "key \u{1f680}".into(),
            },
        );
        let frame = guest.receive(MessageType::KVP_EXCHANGE).await;
        let message: proto::MessageDelete = body(&frame.body, proto::KvpOperation::DELETE);
        let expected = text_bytes("key \u{1f680}");
        assert_eq!(message.key_size as usize, expected.len());
        assert_eq!(&message.key.as_bytes()[..expected.len()], expected);
        assert!(
            message.key.as_bytes()[expected.len()..]
                .iter()
                .all(|&b| b == 0)
        );
        guest.respond(&frame, status, &[]).await;
        assert_eq!(
            with_timeout(driver, result).await.is_ok(),
            status == Status::SUCCESS
        );
    }
    let result = rpc.call_failable(
        r::KvpRpc::Set,
        r::SetParams {
            pool: r::KvpPool::Guest,
            key: String::new(),
            value: r::Value::String(String::new()),
        },
    );
    let frame = guest.receive(MessageType::KVP_EXCHANGE).await;
    let message: proto::MessageGetSet = body(&frame.body, proto::KvpOperation::SET);
    assert_eq!((message.value.key_size, message.value.value_size), (2, 2));
    guest.respond(&frame, Status::FAIL, &[]).await;
    assert!(with_timeout(driver, result).await.is_err());
}

fn malformed_enumeration_bytes(case: usize) -> Vec<u8> {
    let mut response = enumerate_response(r::Value::U32(123));
    match case {
        0 | 1 => {}
        2 => response.value.key_size = 3,
        3 => response.value.key_size = proto::MAX_KEY_BYTES as u32 + 2,
        4 => response.value.key_size = 0,
        5 => {
            response.value.key[..2].copy_from_slice(&[0xd800, 0]);
            response.value.key_size = 4;
        }
        6 => response.value.value_size = 3,
        7 => {
            response.value.value_type = proto::ValueType::QWORD;
            response.value.value_size = 7;
        }
        8 => response.value.value_type = proto::ValueType(0xdead),
        9 => {
            response.value.value_type = proto::ValueType::STRING;
            response.value.value_size = 3;
        }
        10 => {
            response.value.value_type = proto::ValueType::STRING;
            response.value.value_size = 2;
            response.value.value[..2].copy_from_slice(&65u16.to_le_bytes());
        }
        _ => unreachable!(),
    }
    let mut bytes = packet(proto::KvpOperation::ENUMERATE, &response);
    if case < 2 {
        bytes.truncate(case * 4);
    }
    bytes
}

async fn check_string_limit_case(driver: &DefaultDriver, oversized_value: bool) {
    let (mut task, mut guest, rpc, disconnected) = connected(driver, proto::KVP_VERSION_5).await;
    let key = "k".repeat(proto::MAX_KEY_BYTES / 2 - 1);
    let value = "v".repeat(proto::MAX_VALUE_BYTES / 2 - 1);
    let result = rpc.call_failable(
        r::KvpRpc::Set,
        r::SetParams {
            pool: r::KvpPool::Guest,
            key: key.clone(),
            value: r::Value::String(value.clone()),
        },
    );
    let frame = guest.receive(MessageType::KVP_EXCHANGE).await;
    let message: proto::MessageGetSet = body(&frame.body, proto::KvpOperation::SET);
    assert_eq!(message.value.key.as_bytes(), text_bytes(&key));
    assert_eq!(message.value.value, text_bytes(&value).as_slice());
    guest.respond(&frame, Status::SUCCESS, &[]).await;
    with_timeout(driver, result).await.unwrap();
    let result = rpc.call_failable(
        r::KvpRpc::Set,
        r::SetParams {
            pool: r::KvpPool::Guest,
            key: if oversized_value { key } else { key + "x" },
            value: r::Value::String(if oversized_value { value + "x" } else { value }),
        },
    );
    assert!(with_timeout(driver, result).await.is_err());
    assert!(with_timeout(driver, disconnected).await.is_err());
    stop_with_timeout(&mut task, driver).await;
}

async fn check_negotiation_failure_case(driver: &DefaultDriver, case: usize) {
    let (send, recv) = mesh::channel();
    let (mut task, mut guest) = start(driver, KvpIc::new(recv));
    let first = send.call_failable(r::KvpConnectRpc::WaitForGuest, ());
    let second = send.call_failable(r::KvpConnectRpc::WaitForGuest, ());
    let offer = guest.receive(MessageType::VERSION_NEGOTIATION).await;
    let counts = hyperv_ic_protocol::NegotiateMessage {
        framework_version_count: 1,
        message_version_count: 1,
        reserved: 0,
    };
    let invalid = hyperv_ic_protocol::Version::new(99, 99);
    let versions = [
        if case == 0 {
            invalid
        } else {
            hyperv_ic_protocol::FRAMEWORK_VERSION_3
        },
        if case == 1 {
            invalid
        } else {
            proto::KVP_VERSION_5
        },
    ];
    let status = if case == 2 {
        Status::FAIL
    } else {
        Status::SUCCESS
    };
    guest
        .respond(
            &offer,
            status,
            &[counts.as_bytes(), versions.as_bytes()].concat(),
        )
        .await;
    assert!(with_timeout(driver, first).await.is_err());
    assert!(with_timeout(driver, second).await.is_err());
    let late = send.call_failable(r::KvpConnectRpc::WaitForGuest, ());
    assert!(with_timeout(driver, late).await.is_err());
    stop_with_timeout(&mut task, driver).await;
}

async fn check_restore_case(driver: &DefaultDriver, pending_request: bool) {
    let (send, recv) = mesh::channel();
    let (mut task, mut guest) = start(driver, KvpIc::new(recv));
    let ready = send.call_failable(r::KvpConnectRpc::WaitForGuest, ());
    guest.negotiate(proto::KVP_VERSION_5).await;
    let (old_rpc, disconnected) = with_timeout(driver, ready).await.unwrap();
    let old_result = if pending_request {
        let old_result = old_rpc.call_failable(
            r::KvpRpc::Enumerate,
            r::EnumerateParams {
                pool: r::KvpPool::Guest,
                index: 11,
            },
        );
        let old_request = guest.receive(MessageType::KVP_EXCHANGE).await;
        let old_body: proto::MessageEnumerate =
            body(&old_request.body, proto::KvpOperation::ENUMERATE);
        assert_eq!(old_body.index, 11);
        Some(old_result)
    } else {
        None
    };
    stop_with_timeout(&mut task, driver).await;
    let mut guest = crate::test_helpers::restore(driver, &mut task);
    assert!(with_timeout(driver, disconnected).await.is_err());
    if let Some(old_result) = old_result {
        assert!(with_timeout(driver, old_result).await.is_err());
    }
    assert!(task.start());
    let ready = send.call_failable(r::KvpConnectRpc::WaitForGuest, ());
    guest.negotiate(proto::KVP_VERSION_4).await;
    let (rpc, _disconnected) = with_timeout(driver, ready).await.unwrap();
    let result = rpc.call_failable(
        r::KvpRpc::Enumerate,
        r::EnumerateParams {
            pool: r::KvpPool::Guest,
            index: 0,
        },
    );
    let frame = guest.receive(MessageType::KVP_EXCHANGE).await;
    assert_eq!(frame.header.message_version, proto::KVP_VERSION_4);
    guest.respond(&frame, Status::NO_MORE_ITEMS, &[]).await;
    assert!(with_timeout(driver, result).await.unwrap().is_none());
    stop_with_timeout(&mut task, driver).await;
}

async fn check_enum_entry(
    driver: &DefaultDriver,
    guest: &mut Guest,
    rpc: &mesh::Sender<r::KvpRpc>,
    index: u32,
    value: r::Value,
) {
    let result = rpc.call_failable(
        r::KvpRpc::Enumerate,
        r::EnumerateParams {
            pool: r::KvpPool::Auto,
            index,
        },
    );
    let frame = guest.receive(MessageType::KVP_EXCHANGE).await;
    let request: proto::MessageEnumerate = body(&frame.body, proto::KvpOperation::ENUMERATE);
    assert_eq!(request.index, index);
    let response = enumerate_response(value.clone());
    guest
        .respond(
            &frame,
            Status::SUCCESS,
            &packet(proto::KvpOperation::ENUMERATE, &response),
        )
        .await;
    let actual = with_timeout(driver, result).await.unwrap().unwrap();
    assert_eq!((actual.key.as_str(), actual.value), ("item", value));
}

// Test: Set values in each public KVP pool and delete a Unicode key.
// Expected: UTF-16 strings, widths, pools, and statuses match wire contracts.
#[async_test]
async fn set_and_delete_preserve_values_pools_and_status(driver: DefaultDriver) {
    let (mut task, mut guest, rpc, _disconnected) = connected(&driver, proto::KVP_VERSION_5).await;
    for (pool, wire_pool) in [
        (r::KvpPool::External, proto::KvpPool::EXTERNAL),
        (r::KvpPool::Guest, proto::KvpPool::GUEST),
        (r::KvpPool::Auto, proto::KvpPool::AUTO),
        (r::KvpPool::AutoExternal, proto::KvpPool::AUTO_EXTERNAL),
    ] {
        for value in [
            r::Value::String("text \u{1f642}".into()),
            r::Value::U32(0x12345678),
            r::Value::U64(0xfedcba9876543210),
        ] {
            check_set_value(&driver, &mut guest, &rpc, pool, wire_pool, value).await;
        }
    }
    check_delete_and_empty_set(&driver, &mut guest, &rpc).await;
    stop_with_timeout(&mut task, &driver).await;
}

// Test: Enumerate string/integer entries, exhaustion, and a guest error.
// Expected: Values survive, NO_MORE_ITEMS yields None, and FAIL yields Err.
#[async_test]
async fn enumeration_preserves_types_and_distinguishes_exhaustion(driver: DefaultDriver) {
    let (mut task, mut guest, rpc, _disconnected) = connected(&driver, proto::KVP_VERSION_5).await;
    let values = [
        r::Value::U32(0x78563412),
        r::Value::U64(0xfedcba9876543210),
        r::Value::String("guest \u{1f642}".into()),
        r::Value::String(String::new()),
    ];
    for (index, value) in values.into_iter().enumerate() {
        check_enum_entry(&driver, &mut guest, &rpc, index as u32, value).await;
    }
    for status in [Status::NO_MORE_ITEMS, Status::FAIL] {
        let params = r::EnumerateParams {
            pool: r::KvpPool::Guest,
            index: u32::MAX,
        };
        let result = rpc.call_failable(r::KvpRpc::Enumerate, params);
        let frame = guest.receive(MessageType::KVP_EXCHANGE).await;
        guest.respond(&frame, status, &[]).await;
        let outcome = with_timeout(&driver, result).await;
        if status == Status::NO_MORE_ITEMS {
            assert!(outcome.unwrap().is_none());
        } else {
            assert!(outcome.is_err());
        }
    }
    stop_with_timeout(&mut task, &driver).await;
}

// Test: Return malformed enumeration bodies, lengths, types, and UTF-16 data.
// Expected: Callers and disconnect observers fail without panicking.
#[async_test]
async fn malformed_enumeration_is_reported_to_callers(driver: DefaultDriver) {
    for case in 0..11 {
        let (mut task, mut guest, rpc, disconnected) =
            connected(&driver, proto::KVP_VERSION_5).await;
        let params = r::EnumerateParams {
            pool: r::KvpPool::Guest,
            index: 0,
        };
        let result = rpc.call_failable(r::KvpRpc::Enumerate, params);
        let frame = guest.receive(MessageType::KVP_EXCHANGE).await;
        let bytes = malformed_enumeration_bytes(case);
        guest.respond(&frame, Status::SUCCESS, &bytes).await;
        assert!(with_timeout(&driver, result).await.is_err(), "case {case}");
        assert!(with_timeout(&driver, disconnected).await.is_err());
        stop_with_timeout(&mut task, &driver).await;
    }
}

// Test: Submit max-length keys/values, then an oversized key or value.
// Expected: Boundary strings succeed; oversized requests fail locally.
#[async_test]
async fn string_limits_reject_truncation(driver: DefaultDriver) {
    for oversized_value in [false, true] {
        check_string_limit_case(&driver, oversized_value).await;
    }
}

// Test: Register clients before and after negotiation, dropping one observer.
// Expected: Live callers get usable RPC handles; dropped observer is safe.
#[async_test]
async fn multiple_clients_connect_before_and_after_negotiation(driver: DefaultDriver) {
    let (send, recv) = mesh::channel();
    let (mut task, mut guest) = start(&driver, KvpIc::new(recv));
    let first = send.call_failable(r::KvpConnectRpc::WaitForGuest, ());
    let second = send.call_failable(r::KvpConnectRpc::WaitForGuest, ());
    guest.negotiate(proto::KVP_VERSION_5).await;
    let (_, first_closed) = with_timeout(&driver, first).await.unwrap();
    let (second_rpc, mut second_closed) = with_timeout(&driver, second).await.unwrap();
    drop(first_closed);
    let late = send.call_failable(r::KvpConnectRpc::WaitForGuest, ());
    let (rpc, _closed) = with_timeout(&driver, late).await.unwrap();
    let params = r::EnumerateParams {
        pool: r::KvpPool::Guest,
        index: 0,
    };
    let res = rpc.call_failable(r::KvpRpc::Enumerate, params);
    let req = guest.receive(MessageType::KVP_EXCHANGE).await;
    guest.respond(&req, Status::NO_MORE_ITEMS, &[]).await;
    assert!(with_timeout(&driver, res).await.unwrap().is_none());
    check_enum_entry(
        &driver,
        &mut guest,
        &second_rpc,
        9,
        r::Value::U64(0xfedcba9876543210),
    )
    .await;
    stop_with_timeout(&mut task, &driver).await;
    assert!((&mut second_closed).now_or_never().is_none());
}

// Test: Reject negotiation with unsupported version or guest failure status.
// Expected: Both queued and later connection requests fail promptly.
#[async_test]
async fn negotiation_failure_reaches_queued_and_later_clients(driver: DefaultDriver) {
    for case in 0..3 {
        check_negotiation_failure_case(&driver, case).await;
    }
}

// Test: Save and restore KVP both idle and awaiting an enumeration response.
// Expected: Old callers disconnect, guest renegotiates, new client works.
#[async_test]
async fn restore_requires_fresh_negotiation_and_new_clients(driver: DefaultDriver) {
    for pending_request in [false, true] {
        check_restore_case(&driver, pending_request).await;
    }
}

async fn receive_enum_request(
    guest: &mut Guest,
    expected_index: u32,
) -> crate::test_helpers::Frame {
    let frame = guest.receive(MessageType::KVP_EXCHANGE).await;
    let req: proto::MessageEnumerate = body(&frame.body, proto::KvpOperation::ENUMERATE);
    assert_eq!(req.index, expected_index);
    frame
}

fn guest_enum(index: u32) -> r::EnumerateParams {
    r::EnumerateParams {
        pool: r::KvpPool::Guest,
        index,
    }
}

async fn respond_enum_u64(guest: &mut Guest, frame: &crate::test_helpers::Frame, val: u64) {
    let response = enumerate_response(r::Value::U64(val));
    let bytes = packet(proto::KvpOperation::ENUMERATE, &response);
    guest.respond(frame, Status::SUCCESS, &bytes).await;
}

// Test: Abandon an accepted KVP request, queue a peer, and stop/restart.
// Expected: Stale reply cannot complete the peer; peer gets its full value.
#[async_test]
async fn abandoned_request_and_worker_stop_preserve_peer_correlation(driver: DefaultDriver) {
    let (mut task, mut guest, rpc, mut disconnected) =
        connected(&driver, proto::KVP_VERSION_5).await;
    let abandoned = rpc.call_failable(r::KvpRpc::Enumerate, guest_enum(7));
    let first = receive_enum_request(&mut guest, 7).await;
    drop(abandoned);
    let mut peer = rpc.call_failable(r::KvpRpc::Enumerate, guest_enum(8));
    stop_with_timeout(&mut task, &driver).await;
    assert!((&mut peer).now_or_never().is_none());
    guest.respond(&first, Status::NO_MORE_ITEMS, &[]).await;
    assert!(task.start());
    let second = receive_enum_request(&mut guest, 8).await;
    assert_eq!(
        second.header.transaction_id,
        first.header.transaction_id.wrapping_add(1)
    );
    stop_with_timeout(&mut task, &driver).await;
    assert!((&mut peer).now_or_never().is_none());
    guest.respond(&first, Status::NO_MORE_ITEMS, &[]).await;
    respond_enum_u64(&mut guest, &second, 0xfedcba9876543210).await;
    assert!(task.start());
    let actual = with_timeout(&driver, peer).await.unwrap().unwrap();
    assert_eq!(
        (actual.key.as_str(), actual.value),
        ("item", r::Value::U64(0xfedcba9876543210))
    );
    stop_with_timeout(&mut task, &driver).await;
    assert!((&mut disconnected).now_or_never().is_none());
}

// IGNORED: A response with matching transaction ID but wrong message type
//       currently completes KVP enumeration as if it were a KVP response.
// Test: Send a time-sync response before the real KVP enumeration response.
// Expected: Caller gets the KVP entry, not false end-of-enumeration.
#[async_test]
#[ignore = "product bug: KVP accepts a response with the wrong message type"]
async fn unrelated_message_type_cannot_complete_kvp_enumeration(driver: DefaultDriver) {
    let (mut task, mut guest, rpc, _disconnected) = connected(&driver, proto::KVP_VERSION_5).await;
    let params = r::EnumerateParams {
        pool: r::KvpPool::Guest,
        index: 0,
    };
    let result = rpc.call_failable(r::KvpRpc::Enumerate, params);
    let frame = guest.receive(MessageType::KVP_EXCHANGE).await;
    let wrong = crate::test_helpers::Frame {
        header: hyperv_ic_protocol::Header {
            message_type: MessageType::TIME_SYNC,
            ..frame.header
        },
        body: Vec::new(),
    };
    guest.respond(&wrong, Status::NO_MORE_ITEMS, &[]).await;
    let response = enumerate_response(r::Value::U32(0x12345678));
    let bytes = packet(proto::KvpOperation::ENUMERATE, &response);
    guest.respond(&frame, Status::SUCCESS, &bytes).await;
    let actual = with_timeout(&driver, result).await.unwrap();
    stop_with_timeout(&mut task, &driver).await;
    let actual = actual.expect("unrelated response falsely ended KVP enumeration");
    assert_eq!(
        (actual.key.as_str(), actual.value),
        ("item", r::Value::U32(0x12345678))
    );
}
