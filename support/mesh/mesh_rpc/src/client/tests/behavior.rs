// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for RPC client retry, connection reuse, and wire responses.

use super::super::ClientBuilder;
use super::super::ExistingConnection;
use super::*;
use crate::message::MESSAGE_TYPE_RESPONSE;
use crate::message::Request;
use crate::message::Response;
use crate::message::read_message;
use crate::message::write_message;
use futures::AsyncReadExt;
use pal_async::task::Spawn;
use test_with_tracing::test;

async fn check_wire_response_case(
    driver: &DefaultDriver,
    message_type: u8,
    payload: Vec<u8>,
    expected_error: Option<Code>,
) {
    let (client_socket, peer_socket) = unix_socket::UnixStream::pair().unwrap();
    let client = Client::new(
        driver,
        ExistingConnection::new(PolledSocket::new(driver, client_socket).unwrap()),
    );
    let mut peer_socket = PolledSocket::new(driver, peer_socket).unwrap();
    let peer = driver.spawn("raw-rpc-peer", async move {
        let frame = read_message(&mut peer_socket).await.unwrap().unwrap();
        let request: Request = mesh::payload::decode(&frame.payload.unwrap()).unwrap();
        assert_eq!(request.service, "service");
        assert_eq!(request.method, "method");
        assert_eq!(request.payload, [1, 2, 3]);
        write_message(
            &mut peer_socket,
            frame.stream_id.wrapping_add(2),
            MESSAGE_TYPE_RESPONSE,
            &[],
        )
        .await
        .unwrap();
        write_message(&mut peer_socket, frame.stream_id, message_type, &payload)
            .await
            .unwrap();
    });
    let result = client
        .call()
        .start_raw("service", "method", vec![1, 2, 3])
        .await;
    if let Some(expected) = expected_error {
        assert_eq!(result.unwrap_err().code, expected as i32);
    } else {
        assert_eq!(result.unwrap(), b"answer");
    }
    client.shutdown().await;
    peer.await;
}

// Test: Retry failed connections while wait_ready is set until deadline.
// Expected: Wait-ready calls report DeadlineExceeded instead of Unavailable.
#[async_test]
async fn wait_ready_retries_until_its_deadline(driver: DefaultDriver) {
    let client = ClientBuilder::new()
        .retry_timeout(Duration::from_millis(1))
        .build(&driver, FailDial);
    let error = client
        .call()
        .wait_ready(true)
        .timeout(Some(Duration::from_millis(20)))
        .start_raw("service", "method", vec![])
        .await
        .unwrap_err();
    assert_eq!(error.code, Code::DeadlineExceeded as i32);
    client.shutdown().await;
}

// Test: Dial an existing connection twice and read from the first stream.
// Expected: First dial yields the stream; second returns AddrNotAvailable.
#[async_test]
async fn existing_connection_can_only_be_consumed_once() {
    let mut dial = ExistingConnection::new(futures::io::Cursor::new(vec![7]));
    let mut stream = dial.dial().await.unwrap();
    let mut bytes = [0];
    stream.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, [7]);
    assert_eq!(
        dial.dial().await.unwrap_err().kind(),
        std::io::ErrorKind::AddrNotAvailable
    );
}

// Test: Receive malformed, wrong-type, error, oversized, and valid replies.
// Expected: Status codes classify each failure and ignore stray stream IDs.
#[async_test]
async fn wire_responses_preserve_error_classification_and_stream_routing(driver: DefaultDriver) {
    let denied = mesh::payload::encode(Response::Status(crate::service::Status {
        code: Code::PermissionDenied as i32,
        message: "denied".into(),
        details: vec![],
    }));
    let ok_payload = mesh::payload::encode(Response::Payload(b"answer".to_vec()));
    let cases = [
        (MESSAGE_TYPE_RESPONSE, vec![0xff], Some(Code::Unknown)),
        (0xff, vec![], Some(Code::Internal)),
        (MESSAGE_TYPE_RESPONSE, denied, Some(Code::PermissionDenied)),
        (
            MESSAGE_TYPE_RESPONSE,
            vec![0; 1 << 24],
            Some(Code::ResourceExhausted),
        ),
        (MESSAGE_TYPE_RESPONSE, ok_payload, None),
    ];
    for (message_type, payload, expected_error) in cases {
        check_wire_response_case(&driver, message_type, payload, expected_error).await;
    }
}
