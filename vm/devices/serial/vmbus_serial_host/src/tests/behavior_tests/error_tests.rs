// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Malformed packet, version rejection, and TX/RX error recovery unit tests.

use super::*;
use test_with_tracing::test;

fn assert_invalid_init(
    header: protocol::Header,
    requested_version: protocol::ProtocolVersions,
    bad_order: bool,
) {
    let (_, mut channel, mut guest, _) = fixture();
    let req = protocol::VersionRequestMessage {
        header,
        requested_version,
    };
    guest.try_send(req.as_bytes()).unwrap();
    let err = channel.process_init().now_or_never().unwrap().unwrap_err();
    assert!(if bad_order {
        matches!(err, Error::UnexpectedPacketOrder)
    } else {
        matches!(err, Error::InvalidVersionNegotiation)
    });
    assert_no_packet(&mut guest);
}

// Test: Negotiate with wrong first packet or unsupported protocol version.
// Expected: Typed negotiation error is returned with no response packet.
#[test]
fn invalid_negotiation_is_rejected_without_a_success_response() {
    assert_invalid_init(
        protocol::Header::new_host_request(HostRequests::GET_RX_DATA),
        protocol::ProtocolVersions::MANGANESE,
        true,
    );
    for ver in [
        protocol::ProtocolVersions(0),
        protocol::ProtocolVersions(u32::MAX),
    ] {
        assert_invalid_init(
            protocol::Header::new_host_request(HostRequests::VERSION),
            ver,
            false,
        );
    }
}

// Test: Decode short headers, invalid header versions, and bad types.
// Expected: Each packet yields its exact typed error with no output.
#[test]
fn malformed_header_sizes_versions_and_types_return_typed_errors() {
    let (mut serial, mut channel, mut guest, mut backend) = fixture();
    for len in 0..size_of::<protocol::Header>() {
        assert!(matches!(
            channel.process_header(&mut serial, &vec![0; len]),
            Err(Error::MessageSizeHeader(size)) if size == len
        ));
    }
    let mut hdr = protocol::Header::new_host_request(HostRequests::GET_RX_DATA);
    hdr.message_version = protocol::MessageVersions(0xff);
    assert!(matches!(
        channel.process_header(&mut serial, hdr.as_bytes()),
        Err(Error::InvalidMessageHeaderVersion)
    ));
    hdr.message_version = protocol::MessageVersions::HEADER_VERSION_1;
    for kind in [0, 3, 4, 0xff] {
        hdr.message_type = protocol::MessageTypes(kind);
        assert!(matches!(
            channel.process_header(&mut serial, hdr.as_bytes()),
            Err(Error::BadMessageType(val)) if val == kind
        ));
    }
    assert!(backend.output().is_empty());
    assert_no_packet(&mut guest);
}

// Test: Decode unknown or post-init host request and notification IDs.
// Expected: Each unknown ID returns its exact typed error with no output.
#[test]
fn unknown_host_request_and_notification_ids_return_typed_errors() {
    let (mut serial, mut channel, mut guest, mut backend) = fixture();
    for req in [
        HostRequests::VERSION,
        HostRequests::INVALID,
        HostRequests(u16::MAX),
    ] {
        let raw = protocol::Header::new_host_request(req);
        assert!(matches!(
            channel.process_header(&mut serial, raw.as_bytes()),
            Err(Error::UnknownHostRequest { request }) if request == req
        ));
    }
    for note in [HostNotifications::INVALID, HostNotifications(0xff)] {
        let raw = protocol::Header::new_host_notification(note);
        assert!(matches!(
            channel.process_header(&mut serial, raw.as_bytes()),
            Err(Error::UnknownHostNotification { notification }) if notification == note
        ));
    }
    assert!(backend.output().is_empty());
    assert_no_packet(&mut guest);
}

// Test: Decode truncated TX notifications and oversized TX buffer lengths.
// Expected: Typed size/length errors return with no backend output.
#[test]
fn truncated_and_oversized_tx_packets_return_typed_errors() {
    let (mut serial, mut channel, mut guest, mut backend) = fixture();
    let msg = tx_message(b"not-transmitted");
    for len in size_of::<protocol::Header>()..size_of::<protocol::TxDataAvailableMessage>() {
        assert!(matches!(
            channel.process_header(&mut serial, &msg.as_bytes()[..len]),
            Err(Error::MessageSizeHostNotification {
                len: actual,
                notification: HostNotifications::TX_DATA_AVAILABLE,
            }) if actual == len
        ));
    }
    for len in [65, 255] {
        let (mut serial, mut channel, mut guest, mut backend) = fixture();
        let mut msg = tx_message(&[]);
        msg.buffer_length = len;
        assert!(matches!(
            channel.process_header(&mut serial, msg.as_bytes()),
            Err(Error::TxDataLength(actual)) if actual == len
        ));
        assert!(backend.output().is_empty());
        assert_no_packet(&mut guest);
    }
    assert!(backend.output().is_empty());
    assert_no_packet(&mut guest);
}

// Test: Submit overlapping TX while an accepted TX batch is backpressured.
// Expected: Second TX returns TxInFlight; first finishes and later TX works.
#[test]
fn overlapping_tx_is_rejected_without_losing_the_accepted_batch() {
    let (mut serial, mut channel, mut guest, mut backend) = fixture();
    negotiate_ready(&mut serial, &mut channel, &mut guest);
    backend.set_write_pending(true);
    guest.try_send(tx_message(b"accepted").as_bytes()).unwrap();
    step(&mut channel, &mut serial);
    guest.try_send(tx_message(b"rejected").as_bytes()).unwrap();
    assert!(matches!(
        channel.process_ready(&mut serial).now_or_never().unwrap(),
        Err(Error::TxInFlight)
    ));
    assert!(backend.output().is_empty());
    backend.set_write_pending(false);
    step(&mut channel, &mut serial);
    assert_eq!(receive(&mut guest), tx_completed_packet().as_bytes());
    guest.try_send(tx_message(b"later").as_bytes()).unwrap();
    step(&mut channel, &mut serial);
    step(&mut channel, &mut serial);
    assert_eq!(receive(&mut guest), tx_completed_packet().as_bytes());
    assert_eq!(backend.output(), b"acceptedlater");
}

// Test: Buffer RX, send RX_CLEAR_BUFFER, poll empty, then supply new input.
// Expected: Cleared bytes vanish, empty response is zeroed, new input arrives.
#[test]
fn rx_clear_discards_old_bytes_and_new_input_rearms_notification() {
    let (mut serial, mut channel, mut guest, backend) = fixture();
    negotiate_ready(&mut serial, &mut channel, &mut guest);
    backend.push_input(b"old-input");
    step(&mut channel, &mut serial);
    assert_eq!(receive(&mut guest), rx_available_packet().as_bytes());
    guest
        .try_send(
            protocol::Header::new_host_notification(HostNotifications::RX_CLEAR_BUFFER).as_bytes(),
        )
        .unwrap();
    step(&mut channel, &mut serial);
    request_rx(&mut serial, &mut channel, &mut guest, &[], false);
    backend.push_input(b"new");
    step(&mut channel, &mut serial);
    assert_eq!(receive(&mut guest), rx_available_packet().as_bytes());
    request_rx(&mut serial, &mut channel, &mut guest, b"new", false);
}
