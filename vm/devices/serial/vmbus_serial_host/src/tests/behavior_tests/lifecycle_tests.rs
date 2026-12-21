// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Port offer metadata, connection lifecycle, and runner closure unit tests.

use super::*;
use test_with_tracing::test;

fn drain_all_rx(
    serial: &mut Serial,
    channel: &mut SerialChannel<FlatRingMem>,
    guest: &mut MessagePipe<FlatRingMem>,
    total_len: usize,
) -> Vec<u8> {
    let mut output = Vec::new();
    while output.len() < total_len {
        guest
            .try_send(protocol::Header::new_host_request(HostRequests::GET_RX_DATA).as_bytes())
            .unwrap();
        step(channel, serial);
        let response = protocol::RxDataResponse::read_from_bytes(&receive(guest)).unwrap();
        assert!(response.buffer_length > 0);
        output.extend_from_slice(&response.buffer[..response.buffer_length as usize]);
        assert_eq!(
            response.more_data_available,
            u8::from(output.len() < total_len)
        );
    }
    output
}

// Test: Offer COM1 and COM2 and inspect save/restore capability.
// Expected: Distinct names/instances, message pipe mode, no save/restore.
#[test]
fn serial_ports_advertise_distinct_message_pipe_offers_without_migration() {
    for (port, name, instance) in [
        (
            Port::Com1,
            "serial_com1",
            protocol::UART_INTERFACE_INSTANCE_COM1,
        ),
        (
            Port::Com2,
            "serial_com2",
            protocol::UART_INTERFACE_INSTANCE_COM2,
        ),
    ] {
        let mut serial = Serial::new(port, Box::new(Disconnected));
        let offer = serial.offer();
        assert_eq!(offer.interface_name, name);
        assert_eq!(offer.interface_id, protocol::UART_INTERFACE_TYPE);
        assert_eq!(offer.instance_id, instance);
        assert!(matches!(
            offer.channel_type,
            ChannelType::Pipe {
                message_mode: true,
                ..
            }
        ));
        assert!(serial.supports_save_restore().is_none());
    }
}

// Test: Handle EOF, failed reconnect, reconnect with read error, then RX.
// Expected: Exact modem notifications and intact subsequent binary delivery.
#[test]
fn eof_reconnect_and_read_errors_preserve_modem_and_input_contracts() {
    let (mut serial, mut channel, mut guest, backend) = fixture();
    negotiate_ready(&mut serial, &mut channel, &mut guest);
    backend.send(BackendCmd::Eof);
    step(&mut channel, &mut serial);
    assert_eq!(receive(&mut guest), modem_packet(false).as_bytes());
    backend.send(BackendCmd::FailConnect);
    assert!(channel.process_ready(&mut serial).now_or_never().is_none());
    backend.send(BackendCmd::Connect);
    backend.send(BackendCmd::FailRead);
    step(&mut channel, &mut serial);
    assert_eq!(receive(&mut guest), modem_packet(true).as_bytes());
    assert_no_packet(&mut guest);
    backend.push_input(&[0, 0x81, 0xff]);
    step(&mut channel, &mut serial);
    assert_eq!(receive(&mut guest), rx_available_packet().as_bytes());
    request_rx(
        &mut serial,
        &mut channel,
        &mut guest,
        &[0, 0x81, 0xff],
        false,
    );
}

// Test: Fill RX cache with 1100 bytes, fail disconnect, toggle link, drain.
// Expected: No overread or data loss; all 1100 bytes arrive in exact order.
#[test]
fn full_rx_cache_preserves_pending_input_across_disconnect_and_reconnect() {
    let (mut serial, mut channel, mut guest, backend) = fixture();
    negotiate_ready(&mut serial, &mut channel, &mut guest);
    let input: Vec<_> = (0..1100).map(|value| (value % 251) as u8).collect();
    backend.push_input(&input);
    step(&mut channel, &mut serial);
    assert_eq!(receive(&mut guest), rx_available_packet().as_bytes());
    assert_eq!(backend.input_remaining(), 76);
    backend.send(BackendCmd::FailDisconnect);
    assert!(channel.process_ready(&mut serial).now_or_never().is_none());
    backend.send(BackendCmd::Disconnect);
    step(&mut channel, &mut serial);
    assert_eq!(receive(&mut guest), modem_packet(false).as_bytes());
    backend.send(BackendCmd::Connect);
    step(&mut channel, &mut serial);
    assert_eq!(receive(&mut guest), modem_packet(true).as_bytes());
    assert_eq!(
        drain_all_rx(&mut serial, &mut channel, &mut guest, input.len()),
        input
    );
    assert_eq!(backend.input_remaining(), 0);
}

// Test: Run test_process while guest negotiates, reads modem, and closes.
// Expected: Exact responses are sent and runner exits cleanly on EOF.
#[async_test]
async fn full_protocol_runner_finishes_cleanly_after_guest_channel_closes(driver: DefaultDriver) {
    let (mut serial, mut channel, mut guest, _) = fixture();
    let server = channel.test_process(&mut serial);
    let client = async {
        guest.try_send(version_request().as_bytes()).unwrap();
        let mut bytes = [0; 512];
        let len = with_timeout(&driver, guest.recv(&mut bytes)).await.unwrap();
        assert_eq!(&bytes[..len], version_response().as_bytes());
        let len = with_timeout(&driver, guest.recv(&mut bytes)).await.unwrap();
        assert_eq!(&bytes[..len], modem_packet(true).as_bytes());
        drop(guest);
    };
    with_timeout(&driver, async {
        futures::join!(server, client);
    })
    .await;
}
