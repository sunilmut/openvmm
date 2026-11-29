// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::test_helpers::connected_gpadl_channels;
use futures::FutureExt;
use test_with_tracing::test;

// Negotiate the mouse over its guest pipe, leaving HID acknowledgement to the caller.
async fn request_protocol(guest: &mut MessagePipe<GpadlRingMem>) {
    send_packet(
        guest,
        protocol::SYNTHHID_PROTOCOL_REQUEST,
        size_of::<protocol::MessageProtocolRequest>() as u32,
        &protocol::MessageProtocolRequest {
            version: protocol::SYNTHHID_INPUT_VERSION,
        },
    )
    .await
    .unwrap();
}

// Read a complete input report and compare its independent HID field values.
async fn assert_report(guest: &mut MessagePipe<GpadlRingMem>, buttons: u8, wheel: i16) {
    let mut bytes = [0; 256];
    let length = guest.recv(&mut bytes).await.unwrap();
    let (header, payload) = protocol::MessageHeader::read_from_prefix(&bytes[..length]).unwrap();
    assert_eq!(
        header.message_type,
        protocol::SYNTHHID_PROTOCOL_INPUT_REPORT
    );
    assert_eq!(header.message_size, 7);
    let packet = protocol::MousePacket::read_from_bytes(payload).unwrap();
    assert_eq!(
        (packet.button_data, packet.x, packet.y, packet.z),
        (buttons, 123, 32767, wheel)
    );
}

// Test: Queue mouse input before HID acknowledgement, then acknowledge its descriptor.
// Expected: Input stays inactive until acknowledgement; coordinates and all button/wheel
//       mappings are transmitted with exact report lengths.
#[async_test]
async fn mouse_hid_ack_gates_input_and_preserves_reports() {
    let (host, guest, memory) = connected_gpadl_channels();
    let mut guest = MessagePipe::new(guest).unwrap();
    let (source, mut sink) = input_pair();
    let mut mouse = Mouse::new(Box::new(source));
    let mut channel = mouse.open(host, memory).unwrap();
    {
        let mut run = pin!(StopTask::run_unstoppable(async |stop| mouse
            .run(stop, &mut channel)
            .await));
        request_protocol(&mut guest).await;
        sink.send(MouseData {
            button_mask: 1,
            x: 123,
            y: 32767,
        });
        assert!(run.as_mut().now_or_never().is_none());
        assert!(matches!(
            recv_packet(&mut guest).await,
            Some(Packet::ProtocolResponse(_))
        ));
        let Some(Packet::DeviceInfo(info)) = recv_packet(&mut guest).await else {
            panic!("expected HID descriptor");
        };
        let (vendor, product, report_length) = (
            info.device_attributes.vendor_id,
            info.device_attributes.product_id,
            info.descriptor_info.descriptor_list.report_length,
        );
        assert_eq!((vendor, product, report_length), (0x045e, 0x0621, 67));
        let attributes = info.device_attributes;
        assert_eq!(
            attributes.as_bytes(),
            &[
                32, 0, 0, 0, 0x5e, 4, 0x21, 6, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0,
            ]
        );
        assert_eq!(
            info.descriptor_info.as_bytes(),
            &[9, 0x21, 1, 1, 0, 1, 0x22, 67, 0]
        );
        assert_eq!(
            &info.report_descriptor[..67],
            &[
                0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, 0x05, 0x09, 0x19, 0x01,
                0x29, 0x05, 0x15, 0x00, 0x25, 0x01, 0x95, 0x05, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01,
                0x75, 0x03, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x00, 0x26, 0xff,
                0x7f, 0x75, 0x10, 0x95, 0x02, 0x81, 0x02, 0x05, 0x01, 0x09, 0x38, 0x16, 0x01, 0x80,
                0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x01, 0x81, 0x06, 0xc0, 0xc0,
            ]
        );
        assert_eq!(&info.report_descriptor[67..], &[0; 61]);
        assert!(!sink.is_active());
        let mut buffer = [0; 256];
        assert!(guest.recv(&mut buffer).now_or_never().is_none());
        send_packet(
            &mut guest,
            protocol::SYNTHHID_INIT_DEVICE_INFO_ACK,
            1,
            &protocol::MessageDeviceInfoAck { acknowledged: 1 },
        )
        .await
        .unwrap();
        assert!(run.as_mut().now_or_never().is_none());
        assert!(sink.is_active());
        assert_report(&mut guest, 1, 0).await;
        for (mask, buttons, wheel) in [
            (0, 0, 0),
            (2, 4, 0),
            (4, 2, 0),
            (7, 7, 0),
            (8, 0, 1),
            (16, 0, -1),
        ] {
            sink.send(MouseData {
                button_mask: mask,
                x: 123,
                y: 32767,
            });
            assert!(run.as_mut().now_or_never().is_none());
            assert_report(&mut guest, buttons, wheel).await;
        }
    }
    mouse.close().await;
    assert!(!sink.is_active());
    let mut source = mouse.into_source();
    sink.send(MouseData {
        button_mask: 0,
        x: 5,
        y: 6,
    });
    let input = source.next().await.unwrap();
    assert_eq!((input.x, input.y), (5, 6));
}

// Test: Save after sending HID information but before the guest acknowledges it.
// Expected: A fresh mouse waits for the ack without repeating negotiation or HID information.
#[async_test]
async fn mouse_restore_resumes_pending_hid_ack() {
    let (host, guest, memory) = connected_gpadl_channels();
    let mut guest = MessagePipe::new(guest).unwrap();
    let (source, sink) = input_pair();
    let mut mouse = Mouse::new(Box::new(source));
    let mut channel = mouse.open(host, memory).unwrap();
    {
        let mut run = pin!(StopTask::run_unstoppable(async |stop| mouse
            .run(stop, &mut channel)
            .await));
        request_protocol(&mut guest).await;
        assert!(run.as_mut().now_or_never().is_none());
        recv_packet(&mut guest).await.unwrap();
        recv_packet(&mut guest).await.unwrap();
    }
    let saved = mouse.supports_save_restore().unwrap().save_open(&channel);
    let saved = mesh::payload::decode(&mesh::payload::encode(saved)).unwrap();
    drop(channel);
    mouse.close().await;
    assert!(!sink.is_active());
    drop(mouse);
    let (source, mut sink) = input_pair();
    let mut mouse = Mouse::new(Box::new(source));
    let (host, guest_channel, _memory) = connected_gpadl_channels();
    let mut guest = MessagePipe::new(guest_channel).unwrap();
    let mut channel = mouse.restore_open(saved, host).unwrap();
    {
        let mut run = pin!(StopTask::run_unstoppable(async |stop| mouse
            .run(stop, &mut channel)
            .await));
        assert!(run.as_mut().now_or_never().is_none());
        let mut bytes = [0; 256];
        assert!(guest.recv(&mut bytes).now_or_never().is_none());
        assert!(!sink.is_active());
        send_packet(
            &mut guest,
            protocol::SYNTHHID_INIT_DEVICE_INFO_ACK,
            1,
            &protocol::MessageDeviceInfoAck { acknowledged: 1 },
        )
        .await
        .unwrap();
        sink.send(MouseData {
            button_mask: 4,
            x: 123,
            y: 32767,
        });
        assert!(run.as_mut().now_or_never().is_none());
        assert_report(&mut guest, 2, 0).await;
    }
}

// Test: Negotiate the mouse, then send another protocol request instead of a HID ack.
// Expected: The channel rejects the out-of-order request with the typed order error.
#[async_test]
async fn mouse_rejects_protocol_request_when_awaiting_hid_ack(driver: DefaultDriver) {
    let (host, mut guest) = connected_message_pipes(16384);
    let (source, _sink) = input_pair();
    let worker = start_worker(&driver, Mouse::new(Box::new(source)), host);
    for _ in 0..2 {
        send_packet(
            &mut guest,
            protocol::SYNTHHID_PROTOCOL_REQUEST,
            4,
            &protocol::MessageProtocolRequest {
                version: protocol::SYNTHHID_INPUT_VERSION,
            },
        )
        .await
        .unwrap();
    }

    assert!(matches!(worker.await, Err(Error::UnexpectedPacketOrder)));
}

// Test: Stop the public mouse runner during accepted input, then restart it.
// Expected: The accepted report is retained and cancellation leaves the device restartable.
#[async_test]
async fn public_mouse_runner_remains_restartable_after_cancellation(driver: DefaultDriver) {
    let (_thread, worker_driver) = pal_async::DefaultPool::spawn_on_thread("mouse-lifecycle");
    let (host, guest, memory) = connected_gpadl_channels();
    let mut guest = MessagePipe::new(guest).unwrap();
    let (source, gate) = gated_input(Some(MouseData {
        button_mask: 1,
        x: 123,
        y: 32767,
    }));
    let mut device = Mouse::new(Box::new(source));
    let channel = device.open(host, memory).unwrap();
    request_protocol(&mut guest).await;
    send_packet(
        &mut guest,
        protocol::SYNTHHID_INIT_DEVICE_INFO_ACK,
        1,
        &protocol::MessageDeviceInfoAck { acknowledged: 1 },
    )
    .await
    .unwrap();
    let mut task =
        task_control::TaskControl::new(crate::test_helpers::DeviceWorker { device, channel });
    task.insert(&worker_driver, "mouse", ());
    assert!(task.start());
    gate.stop(&mut task, &driver).await;
    recv_packet(&mut guest).await.unwrap();
    recv_packet(&mut guest).await.unwrap();
    assert_report(&mut guest, 1, 0).await;
    assert!(task.start());
    vmbus_channel::test_helpers::with_timeout(&driver, assert_report(&mut guest, 1, 0)).await;
    vmbus_channel::test_helpers::stop_with_timeout(&mut task, &driver).await;
}

// Test: Close mouse input after HID activation, then send another protocol request.
// Expected: Input EOF keeps the channel open; the unexpected request terminates the runner.
#[async_test]
async fn mouse_input_eof_preserves_guest_request_handling() {
    let (host, guest, memory) = connected_gpadl_channels();
    let mut guest = MessagePipe::new(guest).unwrap();
    let (source, sink) = input_pair();
    let mut mouse = Mouse::new(Box::new(source));
    let mut channel = mouse.open(host, memory).unwrap();
    request_protocol(&mut guest).await;
    send_packet(
        &mut guest,
        protocol::SYNTHHID_INIT_DEVICE_INFO_ACK,
        1,
        &protocol::MessageDeviceInfoAck { acknowledged: 1 },
    )
    .await
    .unwrap();
    let mut run = pin!(StopTask::run_unstoppable(async |stop| mouse
        .run(stop, &mut channel)
        .await));
    assert!(run.as_mut().now_or_never().is_none());
    recv_packet(&mut guest).await.unwrap();
    recv_packet(&mut guest).await.unwrap();
    drop(sink);
    assert!(run.as_mut().now_or_never().is_none());
    request_protocol(&mut guest).await;
    run.as_mut()
        .now_or_never()
        .expect("unexpected active-state request must terminate the public runner")
        .expect("protocol failure is not task cancellation");
}

// Test: Truncate mouse negotiation and HID acknowledgement at every byte boundary.
// Expected: Incomplete packets fail, valid requests survive, and unknown types remain typed errors.
#[async_test]
async fn mouse_parser_rejects_every_truncated_request_prefix() {
    let (mut host, mut guest) = connected_message_pipes(16384);
    for (packet, is_version) in [
        (vec![0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 2, 0], true),
        (vec![3, 0, 0, 0, 1, 0, 0, 0, 1], false),
    ] {
        for end in 0..packet.len() {
            guest.send(&packet[..end]).await.unwrap();
            assert!(matches!(
                super::super::recv_packet(&mut host).await,
                Err(Error::BadPacket)
            ));
        }
        guest.send(&packet).await.unwrap();
        match (
            super::super::recv_packet(&mut host).await.unwrap(),
            is_version,
        ) {
            (Request::ProtocolRequest(version), true) => assert_eq!(version, 0x20000),
            (Request::DeviceInfoAck, false) => (),
            _ => panic!("unexpected mouse request"),
        }
    }
    guest
        .send(&[0xef, 0xbe, 0xad, 0xde, 0, 0, 0, 0])
        .await
        .unwrap();
    assert!(matches!(
        super::super::recv_packet(&mut host).await,
        Err(Error::UnknownMessageType(0xdeadbeef))
    ));
}

// Test: Encode coordinate extremes, simultaneous wheel buttons and unused button bits.
// Expected: Full-width coordinates survive; wheel-down wins and unused bits never become HID buttons.
#[async_test]
async fn mouse_report_preserves_coordinate_width_and_button_aliases() {
    let (mut host, mut guest) = connected_message_pipes(16384);
    for (mask, x, y, expected) in [
        (0, 0, u16::MAX, [0, 0, 0, 0xff, 0xff, 0, 0]),
        (0xf9, u16::MAX, 0, [1, 0xff, 0xff, 0, 0, 0xff, 0xff]),
    ] {
        post_mouse_packet(
            MouseData {
                button_mask: mask,
                x,
                y,
            },
            &mut host,
        )
        .await
        .unwrap();
        let mut bytes = [0; 64];
        let length = guest.recv(&mut bytes).await.unwrap();
        let mut report = vec![4, 0, 0, 0, 7, 0, 0, 0];
        report.extend(expected);
        assert_eq!(&bytes[..length], report);
    }
}
