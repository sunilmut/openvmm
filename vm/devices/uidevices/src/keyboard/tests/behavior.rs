// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Additional synthetic keyboard save/restore, ordering, and parser tests.

use super::*;
use crate::test_helpers::connected_gpadl_channels;
use test_with_tracing::test;

async fn send_version_req(guest: &mut impl AsyncSend, version: u32) {
    send_packet(
        guest,
        protocol::MESSAGE_PROTOCOL_REQUEST,
        &protocol::MessageProtocolRequest { version },
    )
    .await
    .unwrap();
}

// Check the received event rather than the worker's saved/private state.
async fn assert_keystroke(guest: &mut MessagePipe<GpadlRingMem>, code: u16, expected_flags: u32) {
    let mut bytes = [0; 64];
    let length = guest.recv(&mut bytes).await.unwrap();
    let mut expected = vec![3, 0, 0, 0];
    expected.extend(code.to_le_bytes());
    expected.extend([0, 0]);
    expected.extend(expected_flags.to_le_bytes());
    // Raw VMBus payloads are padded to eight-byte alignment.
    expected.extend([0; 4]);
    assert_eq!(&bytes[..length], expected);
}

async fn save_active_keyboard() -> Vec<u8> {
    let (host, guest, memory) = connected_gpadl_channels();
    let mut guest = MessagePipe::new_raw(guest).unwrap();
    let (source, mut sink) = input_pair();
    let mut keyboard = Keyboard::new(Box::new(source));
    let mut channel = keyboard.open(host, memory).unwrap();
    assert!(!sink.is_active());
    {
        let mut run = pin!(StopTask::run_unstoppable(async |stop| keyboard
            .run(stop, &mut channel)
            .await));
        send_version_req(&mut guest, protocol::VERSION_WIN8).await;
        assert!(run.as_mut().now_or_never().is_none());
        assert!(matches!(
            recv_packet(&mut guest).await,
            Some(Packet::ProtocolResponse(
                protocol::MessageProtocolResponse { accepted: 1 }
            ))
        ));
        assert!(sink.is_active());
        sink.send(KeyboardData {
            code: 0xe01d,
            make: true,
        });
        assert!(run.as_mut().now_or_never().is_none());
        assert_keystroke(&mut guest, 0x1d, protocol::KEYSTROKE_IS_E0).await;
    }
    let saved = keyboard
        .supports_save_restore()
        .unwrap()
        .save_open(&channel);
    let encoded = mesh::payload::encode(saved);
    drop(channel);
    keyboard.close().await;
    assert!(!sink.is_active());
    encoded
}

fn keystroke(code: u16, make: bool) -> KeyboardData {
    KeyboardData { code, make }
}

// Test: Run keyboard on guest-backed rings, then save and restore it.
// Expected: Fresh device resumes without handshake, preserving E0/E1/break.
#[async_test]
async fn saved_keyboard_resumes_extended_keystrokes_without_renegotiation() {
    let saved = mesh::payload::decode(&save_active_keyboard().await).unwrap();
    let (source, mut sink) = input_pair();
    let mut kbd = Keyboard::new(Box::new(source));
    assert!(!sink.is_active());
    let (host, guest_ch, _mem) = connected_gpadl_channels();
    let mut guest = MessagePipe::new_raw(guest_ch).unwrap();
    let mut ch = kbd.restore_open(saved, host).unwrap();
    {
        let mut run = pin!(StopTask::run_unstoppable(async |s| kbd
            .run(s, &mut ch)
            .await));
        sink.send(keystroke(0xe19d, false));
        assert!(run.as_mut().now_or_never().is_none());
        assert!(sink.is_active());
        let flags = protocol::KEYSTROKE_IS_E1 | protocol::KEYSTROKE_IS_BREAK;
        assert_keystroke(&mut guest, 0x1d, flags).await;
    }
    kbd.close().await;
    assert!(!sink.is_active());
    let mut source = kbd.into_source();
    sink.send(keystroke(0x20, true));
    let input = source.next().await.unwrap();
    assert_eq!((input.code, input.make), (0x20, true));
}

// Test: Send an LED update before negotiation, then renegotiate once active.
// Expected: Both out-of-order requests return UnexpectedPacketOrder.
#[async_test]
async fn keyboard_rejects_out_of_order_requests(driver: DefaultDriver) {
    for active in [false, true] {
        let (host, mut guest) = connected_raw_message_pipes(16384);
        let (source, _sink) = input_pair();
        let worker = start_worker(&driver, Keyboard::new(Box::new(source)), host);
        if active {
            send_version_req(&mut guest, protocol::VERSION_WIN8).await;
            assert!(matches!(
                recv_packet(&mut guest).await,
                Some(Packet::ProtocolResponse(_))
            ));
            send_version_req(&mut guest, protocol::VERSION_WIN8).await;
        } else {
            let led = protocol::MessageLedIndicatorsState {
                led_flags: 7,
                padding: 0,
            };
            send_packet(&mut guest, protocol::MESSAGE_SET_LED_INDICATORS, &led)
                .await
                .unwrap();
        }
        assert!(matches!(worker.await, Err(Error::UnexpectedPacketOrder)));
    }
}

// Test: Send an unrecognized message type to the keyboard.
// Expected: Parser reports exact unknown type without accepting negotiation.
#[async_test]
async fn keyboard_reports_unknown_message_type() {
    let (mut host, mut guest) = connected_raw_message_pipes(16384);
    guest.send(&0xdeadbeefu32.to_le_bytes()).await.unwrap();
    assert!(matches!(
        super::super::recv_packet(&mut host).await,
        Err(Error::UnknownMessageType(0xdeadbeef))
    ));
}

// Test: Stop the public keyboard runner during accepted input, then restart.
// Expected: Accepted key delivers once and cancellation stays restartable.
#[async_test]
async fn public_keyboard_runner_remains_restartable_after_cancellation(driver: DefaultDriver) {
    let (_thread, worker_driver) = pal_async::DefaultPool::spawn_on_thread("keyboard-lifecycle");
    let (host, guest, memory) = connected_gpadl_channels();
    let mut guest = MessagePipe::new_raw(guest).unwrap();
    let (source, gate) = gated_input(Some(KeyboardData {
        code: 0x1e,
        make: true,
    }));
    let mut device = Keyboard::new(Box::new(source));
    let channel = device.open(host, memory).unwrap();
    send_version_req(&mut guest, protocol::VERSION_WIN8).await;
    let mut task =
        task_control::TaskControl::new(crate::test_helpers::DeviceWorker { device, channel });
    task.insert(&worker_driver, "keyboard", ());
    assert!(task.start());
    gate.stop(&mut task, &driver).await;
    assert!(matches!(
        recv_packet(&mut guest).await,
        Some(Packet::ProtocolResponse(_))
    ));
    assert_keystroke(&mut guest, 0x1e, 0).await;
    assert!(task.start());
    vmbus_channel::test_helpers::with_timeout(&driver, assert_keystroke(&mut guest, 0x1e, 0)).await;
    vmbus_channel::test_helpers::stop_with_timeout(&mut task, &driver).await;
}

async fn send_led(guest: &mut impl AsyncSend, led_flags: u16) {
    let led = protocol::MessageLedIndicatorsState {
        led_flags,
        padding: 0,
    };
    send_packet(guest, protocol::MESSAGE_SET_LED_INDICATORS, &led)
        .await
        .unwrap();
}

// Test: Close keyboard input after negotiation, then send LED and version.
// Expected: Input EOF keeps LED handling; repeated version terminates runner.
#[async_test]
async fn keyboard_input_eof_preserves_guest_request_handling() {
    let (host, guest, memory) = connected_gpadl_channels();
    let mut guest = MessagePipe::new_raw(guest).unwrap();
    let (source, sink) = input_pair();
    let mut kbd = Keyboard::new(Box::new(source));
    let mut ch = kbd.open(host, memory).unwrap();
    let mut run = pin!(StopTask::run_unstoppable(async |s| kbd
        .run(s, &mut ch)
        .await));
    send_version_req(&mut guest, protocol::VERSION_WIN8).await;
    assert!(run.as_mut().now_or_never().is_none());
    let Some(Packet::ProtocolResponse(resp)) = recv_packet(&mut guest).await else {
        panic!("expected protocol response");
    };
    assert_eq!(resp.accepted, 1);
    drop(sink);
    assert!(run.as_mut().now_or_never().is_none());
    send_led(&mut guest, 0).await;
    assert!(run.as_mut().now_or_never().is_none());
    send_version_req(&mut guest, protocol::VERSION_WIN8).await;
    run.as_mut()
        .now_or_never()
        .expect("repeated negotiation must terminate runner")
        .expect("protocol failure is not task cancellation");
}

async fn assert_version_retry_sequence(
    guest: &mut MessagePipe<GpadlRingMem>,
    sink: &input_core::mesh_input::MeshInputSink<KeyboardData>,
    run: &mut std::pin::Pin<&mut impl Future<Output = Result<(), task_control::Cancelled>>>,
) {
    for (version, accepted) in [(0, 0), (u32::MAX, 0), (protocol::VERSION_WIN8, 1)] {
        send_version_req(guest, version).await;
        assert!(run.as_mut().now_or_never().is_none());
        let Some(Packet::ProtocolResponse(response)) = recv_packet(guest).await else {
            panic!("expected protocol response before input");
        };
        assert_eq!(response.accepted, accepted);
        assert_eq!(sink.is_active(), accepted != 0);
        if accepted == 0 {
            let mut buffer = [0; 64];
            assert!(guest.recv(&mut buffer).now_or_never().is_none());
        }
    }
}

const QUEUED_KEY_INPUTS: [(u16, bool); 5] = [
    (0xe01d, true),
    (0x1e, true),
    (0x1e, true),
    (0x9e, false),
    (0xe09d, false),
];

const EXPECTED_KEY_OUTPUTS: [(u16, u32); 5] = [
    (0x1d, protocol::KEYSTROKE_IS_E0),
    (0x1e, 0),
    (0x1e, 0),
    (0x1e, protocol::KEYSTROKE_IS_BREAK),
    (
        0x1d,
        protocol::KEYSTROKE_IS_E0 | protocol::KEYSTROKE_IS_BREAK,
    ),
];

// Test: Queue modifier and repeat events before rejected versions, then retry.
// Expected: Input activates only on acceptance and delivers events in order.
#[async_test]
async fn keyboard_version_retry_preserves_queued_modifier_and_repeat_events() {
    let (host, guest, memory) = connected_gpadl_channels();
    let mut guest = MessagePipe::new_raw(guest).unwrap();
    let (source, mut sink) = input_pair();
    let mut kbd = Keyboard::new(Box::new(source));
    let mut ch = kbd.open(host, memory).unwrap();
    for (code, make) in QUEUED_KEY_INPUTS {
        sink.send(KeyboardData { code, make });
    }
    let mut run = pin!(StopTask::run_unstoppable(async |s| kbd
        .run(s, &mut ch)
        .await));
    assert_version_retry_sequence(&mut guest, &sink, &mut run).await;
    for (code, flags) in EXPECTED_KEY_OUTPUTS {
        assert_keystroke(&mut guest, code, flags).await;
    }
    assert!(guest.recv(&mut [0; 64]).now_or_never().is_none());
}

// Test: Feed every truncated keyboard request prefix to the datagram decoder.
// Expected: Incomplete messages fail; complete requests still decode afterward.
#[async_test]
async fn keyboard_parser_rejects_every_truncated_request_prefix() {
    // Framed pipes preserve exact lengths without raw-ring alignment padding.
    let (mut host, mut guest) = vmbus_async::pipe::connected_message_pipes(16384);
    for (packet, version) in [
        (vec![1, 0, 0, 0, 0, 0, 1, 0], Some(0x10000)),
        (vec![4, 0, 0, 0, 7, 0, 0, 0], None),
    ] {
        for end in 0..packet.len() {
            guest.send(&packet[..end]).await.unwrap();
            assert!(matches!(
                super::super::recv_packet(&mut host).await,
                Err(Error::BadPacket)
            ));
        }
        guest.send(&packet).await.unwrap();
        match (super::super::recv_packet(&mut host).await.unwrap(), version) {
            (Request::ProtocolRequest(actual), Some(expected)) => assert_eq!(actual, expected),
            (Request::SetLedIndicators, None) => (),
            result => panic!("unexpected request: {result:?}"),
        }
    }
}
