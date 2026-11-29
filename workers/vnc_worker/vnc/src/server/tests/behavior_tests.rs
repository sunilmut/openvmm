// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

// Test: Negotiate RGB332 and big-endian RGB565 over isolated RFB connections
//       and request a red/green/blue/white mock framebuffer.
// Expected: Exact channel values, byte order, dimensions and payload lengths.
#[test]
fn negotiated_pixel_formats_produce_exact_rgb332_and_big_endian_rgb565_bytes() {
    for (bits, endian, maxima, shifts, expected) in [
        (8, 0, [7, 7, 3], [5, 2, 0], vec![0xe0, 0x1c, 0x03, 0xff]),
        (
            16,
            1,
            [31, 63, 31],
            [11, 5, 0],
            vec![0xf8, 0x00, 0x07, 0xe0, 0x00, 0x1f, 0xff, 0xff],
        ),
    ] {
        let framebuffer = SharedFramebuffer::new(4, 1, 0);
        for (x, color) in [
            pixel(255, 0, 0),
            pixel(0, 255, 0),
            pixel(0, 0, 255),
            pixel(255, 255, 255),
        ]
        .into_iter()
        .enumerate()
        {
            framebuffer.set(x as u16, 0, color);
        }
        let (result, events) = run_server_test(
            framebuffer,
            None,
            None,
            move |mut stream, _, mut updater| {
                let init = handshake(&mut stream, rfb::PROTOCOL_VERSION_38);
                let mut request = rfb::SetPixelFormat::new_zeroed();
                request.message_type = rfb::CS_MESSAGE_SET_PIXEL_FORMAT;
                request.pixel_format = init.server_pixel_format;
                let format = &mut request.pixel_format;
                format.bits_per_pixel = bits;
                format.depth = bits;
                format.big_endian_flag = endian;
                format.red_max = maxima[0].into();
                format.green_max = maxima[1].into();
                format.blue_max = maxima[2].into();
                format.red_shift = shifts[0];
                format.green_shift = shifts[1];
                format.blue_shift = shifts[2];
                write_message(&mut stream, &request);
                send_framebuffer_update_request(&mut stream, &mut updater, false, 4, 1);
                let update: rfb::FramebufferUpdate = read_message(&mut stream);
                assert_eq!(update.message_type, rfb::SC_MESSAGE_TYPE_FRAMEBUFFER_UPDATE);
                assert_eq!(update.rectangle_count.get(), 1);
                let rectangle: rfb::Rectangle = read_message(&mut stream);
                assert_eq!(
                    (
                        rectangle.x.get(),
                        rectangle.y.get(),
                        rectangle.width.get(),
                        rectangle.height.get()
                    ),
                    (0, 0, 4, 1)
                );
                assert_eq!(rectangle.encoding_type.get(), rfb::ENCODING_TYPE_RAW);
                let mut payload = vec![0xa5; expected.len()];
                stream.read_exact(&mut payload).unwrap();
                assert_eq!(payload, expected);
            },
        );
        assert!(result.is_ok(), "{bits}-bit format: {result:?}");
        assert!(events.is_empty());
    }
}

// Test: Send unsupported widths, indexed color, oversized channel values and
//       channel shifts overflowing the conversion width.
// Expected: UnsupportedPixelFormat with no framebuffer bytes or guest input.
#[test]
fn malformed_pixel_formats_return_typed_errors_without_input_or_framebuffer_output() {
    let cases: [(u8, fn(&mut rfb::PixelFormat)); 8] = [
        (24, |format| format.bits_per_pixel = 24),
        (32, |format| format.true_color_flag = 0),
        (32, |format| format.red_max = 0x1ff.into()),
        (32, |format| format.green_max = 0x1ff.into()),
        (32, |format| format.blue_max = 0x1ff.into()),
        (32, |format| format.red_shift = 31),
        (32, |format| format.green_shift = 31),
        (32, |format| format.blue_shift = 31),
    ];
    for (expected_bits, configure) in cases {
        let framebuffer = SharedFramebuffer::new(1, 1, pixel(255, 0, 0));
        let (result, events) = run_server_test(framebuffer, None, None, move |mut stream, _, _| {
            let init = handshake(&mut stream, rfb::PROTOCOL_VERSION_38);
            let mut request = rfb::SetPixelFormat::new_zeroed();
            request.message_type = rfb::CS_MESSAGE_SET_PIXEL_FORMAT;
            request.pixel_format = init.server_pixel_format;
            configure(&mut request.pixel_format);
            write_message(&mut stream, &request);
            let mut trailing = Vec::new();
            stream.read_to_end(&mut trailing).unwrap();
            assert!(trailing.is_empty());
        });
        assert!(
            matches!(result, Err(Error::UnsupportedPixelFormat(bits)) if bits == expected_bits),
            "{result:?}"
        );
        assert!(events.is_empty());
    }
}

// Test: Negotiate QEMU extended keys, read the acknowledgement and send A.
// Expected: One empty capability rectangle, then exactly one raw make/break.
#[test]
fn qemu_key_capability_acknowledgement_preserves_following_raw_input() {
    let framebuffer = SharedFramebuffer::new(4, 1, 0);
    let (result, events) = run_server_test(framebuffer, None, None, |mut stream, _, _| {
        handshake(&mut stream, rfb::PROTOCOL_VERSION_38);
        send_set_encodings(
            &mut stream,
            &[
                rfb::ENCODING_TYPE_RAW,
                rfb::ENCODING_TYPE_QEMU_EXTENDED_KEY_EVENT,
            ],
        );
        let rectangles = read_framebuffer_update(&mut stream);
        assert_eq!(rectangles.len(), 1);
        let rectangle = &rectangles[0];
        assert_eq!(
            rectangle.header.encoding_type.get(),
            rfb::ENCODING_TYPE_QEMU_EXTENDED_KEY_EVENT
        );
        assert_eq!(
            (
                rectangle.header.x.get(),
                rectangle.header.y.get(),
                rectangle.header.width.get(),
                rectangle.header.height.get()
            ),
            (0, 0, 0, 0)
        );
        assert!(rectangle.payload.is_empty());
        send_qemu_key_event(&mut stream, true, 0x1e);
        send_qemu_key_event(&mut stream, false, 0x1e);
    });
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        events,
        [InputEvent::Key(0x1e, true), InputEvent::Key(0x1e, false)]
    );
}

// Test: Reject an unsupported protocol and security types in RFB 3.7 and 3.8.
// Expected: Typed errors preserve the offered value; only 3.8 sends the exact
//       failure status, and no initialization, frame or input is delivered.
#[test]
fn rejected_handshakes_return_exact_errors_and_version_specific_wire_bytes() {
    let (result, events) = run_server_test(
        SharedFramebuffer::new(2, 2, 0),
        None,
        None,
        |mut stream, _, _| {
            let mut version = [0; 12];
            stream.read_exact(&mut version).unwrap();
            assert_eq!(&version, b"RFB 003.008\n");
            stream.write_all(b"RFB 003.009\n").unwrap();
            let mut trailing = Vec::new();
            stream.read_to_end(&mut trailing).unwrap();
            assert!(trailing.is_empty());
        },
    );
    assert!(matches!(result, Err(Error::UnsupportedVersion(version))
        if version.0 == *b"RFB 003.009\n"));
    assert!(events.is_empty());

    for (version, expected) in [
        (*b"RFB 003.007\n", vec![]),
        (*b"RFB 003.008\n", vec![0, 0, 0, 1]),
    ] {
        let (result, events) = run_server_test(
            SharedFramebuffer::new(2, 2, 0),
            None,
            None,
            move |mut stream, _, _| {
                let mut banner = [0; 12];
                stream.read_exact(&mut banner).unwrap();
                assert_eq!(&banner, b"RFB 003.008\n");
                stream.write_all(&version).unwrap();
                let mut security = [0; 2];
                stream.read_exact(&mut security).unwrap();
                assert_eq!(security, [1, 1]);
                stream.write_all(&[2]).unwrap();
                let mut trailing = Vec::new();
                stream.read_to_end(&mut trailing).unwrap();
                assert_eq!(trailing, expected);
            },
        );
        assert!(matches!(result, Err(Error::UnsupportedSecurityType(2))));
        assert!(events.is_empty());
    }
}

// Test: Send unknown top-level and QEMU messages, or truncate a pointer body.
// Expected: The exact typed error is returned, preceding input is preserved,
//       and rejected or incomplete messages deliver no extra input or bytes.
#[test]
fn rejected_messages_preserve_accepted_input_and_do_not_deliver_partial_input() {
    for message in [vec![0x7f], vec![0xff, 0x7f], vec![5, 3, 0]] {
        let incomplete = message[0] == 5;
        let qemu = message[0] == 0xff;
        let (result, events) = run_server_test(
            SharedFramebuffer::new(3, 3, 0),
            None,
            None,
            move |mut stream, _, _| {
                handshake(&mut stream, rfb::PROTOCOL_VERSION_38);
                send_pointer_event(&mut stream, 1, 1, 1);
                stream.write_all(&message).unwrap();
                stream.shutdown(std::net::Shutdown::Write).unwrap();
                let mut trailing = Vec::new();
                stream.read_to_end(&mut trailing).unwrap();
                assert!(trailing.is_empty());
            },
        );
        if incomplete {
            assert!(
                matches!(result, Err(Error::Io(ref error))
                if error.kind() == std::io::ErrorKind::UnexpectedEof),
                "{result:?}"
            );
        } else if qemu {
            assert!(matches!(result, Err(Error::UnknownQemuMessage(0x7f))));
        } else {
            assert!(matches!(result, Err(Error::UnknownMessage(0x7f))));
        }
        assert_eq!(events, [InputEvent::Mouse(1, 0x3fff, 0x3fff)]);
    }
}

// Test: Resize an initialized framebuffer without negotiating DesktopSize.
// Expected: ResizeUnsupported closes with no misleading new frame or input.
#[test]
fn resize_without_capability_returns_error_without_new_frame() {
    let (result, events) = run_server_test(
        SharedFramebuffer::new(2, 2, 0),
        None,
        None,
        |mut stream, fb, mut updater| {
            handshake(&mut stream, rfb::PROTOCOL_VERSION_38);
            send_framebuffer_update_request(&mut stream, &mut updater, false, 2, 2);
            assert_eq!(read_framebuffer_update(&mut stream).len(), 1);
            fb.resize(3, 2, pixel(0xaa, 0xbb, 0xcc));
            send_framebuffer_update_request(&mut stream, &mut updater, true, 3, 2);
            let mut trailing = Vec::new();
            stream.read_to_end(&mut trailing).unwrap();
            assert!(trailing.is_empty());
        },
    );
    assert!(matches!(result, Err(Error::ResizeUnsupported)));
    assert!(events.is_empty());
}

// Test: Type lowercase while both shifts are held, then uppercase; send a
//       Unicode keysym with an ASCII low word and equivalent QEMU E0 encodings.
// Expected: Shifts are restored, uppercase reuses them, Unicode is not aliased,
//       and both raw encodings deliver identical extended make/break pairs.
#[test]
fn input_preserves_shift_state_and_distinguishes_unicode_from_raw_extended_keys() {
    let (result, events) = run_server_test(
        SharedFramebuffer::new(2, 2, 0),
        None,
        None,
        |mut stream, _, _| {
            handshake(&mut stream, rfb::PROTOCOL_VERSION_38);
            send_key_event(&mut stream, true, 0xffe1);
            send_key_event(&mut stream, true, 0xffe2);
            send_key_event(&mut stream, true, b'a'.into());
            send_key_event(&mut stream, false, b'a'.into());
            send_key_event(&mut stream, true, b'A'.into());
            send_key_event(&mut stream, false, b'A'.into());
            send_key_event(&mut stream, false, 0xffe1);
            send_key_event(&mut stream, false, 0xffe2);
            send_key_event(&mut stream, true, 0x0100_0061);
            send_key_event(&mut stream, false, 0x0100_0061);
            for code in [0x9d, 0xe01d] {
                send_qemu_key_event(&mut stream, true, code);
                send_qemu_key_event(&mut stream, false, code);
            }
        },
    );
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        events,
        [
            InputEvent::Key(0x2a, true),
            InputEvent::Key(0x36, true),
            InputEvent::Key(0x2a, false),
            InputEvent::Key(0x36, false),
            InputEvent::Key(0x1e, true),
            InputEvent::Key(0x2a, true),
            InputEvent::Key(0x36, true),
            InputEvent::Key(0x1e, false),
            InputEvent::Key(0x1e, true),
            InputEvent::Key(0x1e, false),
            InputEvent::Key(0x2a, false),
            InputEvent::Key(0x36, false),
            InputEvent::Key(0xe01d, true),
            InputEvent::Key(0xe01d, false),
            InputEvent::Key(0xe01d, true),
            InputEvent::Key(0xe01d, false),
        ]
    );
}

// Test: Lose a device dirty broadcast after a full frame and change a pixel
//       outside the reported dirty tile.
// Expected: The missed-broadcast flag forces exact full recovery, is consumed,
//       and a subsequent reported tile sends only its own complete pixel data.
#[test]
fn missed_dirty_broadcast_recovers_full_frame_then_resumes_partial_updates() {
    let (send, recv) = async_channel::bounded(4);
    let missed = Arc::new(AtomicBool::new(false));
    let client_missed = missed.clone();
    let (result, events) = run_server_test(
        SharedFramebuffer::new(32, 16, pixel(0x11, 0x22, 0x33)),
        Some(recv),
        Some(missed),
        move |mut stream, fb, mut updater| {
            handshake(&mut stream, rfb::PROTOCOL_VERSION_38);
            send_framebuffer_update_request(&mut stream, &mut updater, false, 32, 16);
            assert_eq!(read_framebuffer_update(&mut stream).len(), 1);
            fb.set(31, 15, pixel(0xaa, 0xbb, 0xcc));
            send.try_send(Arc::new(vec![video_core::DirtyRect {
                left: 0,
                top: 0,
                right: 16,
                bottom: 16,
            }]))
            .unwrap();
            client_missed.store(true, std::sync::atomic::Ordering::Relaxed);
            send_framebuffer_update_request(&mut stream, &mut updater, true, 32, 16);
            let recovered = read_framebuffer_update(&mut stream);
            assert_eq!(recovered.len(), 1);
            assert_eq!(
                (
                    recovered[0].header.width.get(),
                    recovered[0].header.height.get()
                ),
                (32, 16)
            );
            let mut expected = vec![pixel(0x11, 0x22, 0x33); 32 * 16];
            expected[511] = pixel(0xaa, 0xbb, 0xcc);
            assert_eq!(recovered[0].payload, expected.as_bytes());
            assert!(!client_missed.load(std::sync::atomic::Ordering::Relaxed));

            fb.set(0, 0, pixel(0x44, 0x55, 0x66));
            send.try_send(Arc::new(vec![video_core::DirtyRect {
                left: 0,
                top: 0,
                right: 1,
                bottom: 1,
            }]))
            .unwrap();
            send_framebuffer_update_request(&mut stream, &mut updater, true, 32, 16);
            let partial = read_framebuffer_update(&mut stream);
            assert_eq!(partial.len(), 1);
            assert_eq!(
                (
                    partial[0].header.x.get(),
                    partial[0].header.y.get(),
                    partial[0].header.width.get(),
                    partial[0].header.height.get(),
                ),
                (0, 0, 16, 16)
            );
            let mut expected = vec![pixel(0x11, 0x22, 0x33); 16 * 16];
            expected[0] = pixel(0x44, 0x55, 0x66);
            assert_eq!(partial[0].payload, expected.as_bytes());
        },
    );
    assert!(result.is_ok(), "{result:?}");
    assert!(events.is_empty());
}

// Test: Keep a device dirty channel open and drive two idle update cycles
//       after the initial frame, with an incremental request pending.
// Expected: No unchanged framebuffer is retransmitted; an invalid message
//       ends the connection without extra bytes or guest input.
#[test]
fn repeated_idle_device_cycles_do_not_retransmit_unchanged_framebuffer() {
    let (dirty_send, dirty_recv) = async_channel::bounded(4);
    dirty_send.try_send(Arc::new(Vec::new())).unwrap();
    let (cycle_send, cycle_recv) = std::sync::mpsc::channel();
    let mut framebuffer = SharedFramebuffer::new(2, 2, pixel(0x11, 0x22, 0x33));
    framebuffer.1 = Some(cycle_send);
    let (result, events) = run_server_test(
        framebuffer,
        Some(dirty_recv),
        None,
        move |mut stream, _, mut updater| {
            handshake(&mut stream, rfb::PROTOCOL_VERSION_38);
            cycle_recv.recv_timeout(Duration::from_secs(5)).unwrap();
            send_framebuffer_update_request(&mut stream, &mut updater, false, 2, 2);
            cycle_recv.recv_timeout(Duration::from_secs(5)).unwrap();
            let initial = read_framebuffer_update(&mut stream);
            assert_eq!(initial.len(), 1);
            assert_eq!(initial[0].payload, [pixel(0x11, 0x22, 0x33); 4].as_bytes());

            // The framebuffer trait acknowledges each cycle, so neither
            // sleeps nor an absent socket response are used for ordering.
            send_framebuffer_update_request(&mut stream, &mut updater, true, 2, 2);
            cycle_recv.recv_timeout(Duration::from_secs(5)).unwrap();
            updater.update();
            cycle_recv.recv_timeout(Duration::from_secs(5)).unwrap();
            stream.write_all(&[0x7f]).unwrap();
            let mut trailing = Vec::new();
            stream.read_to_end(&mut trailing).unwrap();
            drop(dirty_send);
            assert!(
                trailing.is_empty(),
                "unexpected framebuffer bytes: {trailing:?}"
            );
        },
    );
    assert!(matches!(result, Err(Error::UnknownMessage(0x7f))));
    assert!(events.is_empty());
}
