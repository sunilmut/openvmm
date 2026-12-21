// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Additional RFB protocol, pixel, input, and update behavior tests.

use super::*;
use test_with_tracing::test;

#[derive(Clone)]
struct SignalingFramebuffer {
    inner: SharedFramebuffer,
    cycle_signal: Option<std::sync::mpsc::Sender<()>>,
}

impl SignalingFramebuffer {
    fn new(width: u16, height: u16, fill: u32) -> Self {
        Self {
            inner: SharedFramebuffer::new(width, height, fill),
            cycle_signal: None,
        }
    }

    fn with_signal(
        width: u16,
        height: u16,
        fill: u32,
        signal: std::sync::mpsc::Sender<()>,
    ) -> Self {
        Self {
            inner: SharedFramebuffer::new(width, height, fill),
            cycle_signal: Some(signal),
        }
    }

    fn set(&self, x: u16, y: u16, color: u32) {
        self.inner.set(x, y, color);
    }

    fn resize(&self, width: u16, height: u16, fill: u32) {
        self.inner.resize(width, height, fill);
    }
}

impl Framebuffer for SignalingFramebuffer {
    fn resolution(&mut self) -> (u16, u16) {
        let resolution = self.inner.resolution();
        if let Some(signal) = &self.cycle_signal {
            signal.send(()).unwrap();
        }
        resolution
    }

    fn read_line(&mut self, line: u16, data: &mut [u8]) {
        self.inner.read_line(line, data);
    }
}

fn send_update_and_notify(
    stream: &mut TcpStream,
    updater: &mut Updater,
    incremental: bool,
    width: u16,
    height: u16,
) {
    send_framebuffer_update_request(stream, incremental, width, height);
    updater.update();
}

fn run_behavior_test<F>(
    fb: SignalingFramebuffer,
    dirty_recv: Option<DirtyRectReceiver>,
    missed_dirty: Option<Arc<AtomicBool>>,
    client: F,
) -> (Result<(), Error>, Vec<InputEvent>)
where
    F: FnOnce(TcpStream, SignalingFramebuffer, Updater) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let input = RecordingInput::new(events.clone());
    let client_fb = fb.clone();
    let client_fb_identity = fb.inner.0.clone();
    let (updater_send, updater_recv) = std::sync::mpsc::channel();

    let client = thread::spawn(move || {
        let stream = TcpStream::connect(addr).unwrap();
        stream.set_nodelay(true).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client(stream, client_fb, updater_recv.recv().unwrap());
    });

    let result = block_with_io(async |driver| -> Result<(), Error> {
        let mut listener = PolledSocket::new(&driver, listener).unwrap();
        let (socket, _) = listener.accept().await.unwrap();
        let socket = PolledSocket::new(&driver, socket.into()).unwrap();
        let mut server = Server::new(
            "test framebuffer".into(),
            socket,
            fb,
            input,
            dirty_recv,
            missed_dirty,
        );
        updater_send.send(server.updater()).unwrap();
        let result = server.run().await;
        let (framebuffer, input) = server.done();
        assert!(Arc::ptr_eq(&framebuffer.inner.0, &client_fb_identity));
        assert!(Arc::ptr_eq(&input.events, &events));
        result
    });

    client.join().unwrap();
    let events = events.lock().clone();
    (result, events)
}

fn read_single_raw_payload(stream: &mut TcpStream, width: u16, height: u16, len: usize) -> Vec<u8> {
    let update: rfb::FramebufferUpdate = read_message(stream);
    assert_eq!(update.message_type, rfb::SC_MESSAGE_TYPE_FRAMEBUFFER_UPDATE);
    assert_eq!(update.rectangle_count.get(), 1);
    let rect: rfb::Rectangle = read_message(stream);
    assert_eq!(
        (
            rect.x.get(),
            rect.y.get(),
            rect.width.get(),
            rect.height.get()
        ),
        (0, 0, width, height)
    );
    assert_eq!(rect.encoding_type.get(), rfb::ENCODING_TYPE_RAW);
    let mut payload = vec![0xa5; len];
    stream.read_exact(&mut payload).unwrap();
    payload
}

fn run_pixel_format_case(bits: u8, endian: u8, maxima: [u16; 3], shifts: [u8; 3], expected: &[u8]) {
    let fb = SignalingFramebuffer::new(4, 1, 0);
    let colors = [
        pixel(255, 0, 0),
        pixel(0, 255, 0),
        pixel(0, 0, 255),
        pixel(255, 255, 255),
    ];
    for (x, color) in colors.into_iter().enumerate() {
        fb.set(x as u16, 0, color);
    }
    let expected = expected.to_vec();
    let (result, events) = run_behavior_test(fb, None, None, move |mut stream, _, mut updater| {
        let init = handshake(&mut stream, rfb::PROTOCOL_VERSION_38);
        let mut req = rfb::SetPixelFormat::new_zeroed();
        req.message_type = rfb::CS_MESSAGE_SET_PIXEL_FORMAT;
        req.pixel_format = init.server_pixel_format;
        let fmt = &mut req.pixel_format;
        fmt.bits_per_pixel = bits;
        fmt.depth = bits;
        fmt.big_endian_flag = endian;
        fmt.red_max = maxima[0].into();
        fmt.green_max = maxima[1].into();
        fmt.blue_max = maxima[2].into();
        fmt.red_shift = shifts[0];
        fmt.green_shift = shifts[1];
        fmt.blue_shift = shifts[2];
        write_message(&mut stream, &req);
        send_update_and_notify(&mut stream, &mut updater, false, 4, 1);
        assert_eq!(
            read_single_raw_payload(&mut stream, 4, 1, expected.len()),
            expected
        );
    });
    assert!(result.is_ok(), "{bits}-bit format: {result:?}");
    assert!(events.is_empty());
}

fn expected_arrow_cursor_payload() -> Vec<u8> {
    // Model the arrow as opaque and white horizontal spans rather than reusing
    // the encoder's packed mask or conversion helper.
    let spans = [
        ([0..2, 0..0], [0..0, 0..0]),
        ([0..3, 0..0], [0..0, 0..0]),
        ([0..4, 0..0], [1..3, 0..0]),
        ([0..5, 0..0], [1..4, 0..0]),
        ([0..6, 0..0], [1..5, 0..0]),
        ([0..7, 0..0], [1..6, 0..0]),
        ([0..8, 0..0], [1..7, 0..0]),
        ([0..9, 0..0], [1..8, 0..0]),
        ([0..10, 0..0], [1..9, 0..0]),
        ([0..11, 0..0], [1..10, 0..0]),
        ([0..12, 0..0], [1..6, 0..0]),
        ([0..8, 0..0], [1..6, 0..0]),
        ([0..8, 0..0], [1..3, 5..7]),
        ([0..3, 5..9], [6..8, 0..0]),
        ([0..2, 5..9], [6..8, 0..0]),
        ([0..1, 6..10], [7..9, 0..0]),
        ([6..10, 0..0], [7..9, 0..0]),
        ([7..9, 0..0], [0..0, 0..0]),
    ];
    let mut payload = Vec::new();
    let mut mask = vec![0; 18 * 3];
    for (y, (opaque, white)) in spans.iter().enumerate() {
        for x in 0..18 {
            let color: u32 = if white.iter().any(|span| span.contains(&x)) {
                0x00ff_ffff
            } else {
                0
            };
            payload.extend_from_slice(&color.to_le_bytes());
            if opaque.iter().any(|span| span.contains(&x)) {
                mask[y * 3 + x / 8] |= 0x80 >> (x % 8);
            }
        }
    }
    payload.extend_from_slice(&mask);
    payload
}

fn assert_zlib_frame(decoder: &mut flate2::Decompress, rectangle: &ReceivedRect, color: u32) {
    assert_eq!(
        (
            rectangle.header.x.get(),
            rectangle.header.y.get(),
            rectangle.header.width.get(),
            rectangle.header.height.get(),
            rectangle.header.encoding_type.get(),
        ),
        (0, 0, 4, 2, rfb::ENCODING_TYPE_ZLIB)
    );
    let declared = u32::from_be_bytes(rectangle.payload[..4].try_into().unwrap()) as usize;
    assert_eq!(declared, rectangle.payload.len() - 4);
    let before_in = decoder.total_in();
    let before_out = decoder.total_out();
    let mut decoded = [0xa5; 4 * 2 * 4 + 1];
    let status = decoder
        .decompress(
            &rectangle.payload[4..],
            &mut decoded,
            flate2::FlushDecompress::Sync,
        )
        .unwrap();
    assert_eq!(status, flate2::Status::Ok);
    assert_eq!(decoder.total_in() - before_in, declared as u64);
    assert_eq!(decoder.total_out() - before_out, 32);
    assert_eq!(&decoded[..32], [color; 8].as_bytes());
    assert_eq!(decoded[32], 0xa5);
}

fn run_rejected_security_type(version: [u8; 12], expected_trailing: &[u8]) {
    let expected = expected_trailing.to_vec();
    let fb = SignalingFramebuffer::new(2, 2, 0);
    let (result, events) = run_behavior_test(fb, None, None, move |mut stream, _, _| {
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
    });
    assert!(matches!(result, Err(Error::UnsupportedSecurityType(2))));
    assert!(events.is_empty());
}

// Test: Negotiate RGB332 and big-endian RGB565 over isolated RFB connections.
// Expected: Exact channel values, byte order, dimensions and payload lengths.
#[test]
fn negotiated_pixel_formats_produce_exact_rgb332_and_big_endian_rgb565_bytes() {
    run_pixel_format_case(8, 0, [7, 7, 3], [5, 2, 0], &[0xe0, 0x1c, 0x03, 0xff]);
    run_pixel_format_case(
        16,
        1,
        [31, 63, 31],
        [11, 5, 0],
        &[0xf8, 0x00, 0x07, 0xe0, 0x00, 0x1f, 0xff, 0xff],
    );
}

// Test: Send unsupported widths, indexed color, oversized channel maxima, and
//       channel shifts overflowing the conversion width.
// Expected: UnsupportedPixelFormat with no framebuffer bytes or guest input.
#[test]
fn malformed_pixel_formats_return_typed_errors_without_input_or_framebuffer_output() {
    let cases: [(u8, fn(&mut rfb::PixelFormat)); 8] = [
        (24, |f| f.bits_per_pixel = 24),
        (32, |f| f.true_color_flag = 0),
        (32, |f| f.red_max = 0x1ff.into()),
        (32, |f| f.green_max = 0x1ff.into()),
        (32, |f| f.blue_max = 0x1ff.into()),
        (32, |f| f.red_shift = 31),
        (32, |f| f.green_shift = 31),
        (32, |f| f.blue_shift = 31),
    ];
    for (expected_bits, configure) in cases {
        let fb = SignalingFramebuffer::new(1, 1, pixel(255, 0, 0));
        let (result, events) = run_behavior_test(fb, None, None, move |mut stream, _, _| {
            let init = handshake(&mut stream, rfb::PROTOCOL_VERSION_38);
            let mut req = rfb::SetPixelFormat::new_zeroed();
            req.message_type = rfb::CS_MESSAGE_SET_PIXEL_FORMAT;
            req.pixel_format = init.server_pixel_format;
            configure(&mut req.pixel_format);
            write_message(&mut stream, &req);
            let mut trailing = Vec::new();
            stream.read_to_end(&mut trailing).unwrap();
            assert!(trailing.is_empty());
        });
        assert!(matches!(result, Err(Error::UnsupportedPixelFormat(b)) if b == expected_bits));
        assert!(events.is_empty());
    }
}

// Test: Negotiate QEMU extended keys, read the acknowledgement, and send A.
// Expected: One empty capability rectangle, then one raw make/break pair.
#[test]
fn qemu_key_capability_acknowledgement_preserves_following_raw_input() {
    let fb = SignalingFramebuffer::new(4, 1, 0);
    let (result, events) = run_behavior_test(fb, None, None, |mut stream, _, _| {
        handshake(&mut stream, rfb::PROTOCOL_VERSION_38);
        let enc = [
            rfb::ENCODING_TYPE_RAW,
            rfb::ENCODING_TYPE_QEMU_EXTENDED_KEY_EVENT,
        ];
        send_set_encodings(&mut stream, &enc);
        let rects = read_framebuffer_update(&mut stream);
        assert_eq!(rects.len(), 1);
        let h = &rects[0].header;
        assert_eq!(
            h.encoding_type.get(),
            rfb::ENCODING_TYPE_QEMU_EXTENDED_KEY_EVENT
        );
        assert_eq!(
            (h.x.get(), h.y.get(), h.width.get(), h.height.get()),
            (0, 0, 0, 0)
        );
        assert!(rects[0].payload.is_empty());
        send_qemu_key_event(&mut stream, true, 0x1e);
        send_qemu_key_event(&mut stream, false, 0x1e);
    });
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        events,
        [InputEvent::Key(0x1e, true), InputEvent::Key(0x1e, false)]
    );
}

// Test: Reject an unsupported protocol version during handshake.
// Expected: UnsupportedVersion preserves offered bytes with no extra output.
#[test]
fn rejected_protocol_version_returns_exact_error_without_trailing_bytes() {
    let fb = SignalingFramebuffer::new(2, 2, 0);
    let (result, events) = run_behavior_test(fb, None, None, |mut stream, _, _| {
        let mut version = [0; 12];
        stream.read_exact(&mut version).unwrap();
        assert_eq!(&version, b"RFB 003.008\n");
        stream.write_all(b"RFB 003.009\n").unwrap();
        let mut trailing = Vec::new();
        stream.read_to_end(&mut trailing).unwrap();
        assert!(trailing.is_empty());
    });
    assert!(matches!(
        result,
        Err(Error::UnsupportedVersion(v)) if v.0 == *b"RFB 003.009\n"
    ));
    assert!(events.is_empty());
}

// Test: Reject unsupported security types in RFB 3.7 and 3.8.
// Expected: UnsupportedSecurityType; only 3.8 sends the failure status word.
#[test]
fn rejected_security_types_send_version_specific_wire_bytes() {
    run_rejected_security_type(*b"RFB 003.007\n", &[]);
    run_rejected_security_type(*b"RFB 003.008\n", &[0, 0, 0, 1]);
}

// Test: Send unknown top-level and QEMU messages or truncate a pointer body.
// Expected: Exact typed error returned and preceding input is preserved.
#[test]
fn rejected_messages_preserve_accepted_input_and_do_not_deliver_partial_input() {
    for message in [vec![0x7f], vec![0xff, 0x7f], vec![5, 3, 0]] {
        let tag = message[0];
        let fb = SignalingFramebuffer::new(3, 3, 0);
        let (result, events) = run_behavior_test(fb, None, None, move |mut stream, _, _| {
            handshake(&mut stream, rfb::PROTOCOL_VERSION_38);
            send_pointer_event(&mut stream, 1, 1, 1);
            stream.write_all(&message).unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            let mut trailing = Vec::new();
            stream.read_to_end(&mut trailing).unwrap();
            assert!(trailing.is_empty());
        });
        match tag {
            5 => assert!(matches!(
                result,
                Err(Error::Io(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof
            )),
            0xff => assert!(matches!(result, Err(Error::UnknownQemuMessage(0x7f)))),
            _ => assert!(matches!(result, Err(Error::UnknownMessage(0x7f)))),
        }
        assert_eq!(events, [InputEvent::Mouse(1, 0x3fff, 0x3fff)]);
    }
}

// Test: Resize an initialized framebuffer without negotiating DesktopSize.
// Expected: ResizeUnsupported closes with no misleading new frame or input.
#[test]
fn resize_without_capability_returns_error_without_new_frame() {
    let fb = SignalingFramebuffer::new(2, 2, 0);
    let (result, events) = run_behavior_test(fb, None, None, |mut stream, fb, mut updater| {
        handshake(&mut stream, rfb::PROTOCOL_VERSION_38);
        send_update_and_notify(&mut stream, &mut updater, false, 2, 2);
        assert_eq!(read_framebuffer_update(&mut stream).len(), 1);
        fb.resize(3, 2, pixel(0xaa, 0xbb, 0xcc));
        send_update_and_notify(&mut stream, &mut updater, true, 3, 2);
        let mut trailing = Vec::new();
        stream.read_to_end(&mut trailing).unwrap();
        assert!(trailing.is_empty());
    });
    assert!(matches!(result, Err(Error::ResizeUnsupported)));
    assert!(events.is_empty());
}

const SHIFT_AND_UNICODE_KEYSYMS: [(bool, u32); 10] = [
    (true, 0xffe1),
    (true, 0xffe2),
    (true, b'a' as u32),
    (false, b'a' as u32),
    (true, b'A' as u32),
    (false, b'A' as u32),
    (false, 0xffe1),
    (false, 0xffe2),
    (true, 0x0100_0061),
    (false, 0x0100_0061),
];

const EXPECTED_SHIFT_AND_EXTENDED_KEYS: [(u16, bool); 16] = [
    (0x2a, true),
    (0x36, true),
    (0x2a, false),
    (0x36, false),
    (0x1e, true),
    (0x2a, true),
    (0x36, true),
    (0x1e, false),
    (0x1e, true),
    (0x1e, false),
    (0x2a, false),
    (0x36, false),
    (0xe01d, true),
    (0xe01d, false),
    (0xe01d, true),
    (0xe01d, false),
];

// Test: Type lowercase with both shifts held, then uppercase; send a Unicode
//       keysym with an ASCII low word and equivalent QEMU E0 encodings.
// Expected: Shifts restore around lowercase, Unicode is ignored, and raw E0
//       encodings deliver identical extended make/break scancodes.
#[test]
fn input_preserves_shift_state_and_distinguishes_unicode_from_raw_extended_keys() {
    let fb = SignalingFramebuffer::new(2, 2, 0);
    let (result, events) = run_behavior_test(fb, None, None, |mut stream, _, _| {
        handshake(&mut stream, rfb::PROTOCOL_VERSION_38);
        for (down, sym) in SHIFT_AND_UNICODE_KEYSYMS {
            send_key_event(&mut stream, down, sym);
        }
        for code in [0x9d, 0xe01d] {
            send_qemu_key_event(&mut stream, true, code);
            send_qemu_key_event(&mut stream, false, code);
        }
    });
    assert!(result.is_ok(), "{result:?}");
    let expected = EXPECTED_SHIFT_AND_EXTENDED_KEYS.map(|(k, d)| InputEvent::Key(k, d));
    assert_eq!(events, expected);
}

fn push_dirty_rect(
    send: &async_channel::Sender<Arc<Vec<video_core::DirtyRect>>>,
    right: i32,
    bottom: i32,
) {
    let rect = video_core::DirtyRect {
        left: 0,
        top: 0,
        right,
        bottom,
    };
    send.try_send(Arc::new(vec![rect])).unwrap();
}

fn assert_missed_broadcast_recovery(
    stream: &mut TcpStream,
    fb: &SignalingFramebuffer,
    updater: &mut Updater,
    send: &async_channel::Sender<Arc<Vec<video_core::DirtyRect>>>,
    missed: &AtomicBool,
) {
    let base = pixel(0x11, 0x22, 0x33);
    handshake(stream, rfb::PROTOCOL_VERSION_38);
    send_update_and_notify(stream, updater, false, 32, 16);
    assert_eq!(read_framebuffer_update(stream).len(), 1);
    fb.set(31, 15, pixel(0xaa, 0xbb, 0xcc));
    push_dirty_rect(send, 16, 16);
    missed.store(true, std::sync::atomic::Ordering::Relaxed);
    send_update_and_notify(stream, updater, true, 32, 16);
    let recovered = read_framebuffer_update(stream);
    assert_eq!(recovered.len(), 1);
    assert_eq!(
        (
            recovered[0].header.width.get(),
            recovered[0].header.height.get()
        ),
        (32, 16)
    );
    let mut expected = vec![base; 32 * 16];
    expected[511] = pixel(0xaa, 0xbb, 0xcc);
    assert_eq!(recovered[0].payload, expected.as_bytes());
    assert!(!missed.load(std::sync::atomic::Ordering::Relaxed));

    fb.set(0, 0, pixel(0x44, 0x55, 0x66));
    push_dirty_rect(send, 1, 1);
    send_update_and_notify(stream, updater, true, 32, 16);
    let partial = read_framebuffer_update(stream);
    assert_eq!(partial.len(), 1);
    let h = &partial[0].header;
    assert_eq!(
        (h.x.get(), h.y.get(), h.width.get(), h.height.get()),
        (0, 0, 16, 16)
    );
    let mut expected = vec![base; 16 * 16];
    expected[0] = pixel(0x44, 0x55, 0x66);
    assert_eq!(partial[0].payload, expected.as_bytes());
}

// Test: Lose a device dirty broadcast after a full frame and change a pixel
//       outside the reported dirty tile.
// Expected: Missed flag forces full recovery, clears itself, and subsequent
//       device dirty notifications resume partial updates.
#[test]
fn missed_dirty_broadcast_recovers_full_frame_then_resumes_partial_updates() {
    let (send, recv) = async_channel::bounded(4);
    let missed = Arc::new(AtomicBool::new(false));
    let client_missed = missed.clone();
    let fb = SignalingFramebuffer::new(32, 16, pixel(0x11, 0x22, 0x33));
    let (result, events) =
        run_behavior_test(fb, Some(recv), Some(missed), move |mut s, fb, mut u| {
            assert_missed_broadcast_recovery(&mut s, &fb, &mut u, &send, &client_missed);
        });
    assert!(result.is_ok(), "{result:?}");
    assert!(events.is_empty());
}

// Test: Keep a device dirty channel open and drive two idle update cycles
//       after the initial frame with an incremental request pending.
// Expected: No unchanged framebuffer is retransmitted before invalid message.
#[test]
#[ignore = "product bug: idle device collect_dirty skips swap before commit, causing full retransmit"]
fn repeated_idle_device_cycles_do_not_retransmit_unchanged_framebuffer() {
    let (dirty_send, dirty_recv) = async_channel::bounded(4);
    dirty_send.try_send(Arc::new(Vec::new())).unwrap();
    let (cycle_send, cycle_recv) = std::sync::mpsc::channel();
    let color = pixel(0x11, 0x22, 0x33);
    let fb = SignalingFramebuffer::with_signal(2, 2, color, cycle_send);
    let (result, events) = run_behavior_test(fb, Some(dirty_recv), None, move |mut s, _, mut u| {
        handshake(&mut s, rfb::PROTOCOL_VERSION_38);
        cycle_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        send_update_and_notify(&mut s, &mut u, false, 2, 2);
        cycle_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        let initial = read_framebuffer_update(&mut s);
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].payload, [color; 4].as_bytes());
        send_update_and_notify(&mut s, &mut u, true, 2, 2);
        cycle_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        u.update();
        cycle_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        s.write_all(&[0x7f]).unwrap();
        let mut trailing = Vec::new();
        s.read_to_end(&mut trailing).unwrap();
        drop(dirty_send);
        assert!(trailing.is_empty(), "unexpected bytes: {trailing:?}");
    });
    assert!(matches!(result, Err(Error::UnknownMessage(0x7f))));
    assert!(events.is_empty());
}

// Test: Negotiate a software cursor and two successive zlib updates.
// Expected: Cursor pixels and mask match the 18x18 arrow, and one continuous
//       zlib decoder decodes both frames without resending the cursor.
#[test]
fn cursor_payload_and_continuous_zlib_stream_decode_two_frames() {
    let fb = SignalingFramebuffer::new(4, 2, pixel(0x10, 0x20, 0x30));
    let (result, events) = run_behavior_test(fb, None, None, |mut stream, fb, mut updater| {
        handshake(&mut stream, rfb::PROTOCOL_VERSION_38);
        send_set_encodings(
            &mut stream,
            &[rfb::ENCODING_TYPE_ZLIB, rfb::ENCODING_TYPE_CURSOR],
        );
        send_update_and_notify(&mut stream, &mut updater, false, 4, 2);
        let first = read_framebuffer_update(&mut stream);
        assert_eq!(first.len(), 2);
        assert_eq!((first[0].header.x.get(), first[0].header.y.get()), (0, 0));
        assert_eq!(first[0].payload, expected_arrow_cursor_payload());
        let mut decoder = flate2::Decompress::new(true);
        assert_zlib_frame(&mut decoder, &first[1], pixel(0x10, 0x20, 0x30));
        fb.resize(4, 2, pixel(0xaa, 0xbb, 0xcc));
        send_update_and_notify(&mut stream, &mut updater, false, 4, 2);
        let second = read_framebuffer_update(&mut stream);
        assert_eq!(second.len(), 1);
        assert_zlib_frame(&mut decoder, &second[0], pixel(0xaa, 0xbb, 0xcc));
    });
    assert!(result.is_ok(), "{result:?}");
    assert!(events.is_empty());
}
