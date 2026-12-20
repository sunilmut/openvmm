// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use futures::FutureExt;
use futures::Stream;
use futures::StreamExt;
use mesh_input::input_pair;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::task::Wake;
use std::task::Waker;
use test_with_tracing::test;

const KEY_A_CODE: u16 = 0x1e;
const KEY_RCTRL_CODE: u16 = 0xe01d;
const KEY_LMETA_CODE: u16 = 0xe05b;

const MOUSE_BTN_LEFT_MIDDLE: u8 = 0x05;
const MOUSE_BTN_RIGHT: u8 = 0x02;
const MOUSE_SAMPLE_X: u16 = 12345;
const MOUSE_SAMPLE_Y: u16 = 54321;
const MOUSE_PEER_X: u16 = 123;
const MOUSE_PEER_Y: u16 = 456;

const KEY_SEQUENCE: [KeyboardData; 5] = [
    KeyboardData {
        code: KEY_A_CODE,
        make: true,
    },
    KeyboardData {
        code: KEY_A_CODE,
        make: true,
    },
    KeyboardData {
        code: KEY_A_CODE,
        make: false,
    },
    KeyboardData {
        code: KEY_RCTRL_CODE,
        make: true,
    },
    KeyboardData {
        code: KEY_RCTRL_CODE,
        make: false,
    },
];

const MOUSE_SEQUENCE: [MouseData; 3] = [
    MouseData {
        button_mask: 0,
        x: 0,
        y: u16::MAX,
    },
    MouseData {
        button_mask: MOUSE_BTN_LEFT_MIDDLE,
        x: u16::MAX,
        y: 0,
    },
    MouseData {
        button_mask: 0,
        x: MOUSE_SAMPLE_X,
        y: MOUSE_SAMPLE_Y,
    },
];

const SERIALIZED_KEYS: [KeyboardData; 2] = [
    KeyboardData {
        code: u16::MAX,
        make: true,
    },
    KeyboardData {
        code: 0,
        make: false,
    },
];

const SERIALIZED_MOUSE_EVENTS: [MouseData; 2] = [
    MouseData {
        button_mask: u8::MAX,
        x: u16::MAX,
        y: 1,
    },
    MouseData {
        button_mask: 0,
        x: 2,
        y: u16::MAX,
    },
];

const fn key_event(code: u16, make: bool) -> KeyboardData {
    KeyboardData { code, make }
}

const fn mouse_event(button_mask: u8, x: u16, y: u16) -> MouseData {
    MouseData { button_mask, x, y }
}

fn assert_key_eq(actual: KeyboardData, expected: KeyboardData) {
    assert_eq!((actual.code, actual.make), (expected.code, expected.make));
}

fn assert_mouse_eq(actual: MouseData, expected: MouseData) {
    assert_eq!(
        (actual.button_mask, actual.x, actual.y),
        (expected.button_mask, expected.x, expected.y)
    );
}

fn roundtrip_mesh<T: MeshPayload + Send + 'static>(value: T) -> T {
    let (bytes, resources) = mesh::Message::new(value).serialize();
    mesh::Message::serialized(&bytes, resources)
        .parse::<T>()
        .unwrap()
}

async fn drain_keys<S: Stream<Item = KeyboardData> + Unpin + ?Sized>(
    source: &mut S,
    expected: &[KeyboardData],
) {
    for &item in expected {
        assert_key_eq(source.next().await.unwrap(), item);
    }
}

async fn drain_mouse<S: Stream<Item = MouseData> + Unpin + ?Sized>(
    source: &mut S,
    expected: &[MouseData],
) {
    for &item in expected {
        assert_mouse_eq(source.next().await.unwrap(), item);
    }
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn make_waker() -> (Arc<WakeCount>, Waker) {
    let count = Arc::new(WakeCount::default());
    let waker = Waker::from(count.clone());
    (count, waker)
}

fn poll_once<S: Stream + Unpin>(stream: &mut S, waker: &Waker) -> Poll<Option<S::Item>> {
    let mut cx = Context::from_waker(waker);
    Pin::new(stream).poll_next(&mut cx)
}

fn assert_poll_key<S: Stream<Item = KeyboardData> + Unpin>(
    stream: &mut S,
    waker: &Waker,
    expected: KeyboardData,
) {
    let Poll::Ready(Some(got)) = poll_once(stream, waker) else {
        panic!("expected queued key event");
    };
    assert_key_eq(got, expected);
}

// Test: Activate independent keyboard sources and drain make/repeat/break.
// Expected: Activation reaches only the matching sink, event order and fields
//           survive boxing, and sender closure preserves queued keystrokes.
#[test]
fn keyboard_activation_and_queued_events() {
    futures::executor::block_on(async {
        let (source, mut sink) = input_pair::<KeyboardData>();
        let mut source = ResolvedInputSource::from(source).0;
        let (mut other_source, other_sink) = input_pair::<KeyboardData>();
        assert!(!sink.is_active() && !other_sink.is_active());
        assert!(source.next().now_or_never().is_none());
        for active in [true, true, false, false, true] {
            source.set_active(active).await;
            assert_eq!(sink.is_active(), active);
            assert!(!other_sink.is_active());
        }
        other_source.set_active(true).await;
        source.set_active(false).await;
        assert!(!sink.is_active() && other_sink.is_active());
        for event in KEY_SEQUENCE {
            sink.send(event);
        }
        drop(sink);
        drain_keys(&mut *source, &KEY_SEQUENCE).await;
        assert!(source.next().await.is_none());
        assert!(other_source.next().now_or_never().is_none());
    });
}

// Test: Deliver absolute mouse positions and buttons through a boxed source.
// Expected: Full-width coordinates and button masks are preserved, activation
//           is acknowledged independently, and closure ends the stream.
#[test]
fn mouse_absolute_coordinates_and_buttons() {
    futures::executor::block_on(async {
        let (source, mut sink) = input_pair::<MouseData>();
        let mut source = ResolvedInputSource::from(source).0;
        source.set_active(true).await;
        assert!(sink.is_active());
        for event in MOUSE_SEQUENCE {
            sink.send(event);
        }
        drain_mouse(&mut *source, &MOUSE_SEQUENCE).await;
        source.set_active(false).await;
        assert!(!sink.is_active());
        drop(sink);
        assert!(source.next().await.is_none());
    });
}

// Test: Serialize a keyboard source with queued input and active state.
// Expected: The decoded boxed source retains FIFO input, controls its sink,
//           accepts later input, and leaves an independent active pair alone.
#[test]
fn serialized_keyboard_source_preserves_queue_and_activation() {
    futures::executor::block_on(async {
        let (mut source, mut sink) = input_pair::<KeyboardData>();
        let (mut peer, peer_sink) = input_pair::<KeyboardData>();
        source.set_active(true).await;
        peer.set_active(true).await;
        for event in SERIALIZED_KEYS {
            sink.send(event);
        }

        let mut source = ResolvedInputSource::from(roundtrip_mesh(source)).0;
        source.set_active(false).await;
        assert!(!sink.is_active() && peer_sink.is_active());
        drain_keys(&mut *source, &SERIALIZED_KEYS).await;
        assert!(source.next().now_or_never().is_none());

        source.set_active(true).await;
        assert!(sink.is_active());
        let trailing = key_event(KEY_LMETA_CODE, false);
        sink.send(trailing);
        drop(sink);
        assert_key_eq(source.next().await.unwrap(), trailing);
        assert!(source.next().await.is_none());
        assert!(peer_sink.is_active() && peer.next().now_or_never().is_none());
    });
}

// Test: Serialize a mouse sink and use it across activation and closure.
// Expected: The decoded sink tracks its source's activation, preserves queued
//           full-width events through closure, and never delivers to a peer.
#[test]
fn serialized_mouse_sink_preserves_destination_and_activation() {
    futures::executor::block_on(async {
        let (mut source, sink) = input_pair::<MouseData>();
        let (mut peer, mut peer_sink) = input_pair::<MouseData>();
        source.set_active(true).await;
        let mut sink = roundtrip_mesh(sink);
        assert!(sink.is_active() && !peer_sink.is_active());

        sink.send(SERIALIZED_MOUSE_EVENTS[0]);
        source.set_active(false).await;
        assert!(!sink.is_active());
        peer.set_active(true).await;
        assert!(peer_sink.is_active() && !sink.is_active());

        sink.send(SERIALIZED_MOUSE_EVENTS[1]);
        let peer_event = mouse_event(MOUSE_BTN_RIGHT, MOUSE_PEER_X, MOUSE_PEER_Y);
        peer_sink.send(peer_event);
        drop(sink);
        drain_mouse(&mut source, &SERIALIZED_MOUSE_EVENTS).await;
        assert!(source.next().await.is_none());
        assert_mouse_eq(peer.next().await.unwrap(), peer_event);
        assert!(peer.next().now_or_never().is_none() && peer_sink.is_active());
    });
}

// Test: Register pending keyboard readers, then send and close one pair.
// Expected: That reader wakes for input and EOF and receives the exact event
//           without waking or consuming input from an independent peer.
#[test]
fn pending_keyboard_reader_wakes_for_input_and_close_without_affecting_peer() {
    let (mut source, mut sink) = input_pair::<KeyboardData>();
    let (mut peer, mut peer_sink) = input_pair::<KeyboardData>();
    let (wakes, waker) = make_waker();
    let (peer_wakes, peer_waker) = make_waker();
    assert!(poll_once(&mut source, &waker).is_pending());
    assert!(poll_once(&mut peer, &peer_waker).is_pending());
    wakes.0.store(0, Ordering::SeqCst);
    peer_wakes.0.store(0, Ordering::SeqCst);

    let first = key_event(KEY_LMETA_CODE, true);
    sink.send(first);
    assert!(wakes.0.swap(0, Ordering::SeqCst) > 0);
    assert_eq!(peer_wakes.0.load(Ordering::SeqCst), 0);
    assert_poll_key(&mut source, &waker, first);
    assert!(poll_once(&mut source, &waker).is_pending());

    wakes.0.store(0, Ordering::SeqCst);
    drop(sink);
    assert!(wakes.0.load(Ordering::SeqCst) > 0);
    assert!(matches!(poll_once(&mut source, &waker), Poll::Ready(None)));
    assert_eq!(peer_wakes.0.load(Ordering::SeqCst), 0);
    assert!(poll_once(&mut peer, &peer_waker).is_pending());

    let peer_key = key_event(KEY_A_CODE, false);
    peer_sink.send(peer_key);
    assert!(peer_wakes.0.load(Ordering::SeqCst) > 0);
    assert_poll_key(&mut peer, &peer_waker, peer_key);
    assert!(poll_once(&mut peer, &peer_waker).is_pending());
}
