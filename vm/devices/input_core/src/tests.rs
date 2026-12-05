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

// Test: Activate independent keyboard sources and drain make/repeat/break events.
// Expected: Activation reaches only the matching sink; event order and fields
//       survive boxing, and sender closure does not discard queued keystrokes.
#[test]
fn keyboard_activation_and_queued_events() {
    futures::executor::block_on(async {
        let (source, mut sink) = input_pair::<KeyboardData>();
        let mut source = ResolvedInputSource::from(source).0;
        let (mut other_source, other_sink) = input_pair::<KeyboardData>();
        assert!(!sink.is_active());
        assert!(!other_sink.is_active());
        assert!(source.next().now_or_never().is_none());
        for active in [true, true, false, false, true] {
            source.set_active(active).await;
            assert_eq!(sink.is_active(), active);
            assert!(!other_sink.is_active());
        }
        other_source.set_active(true).await;
        source.set_active(false).await;
        assert!(!sink.is_active());
        assert!(other_sink.is_active());
        let events = [
            KeyboardData {
                code: 0x1e,
                make: true,
            },
            KeyboardData {
                code: 0x1e,
                make: true,
            },
            KeyboardData {
                code: 0x1e,
                make: false,
            },
            KeyboardData {
                code: 0xe01d,
                make: true,
            },
            KeyboardData {
                code: 0xe01d,
                make: false,
            },
        ];
        for event in events {
            sink.send(event);
        }
        drop(sink);
        for expected in events {
            let actual = source.next().await.unwrap();
            assert_eq!((actual.code, actual.make), (expected.code, expected.make));
        }
        assert!(source.next().await.is_none());
        assert!(other_source.next().now_or_never().is_none());
    });
}

// Test: Deliver absolute mouse positions and button transitions through a boxed source.
// Expected: Full-width coordinates and button combinations are preserved,
//       independent activation remains acknowledged and closure ends the stream.
#[test]
fn mouse_absolute_coordinates_and_buttons() {
    futures::executor::block_on(async {
        let (source, mut sink) = input_pair::<MouseData>();
        let mut source = ResolvedInputSource::from(source).0;
        source.set_active(true).await;
        assert!(sink.is_active());
        let events = [
            MouseData {
                button_mask: 0,
                x: 0,
                y: u16::MAX,
            },
            MouseData {
                button_mask: 5,
                x: u16::MAX,
                y: 0,
            },
            MouseData {
                button_mask: 0,
                x: 12345,
                y: 54321,
            },
        ];
        for event in events {
            sink.send(event);
        }
        for expected in events {
            let actual = source.next().await.unwrap();
            assert_eq!(
                (actual.button_mask, actual.x, actual.y),
                (expected.button_mask, expected.x, expected.y)
            );
        }
        source.set_active(false).await;
        assert!(!sink.is_active());
        drop(sink);
        assert!(source.next().await.is_none());
    });
}

// Test: Serialize a keyboard source with queued input and acknowledged activation.
// Expected: The decoded boxed source retains FIFO input, controls its original
//       sink, accepts later input, and leaves an independent active pair alone.
#[test]
fn serialized_keyboard_source_preserves_queue_and_activation() {
    futures::executor::block_on(async {
        let (mut source, mut sink) = input_pair::<KeyboardData>();
        let (mut peer, peer_sink) = input_pair::<KeyboardData>();
        source.set_active(true).await;
        peer.set_active(true).await;
        sink.send(KeyboardData {
            code: u16::MAX,
            make: true,
        });
        sink.send(KeyboardData {
            code: 0,
            make: false,
        });

        let (bytes, resources) = mesh::Message::new(source).serialize();
        let source = mesh::Message::serialized(&bytes, resources)
            .parse::<mesh_input::MeshInputSource<KeyboardData>>()
            .unwrap();
        let mut source = ResolvedInputSource::from(source).0;
        source.set_active(false).await;
        assert!(!sink.is_active());
        assert!(peer_sink.is_active());
        for expected in [(u16::MAX, true), (0, false)] {
            let actual = source.next().await.unwrap();
            assert_eq!((actual.code, actual.make), expected);
        }
        assert!(source.next().now_or_never().is_none());
        source.set_active(true).await;
        assert!(sink.is_active());
        sink.send(KeyboardData {
            code: 0xe05b,
            make: false,
        });
        drop(sink);
        let actual = source.next().await.unwrap();
        assert_eq!((actual.code, actual.make), (0xe05b, false));
        assert!(source.next().await.is_none());
        assert!(peer_sink.is_active());
        assert!(peer.next().now_or_never().is_none());
    });
}

// Test: Serialize a mouse sink and use it across activation changes and closure.
// Expected: The decoded sink observes its source's activation, preserves queued
//       full-width events through closure, and cannot deliver them to a peer.
#[test]
fn serialized_mouse_sink_preserves_destination_and_activation() {
    futures::executor::block_on(async {
        let (mut source, sink) = input_pair::<MouseData>();
        let (mut peer, mut peer_sink) = input_pair::<MouseData>();
        source.set_active(true).await;
        let (bytes, resources) = mesh::Message::new(sink).serialize();
        let mut sink = mesh::Message::serialized(&bytes, resources)
            .parse::<mesh_input::MeshInputSink<MouseData>>()
            .unwrap();
        assert!(sink.is_active());
        assert!(!peer_sink.is_active());
        sink.send(MouseData {
            button_mask: u8::MAX,
            x: u16::MAX,
            y: 1,
        });
        source.set_active(false).await;
        assert!(!sink.is_active());
        peer.set_active(true).await;
        assert!(peer_sink.is_active());
        assert!(!sink.is_active());
        sink.send(MouseData {
            button_mask: 0,
            x: 2,
            y: u16::MAX,
        });
        peer_sink.send(MouseData {
            button_mask: 2,
            x: 123,
            y: 456,
        });
        drop(sink);
        for expected in [(u8::MAX, u16::MAX, 1), (0, 2, u16::MAX)] {
            let actual = source.next().await.unwrap();
            assert_eq!((actual.button_mask, actual.x, actual.y), expected);
        }
        assert!(source.next().await.is_none());
        let actual = peer.next().await.unwrap();
        assert_eq!((actual.button_mask, actual.x, actual.y), (2, 123, 456));
        assert!(peer.next().now_or_never().is_none());
        assert!(peer_sink.is_active());
    });
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

// Test: Register pending keyboard readers, then send and close one input pair.
// Expected: That reader is woken for both input and EOF, receives the exact event,
//       and neither wakes nor consumes input from the independently polled peer.
#[test]
fn pending_keyboard_reader_wakes_for_input_and_close_without_affecting_peer() {
    let (mut source, mut sink) = input_pair::<KeyboardData>();
    let (mut peer, mut peer_sink) = input_pair::<KeyboardData>();
    let wakes = Arc::new(WakeCount::default());
    let peer_wakes = Arc::new(WakeCount::default());
    let waker = Waker::from(wakes.clone());
    let peer_waker = Waker::from(peer_wakes.clone());
    let mut cx = Context::from_waker(&waker);
    let mut peer_cx = Context::from_waker(&peer_waker);
    assert!(Pin::new(&mut source).poll_next(&mut cx).is_pending());
    assert!(Pin::new(&mut peer).poll_next(&mut peer_cx).is_pending());
    wakes.0.store(0, Ordering::SeqCst);
    peer_wakes.0.store(0, Ordering::SeqCst);

    sink.send(KeyboardData {
        code: 0xe05b,
        make: true,
    });
    assert!(wakes.0.swap(0, Ordering::SeqCst) > 0);
    assert_eq!(peer_wakes.0.load(Ordering::SeqCst), 0);
    assert!(matches!(
        Pin::new(&mut source).poll_next(&mut cx),
        Poll::Ready(Some(KeyboardData {
            code: 0xe05b,
            make: true
        }))
    ));
    assert!(Pin::new(&mut source).poll_next(&mut cx).is_pending());
    wakes.0.store(0, Ordering::SeqCst);
    drop(sink);
    assert!(wakes.0.load(Ordering::SeqCst) > 0);
    assert!(matches!(
        Pin::new(&mut source).poll_next(&mut cx),
        Poll::Ready(None)
    ));
    assert_eq!(peer_wakes.0.load(Ordering::SeqCst), 0);
    assert!(Pin::new(&mut peer).poll_next(&mut peer_cx).is_pending());

    peer_sink.send(KeyboardData {
        code: 0x1e,
        make: false,
    });
    assert!(peer_wakes.0.load(Ordering::SeqCst) > 0);
    assert!(matches!(
        Pin::new(&mut peer).poll_next(&mut peer_cx),
        Poll::Ready(Some(KeyboardData {
            code: 0x1e,
            make: false
        }))
    ));
    assert!(Pin::new(&mut peer).poll_next(&mut peer_cx).is_pending());
}
