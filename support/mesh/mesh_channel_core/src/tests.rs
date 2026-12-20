// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::ChannelErrorKind;
use crate::OneshotReceiver;
use crate::OneshotSender;
use crate::Receiver;
use crate::RecvError;
use crate::Sender;
use crate::TryRecvError;
use crate::channel;
use crate::oneshot;
use futures::StreamExt;
use futures::executor::block_on;
use futures::stream::FusedStream;
use mesh_node::local_node::Port;
use std::future::Future;
use std::pin::Pin;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::task::Wake;
use std::task::Waker;
use test_with_tracing::test;

const LOCAL_BATCH_COUNT: u32 = 20;
const REMOTE_BATCH_BASE: u32 = 100;
const REMOTE_EXTRA_VALUE: u32 = REMOTE_BATCH_BASE + LOCAL_BATCH_COUNT;
const LARGE_PAYLOAD_LEN: usize = 257;
const SAMPLE_BYTES_SHORT: [u8; 4] = [0, 255, 3, 128];
const SAMPLE_ONESHOT_BYTES: [u8; 4] = [0, 255, 42, 128];

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn make_waker_count() -> (Arc<WakeCount>, Waker) {
    let count = Arc::new(WakeCount::default());
    let waker = Waker::from(count.clone());
    (count, waker)
}

fn make_channel_pair<T: 'static + mesh_node::message::MeshField + Send>(
    port_backed: bool,
) -> (Sender<T>, Receiver<T>) {
    let (sender, receiver) = channel::<T>();
    if port_backed {
        (
            Sender::from(Port::from(sender)),
            Receiver::from(Port::from(receiver)),
        )
    } else {
        (sender, receiver)
    }
}

struct DropNotice(Arc<AtomicUsize>);

impl Drop for DropNotice {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

// Test: Bridge two channels with messages already queued on both sides.
// Expected: Existing and future messages arrive in order, and dropping the
//       last upstream sender closes the downstream stream.
#[test]
fn bridges_preserve_queued_messages_and_propagate_closure() {
    block_on(async {
        let (upstream, relay_in) = channel::<u32>();
        let (relay_out, mut downstream) = channel::<u32>();
        relay_out.send(1);
        upstream.send(2);
        relay_in.bridge(relay_out);
        upstream.send(3);
        for expected in [1, 2, 3] {
            assert_eq!(downstream.recv().await.unwrap(), expected);
        }
        drop(upstream);
        assert!(matches!(downstream.recv().await, Err(RecvError::Closed)));

        let (upstream, relay_in) = channel::<u32>();
        let (relay_out, mut downstream) = channel::<u32>();
        relay_out.bridge(relay_in);
        upstream.send(4);
        assert_eq!(downstream.recv().await.unwrap(), 4);
        drop(upstream);
        assert_eq!(downstream.next().await, None);
    });
}

// Test: Reopen a default receiver that starts closed, then repeat after close.
// Expected: Each new sender restores delivery, and final close is visible to
//       both nonblocking receives and the stream interface.
#[test]
fn default_receiver_can_be_reopened_after_closure() {
    block_on(async {
        let mut receiver = Receiver::<u32>::default();
        assert!(matches!(receiver.try_recv(), Err(TryRecvError::Closed)));
        for value in [7, 9] {
            let sender = receiver.sender();
            assert!(!sender.is_closed());
            assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
            sender.send(value);
            assert_eq!(receiver.recv().await.unwrap(), value);
            drop(sender);
            assert_eq!(receiver.next().await, None);
        }
    });
}

// Test: Convert a polled receiver back through a port and close its peer.
// Expected: Port conversion keeps pending reception and later sender closure.
#[test]
fn polled_remote_receiver_roundtrips_without_losing_delivery() {
    block_on(async {
        let (send_port, recv_port) = Port::new_pair();
        let mut receiver = Receiver::<u32>::from(recv_port);
        assert!(futures::poll!(receiver.next()).is_pending());
        let mut receiver = Receiver::<u32>::from(Port::from(receiver));
        let sender = Sender::<u32>::from(send_port);
        assert!(!sender.is_closed());
        sender.send(42);
        assert_eq!(receiver.recv().await.unwrap(), 42);
        drop(receiver);
        assert!(sender.is_closed());
        let closed_port = Port::from(sender);
        assert!(Sender::<u32>::from(closed_port).is_closed());
    });
}

// Test: Send owned values after a receiver closes and abandon queued values.
// Expected: Rejected and unread values are each dropped exactly once.
#[test]
fn abandoned_values_are_released_by_both_channel_types() {
    let drops = Arc::new(AtomicUsize::new(0));
    let (sender, receiver) = channel();
    sender.send(DropNotice(drops.clone()));
    drop(receiver);
    assert!(sender.is_closed());
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    sender.send(DropNotice(drops.clone()));
    assert_eq!(drops.load(Ordering::SeqCst), 2);

    let (sender, receiver) = oneshot();
    assert!(!sender.is_closed());
    drop(receiver);
    assert!(sender.is_closed());
    sender.send(DropNotice(drops.clone()));
    assert_eq!(drops.load(Ordering::SeqCst), 3);

    let (sender, receiver) = oneshot();
    sender.send(DropNotice(drops.clone()));
    drop(receiver);
    assert_eq!(drops.load(Ordering::SeqCst), 4);
}

// Test: Convert oneshot endpoints with open and closed peers through ports.
// Expected: Delivery works before close and later conversions retain closure.
#[test]
fn oneshot_port_conversions_preserve_delivery_and_closed_status() {
    block_on(async {
        let (sender, receiver) = oneshot::<String>();
        let sender = OneshotSender::<String>::from(Port::from(sender));
        assert!(!sender.is_closed());
        sender.send("delivered".into());
        assert_eq!(receiver.await.unwrap(), "delivered");

        let (sender, receiver) = oneshot::<u32>();
        drop(receiver);
        let sender = OneshotSender::<u32>::from(Port::from(sender));
        assert!(sender.is_closed());
        drop(sender);

        let (sender, receiver) = oneshot::<u32>();
        let receiver = OneshotReceiver::<u32>::from(Port::from(receiver));
        assert!(!sender.is_closed());
        drop(receiver);
        assert!(sender.is_closed());
    });
}

// Test: Receive an incompatible encoded payload through each receive API.
// Expected: Corruption reports a typed channel error or stream termination
//       rather than returning an invalid value.
#[test]
fn malformed_payloads_fail_nonblocking_and_stream_receivers() {
    let (sender, receiver) = channel::<String>();
    let mut receiver = Receiver::<u32>::from(Port::from(receiver));
    sender.send("not an integer".into());
    let error = match receiver.try_recv() {
        Err(TryRecvError::Error(error)) => error,
        _ => panic!("expected channel error"),
    };
    assert!(matches!(error.kind(), ChannelErrorKind::NodeFailure));
    assert!(std::error::Error::source(&error).is_some());

    block_on(async {
        let (sender, receiver) = channel::<String>();
        let mut receiver = Receiver::<u32>::from(Port::from(receiver));
        sender.send("not an integer".into());
        assert_eq!(receiver.next().await, None);
    });
}

// Test: Close local and port-backed senders before draining queued messages,
//       with and without converting the closed receiver through a port.
// Expected: Every accepted message arrives in its sender's FIFO order before
//       TryRecvError::Closed is reported.
#[test]
fn queued_messages_survive_last_sender_close_and_receiver_conversion() {
    let total = (LOCAL_BATCH_COUNT * 2 + 1) as usize;
    for convert_receiver in [false, true] {
        let (sender, receiver) = channel::<u32>();
        let port_sender = Sender::<u32>::from(Port::from(sender.clone()));
        for value in 0..LOCAL_BATCH_COUNT {
            sender.send(value);
            port_sender.send(REMOTE_BATCH_BASE + value);
        }
        drop(sender);
        port_sender.send(REMOTE_EXTRA_VALUE);
        drop(port_sender);

        let mut receiver = if convert_receiver {
            Receiver::<u32>::from(Port::from(receiver))
        } else {
            receiver
        };
        let got: Vec<_> = (0..total).map(|_| receiver.try_recv().unwrap()).collect();
        let (local, remote): (Vec<_>, Vec<_>) =
            got.into_iter().partition(|&v| v < REMOTE_BATCH_BASE);
        assert_eq!(local, (0..LOCAL_BATCH_COUNT).collect::<Vec<_>>());
        assert_eq!(
            remote,
            (REMOTE_BATCH_BASE..=REMOTE_EXTRA_VALUE).collect::<Vec<_>>()
        );
        assert!(matches!(receiver.try_recv(), Err(TryRecvError::Closed)));
    }
}

// Test: Cancel a pending receive and register a replacement waker on local
//       and port-backed channels, then send two payloads.
// Expected: Only the replacement waker fires and complete payloads arrive in
//       order without losing data to cancellation.
#[test]
fn cancelled_receive_wakes_replacement_on_delivery() {
    for port_backed in [false, true] {
        let (sender, mut receiver) = make_channel_pair::<Vec<u8>>(port_backed);
        let (old, old_waker) = make_waker_count();
        let (current, current_waker) = make_waker_count();
        assert!(
            pin!(receiver.recv())
                .poll(&mut Context::from_waker(&old_waker))
                .is_pending()
        );
        let mut cx = Context::from_waker(&current_waker);
        assert!(receiver.poll_recv(&mut cx).is_pending());
        let payloads = [SAMPLE_BYTES_SHORT.to_vec(), vec![9; LARGE_PAYLOAD_LEN]];
        for payload in &payloads {
            sender.send(payload.clone());
        }
        assert_eq!(old.0.load(Ordering::SeqCst), 0);
        assert!(current.0.load(Ordering::SeqCst) > 0);
        for expected in payloads {
            assert!(matches!(receiver.poll_recv(&mut cx), Poll::Ready(Ok(a)) if a == expected));
        }
        assert!(receiver.poll_recv(&mut cx).is_pending());
    }
}

// Test: Cancel a pending receive, register a replacement waker on local and
//       port-backed channels, and drop the last sender.
// Expected: Only the replacement waker fires and poll_recv reports Closed.
#[test]
fn cancelled_receive_wakes_replacement_on_close() {
    for port_backed in [false, true] {
        let (sender, mut receiver) = make_channel_pair::<Vec<u8>>(port_backed);
        let (old, old_waker) = make_waker_count();
        let (current, current_waker) = make_waker_count();
        assert!(
            pin!(receiver.recv())
                .poll(&mut Context::from_waker(&old_waker))
                .is_pending()
        );
        let mut cx = Context::from_waker(&current_waker);
        assert!(receiver.poll_recv(&mut cx).is_pending());
        drop(sender);
        assert_eq!(old.0.load(Ordering::SeqCst), 0);
        assert!(current.0.load(Ordering::SeqCst) > 0);
        assert!(matches!(
            receiver.poll_recv(&mut cx),
            Poll::Ready(Err(RecvError::Closed))
        ));
    }
}

// Test: Fail one port-backed sender with an incompatible payload while another
//       local or port-backed sender remains connected.
// Expected: The failed peer closes without terminating healthy reception; the
//       surviving peer delivers boundary values and owns final closure.
#[test]
fn malformed_peer_does_not_close_surviving_sender() {
    for port_backed in [false, true] {
        let (sender, mut receiver) = channel::<u32>();
        let malformed = Sender::<String>::from(Port::from(sender.clone()));
        let survivor = if port_backed {
            Sender::from(Port::from(sender))
        } else {
            sender
        };
        assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
        malformed.send("wrong wire type".into());
        assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
        assert!(malformed.is_closed());
        assert!(!survivor.is_closed());
        assert!(!receiver.is_terminated());
        for value in [0, u32::MAX] {
            survivor.send(value);
        }
        assert_eq!(receiver.try_recv().unwrap(), 0);
        assert_eq!(receiver.try_recv().unwrap(), u32::MAX);
        assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
        drop(survivor);
        assert!(matches!(receiver.try_recv(), Err(TryRecvError::Closed)));
        assert!(receiver.is_terminated());
    }
}

// Test: Replace the waker awaiting a local or port-backed oneshot before
//       sending a payload.
// Expected: Only the replacement waker fires and the intact payload arrives.
#[test]
fn oneshot_replacement_waker_observes_delivery() {
    for port_backed in [false, true] {
        let (sender, mut receiver) = oneshot::<Vec<u8>>();
        let sender = if port_backed {
            OneshotSender::from(Port::from(sender))
        } else {
            sender
        };
        let (old, old_waker) = make_waker_count();
        let (current, current_waker) = make_waker_count();
        assert!(
            Pin::new(&mut receiver)
                .poll(&mut Context::from_waker(&old_waker))
                .is_pending()
        );
        let mut cx = Context::from_waker(&current_waker);
        assert!(Pin::new(&mut receiver).poll(&mut cx).is_pending());
        let expected = SAMPLE_ONESHOT_BYTES.to_vec();
        sender.send(expected.clone());
        assert_eq!(old.0.load(Ordering::SeqCst), 0);
        assert!(current.0.load(Ordering::SeqCst) > 0);
        assert!(
            matches!(Pin::new(&mut receiver).poll(&mut cx), Poll::Ready(Ok(a)) if a == expected)
        );
    }
}

// Test: Replace the waker awaiting a local or port-backed oneshot before
//       dropping the sender.
// Expected: Only the replacement waker fires and the receiver observes Closed.
#[test]
fn oneshot_replacement_waker_observes_cancellation() {
    for port_backed in [false, true] {
        let (sender, mut receiver) = oneshot::<Vec<u8>>();
        let sender = if port_backed {
            OneshotSender::from(Port::from(sender))
        } else {
            sender
        };
        let (old, old_waker) = make_waker_count();
        let (current, current_waker) = make_waker_count();
        assert!(
            Pin::new(&mut receiver)
                .poll(&mut Context::from_waker(&old_waker))
                .is_pending()
        );
        let mut cx = Context::from_waker(&current_waker);
        assert!(Pin::new(&mut receiver).poll(&mut cx).is_pending());
        drop(sender);
        assert_eq!(old.0.load(Ordering::SeqCst), 0);
        assert!(current.0.load(Ordering::SeqCst) > 0);
        assert!(matches!(
            Pin::new(&mut receiver).poll(&mut cx),
            Poll::Ready(Err(RecvError::Closed))
        ));
    }
}
