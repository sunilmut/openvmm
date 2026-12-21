// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for bounded dirty-rect broadcast backpressure and closure.

use super::*;

type DirtyRecv = async_channel::Receiver<Arc<Vec<DirtyRect>>>;

fn dirty_rect(left: i32) -> Arc<Vec<DirtyRect>> {
    Arc::new(vec![DirtyRect {
        left,
        top: 0,
        right: left + 16,
        bottom: 16,
    }])
}

fn assert_rects(rects: &[DirtyRect], left: i32) {
    assert_eq!(rects.len(), 1);
    assert_eq!(
        (rects[0].left, rects[0].top, rects[0].right, rects[0].bottom),
        (left, 0, left + 16, 16)
    );
}

struct BroadcastFixture {
    server: MultiClientServer<TcpListener>,
    dirty_send: mesh::Sender<Vec<DirtyRect>>,
    slow_recv: DirtyRecv,
    fast_recv: DirtyRecv,
    slow_missed: Arc<AtomicBool>,
    fast_missed: Arc<AtomicBool>,
}

fn setup_broadcast(driver: &(impl pal_async::driver::Driver + ?Sized)) -> BroadcastFixture {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let memory = alloc_shared_memory(FRAMEBUFFER_SIZE, "vnc-broadcast-test").unwrap();
    let (_framebuffer, access) = framebuffer::framebuffer(memory, FRAMEBUFFER_SIZE, 0).unwrap();
    let (input_send, _input_recv) = mesh::channel();
    let (dirty_send, dirty_recv) = mesh::channel();
    let (slow_send, slow_recv) = async_channel::bounded(1);
    let (fast_send, fast_recv) = async_channel::bounded(1);
    let slow_missed = Arc::new(AtomicBool::new(false));
    let fast_missed = Arc::new(AtomicBool::new(false));
    slow_send.try_send(dirty_rect(0)).unwrap();
    let server = MultiClientServer {
        listener: PolledSocket::new(driver, listener).unwrap(),
        view: Arc::new(Mutex::new(ViewWrapper(access.view().unwrap()))),
        input_send,
        dirty_recv: Some(dirty_recv),
        dirty_senders: vec![
            ClientDirtySender {
                id: 1,
                sender: slow_send,
                missed_dirty: slow_missed.clone(),
            },
            ClientDirtySender {
                id: 2,
                sender: fast_send,
                missed_dirty: fast_missed.clone(),
            },
        ],
        clients: unicycle::FuturesUnordered::new(),
        abort_senders: Vec::new(),
        next_client_id: 3,
        max_clients: 2,
        evict_oldest: false,
    };
    BroadcastFixture {
        server,
        dirty_send,
        slow_recv,
        fast_recv,
        slow_missed,
        fast_missed,
    }
}

fn assert_drained(recv: &DirtyRecv, left: i32, closed: bool) {
    assert_rects(&recv.try_recv().unwrap(), left);
    if closed {
        assert!(matches!(
            recv.try_recv(),
            Err(async_channel::TryRecvError::Closed)
        ));
    } else {
        assert!(matches!(
            recv.try_recv(),
            Err(async_channel::TryRecvError::Empty)
        ));
    }
}

// Test: Broadcast to full/ready bounded channels, recover the slow channel,
//       and close the upstream dirty source with one final update queued.
// Expected: Backpressure marks only the slow subscriber; both recover and
//       drain the final update before closing without spurious misses.
#[test]
fn bounded_dirty_broadcast_signals_missed_updates_and_recovers_without_blocking() {
    block_with_io(async |driver| {
        let mut f = setup_broadcast(&driver);
        f.dirty_send.send((*dirty_rect(16)).clone());
        assert!(f.server.process(&driver).now_or_never().is_none());
        assert_rects(&f.slow_recv.try_recv().unwrap(), 0);
        assert_rects(&f.fast_recv.try_recv().unwrap(), 16);
        assert!(f.slow_missed.swap(false, Ordering::Relaxed));
        assert!(!f.fast_missed.load(Ordering::Relaxed));
        f.dirty_send.send((*dirty_rect(32)).clone());
        assert!(f.server.process(&driver).now_or_never().is_none());
        for recv in [&f.slow_recv, &f.fast_recv] {
            assert_drained(recv, 32, false);
        }
        assert!(!f.slow_missed.load(Ordering::Relaxed) && !f.fast_missed.load(Ordering::Relaxed));
        f.dirty_send.send((*dirty_rect(48)).clone());
        drop(f.dirty_send);
        assert!(f.server.process(&driver).now_or_never().is_none());
        for recv in [&f.slow_recv, &f.fast_recv] {
            assert_drained(recv, 48, true);
        }
        assert!(!f.slow_missed.load(Ordering::Relaxed) && !f.fast_missed.load(Ordering::Relaxed));
    });
}
