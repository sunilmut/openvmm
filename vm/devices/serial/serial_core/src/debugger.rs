// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Debugger-mode serial relay.

use crate::SerialIo;
use futures::AsyncRead;
use futures::AsyncWrite;
use futures::future::poll_fn;
use inspect::InspectMut;
use pal_async::driver::Driver;
use pal_async::task::Spawn;
use pal_async::task::Task;
use pal_async::timer::Instant;
use pal_async::timer::PolledTimer;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use std::time::Duration;

const RX_RING_CAP: usize = 16 * 1024;
const TX_RING_CAP: usize = 16 * 1024;
const PUMP_CHUNK: usize = 1024;

/// How often the pump is allowed to drain (and drop from) an already-full RX
/// ring.
///
/// Once the guest stops draining and the RX ring fills, the pump must keep
/// reading the backend so the debugger transport never deadlocks, dropping the
/// newest bytes that do not fit. Doing that as fast as an always-ready backend
/// can supply data burns CPU for no benefit, so while the ring stays full the
/// pump only drains once per this interval. This bounds the wasted CPU without
/// changing the drop-newest / never-backpressure-the-guest semantics: bytes are
/// still dropped when the ring is full, the transport is still drained, and the
/// pump resumes draining at full speed the instant the device frees ring space.
const PUMP_DRAIN_THROTTLE: Duration = Duration::from_millis(1);

/// Maximum number of productive pump iterations in a single poll before the pump
/// yields back to the executor.
///
/// This bounds how long the pump runs in one poll so that a fast, always-ready
/// backend cannot monopolize the executor. In particular, once the guest stops
/// draining and the RX ring fills, the pump must keep reading (and dropping) the
/// backend to avoid deadlocking the debugger transport; this budget ensures it
/// does so cooperatively rather than spinning without ever yielding. It is a
/// scheduler-safety guard, not a KD rate limiter (a genuine throttle is future
/// work); a backend that is synchronously always-ready can still consume CPU.
const PUMP_POLL_BUDGET: u32 = 256;

/// A [`SerialIo`] adapter for WinDbg / KD-over-serial debugger mode.
///
/// The relay keeps the wrapped backend continuously drained from an independent
/// pump task and never applies guest-visible backpressure. If either bounded
/// relay ring fills, the newest bytes that do not fit are dropped.
///
/// Because writes are accepted into a lossy relay, `poll_write` always reports
/// the full write as accepted and `poll_flush`/`poll_close` do not guarantee the
/// bytes reached the real backend. `poll_connect`/`poll_disconnect` assume a
/// single consumer (the serial emulator, which waits on only one of them at a
/// time).
pub struct DebuggerRelay {
    inner: Arc<Mutex<Inner>>,
    _pump: Task<()>,
}

struct Inner {
    rx: RingBuf,
    tx: RingBuf,
    connected: bool,
    eof: bool,
    device_rx_waker: Option<Waker>,
    device_conn_waker: Option<Waker>,
    pump_waker: Option<Waker>,
    rx_dropped: u64,
    tx_dropped: u64,
}

struct RingBuf {
    buf: VecDeque<u8>,
    cap: usize,
}

#[derive(Default)]
struct WakeList(Vec<Waker>);

impl DebuggerRelay {
    /// Wraps `inner`, spawning a pump task on `driver` to relay data in both
    /// directions. `name` labels the spawned task for diagnostics.
    pub fn new(driver: impl Spawn + Driver, name: &str, inner: Box<dyn SerialIo>) -> Self {
        let connected = inner.is_connected();
        let shared = Arc::new(Mutex::new(Inner {
            rx: RingBuf::new(RX_RING_CAP),
            tx: RingBuf::new(TX_RING_CAP),
            connected,
            eof: !connected,
            device_rx_waker: None,
            device_conn_waker: None,
            pump_waker: None,
            rx_dropped: 0,
            tx_dropped: 0,
        }));

        let pump_shared = shared.clone();
        let timer = PolledTimer::new(&driver);
        let task_name = format!("{name}-serial-debugger-relay");
        let pump = driver.spawn(task_name, async move {
            run_pump(inner, pump_shared, Some(timer)).await;
        });

        Self {
            inner: shared,
            _pump: pump,
        }
    }
}

/// Wraps `io` in a [`DebuggerRelay`] (spawning a pump task on `driver`) when
/// `debugger_mode` is set, otherwise returns `io` unchanged.
///
/// Shared by the serial device resolvers so the wrapping logic lives in one
/// place.
pub fn apply_debugger_mode(
    debugger_mode: bool,
    driver: impl Spawn + Driver,
    name: &str,
    io: Box<dyn SerialIo>,
) -> Box<dyn SerialIo> {
    if debugger_mode {
        Box::new(DebuggerRelay::new(driver, name, io))
    } else {
        io
    }
}

impl RingBuf {
    fn new(cap: usize) -> Self {
        Self {
            buf: VecDeque::new(),
            cap,
        }
    }

    fn len(&self) -> usize {
        self.buf.len()
    }

    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn is_full(&self) -> bool {
        self.buf.len() >= self.cap
    }

    fn clear(&mut self) -> usize {
        let len = self.buf.len();
        self.buf.clear();
        len
    }

    fn push_drop_newest(&mut self, data: &[u8]) -> usize {
        let available = self.cap.saturating_sub(self.buf.len());
        let accepted = available.min(data.len());
        self.buf.extend(&data[..accepted]);
        data.len() - accepted
    }

    fn pop_into(&mut self, buf: &mut [u8]) -> usize {
        let n = buf.len().min(self.buf.len());
        for (dst, src) in buf.iter_mut().zip(self.buf.drain(..n)) {
            *dst = src;
        }
        n
    }

    fn copy_front(&self, buf: &mut [u8]) -> usize {
        let n = buf.len().min(self.buf.len());
        for (dst, src) in buf.iter_mut().zip(self.buf.iter().copied().take(n)) {
            *dst = src;
        }
        n
    }

    fn pop_front(&mut self, n: usize) {
        let n = n.min(self.buf.len());
        drop(self.buf.drain(..n));
    }
}

impl WakeList {
    fn take(&mut self, waker: &mut Option<Waker>) {
        if let Some(waker) = waker.take() {
            self.0.push(waker);
        }
    }

    fn wake(self) {
        for waker in self.0 {
            waker.wake();
        }
    }
}

impl Inner {
    fn connect(&mut self, wakes: &mut WakeList) -> bool {
        let changed = !self.connected || self.eof;
        self.connected = true;
        self.eof = false;
        if changed {
            wakes.take(&mut self.device_conn_waker);
            wakes.take(&mut self.device_rx_waker);
        }
        changed
    }

    fn disconnect(&mut self, wakes: &mut WakeList) -> bool {
        let was_connected = self.connected;
        let eof_changed = self.rx.is_empty() && !self.eof;
        self.connected = false;
        if self.rx.is_empty() {
            self.eof = true;
        }
        if was_connected {
            wakes.take(&mut self.device_conn_waker);
        }
        if was_connected || eof_changed {
            wakes.take(&mut self.device_rx_waker);
        }
        was_connected || eof_changed
    }

    fn wake_rx(&mut self, wakes: &mut WakeList) {
        wakes.take(&mut self.device_rx_waker);
    }

    fn wake_pump(&mut self, wakes: &mut WakeList) {
        wakes.take(&mut self.pump_waker);
    }
}

async fn run_pump(
    mut inner: Box<dyn SerialIo>,
    shared: Arc<Mutex<Inner>>,
    mut throttle: Option<PolledTimer>,
) {
    let mut rx_buf = [0; PUMP_CHUNK];
    let mut tx_buf = [0; PUMP_CHUNK];
    // The earliest time the pump may drain an already-full RX ring again. See
    // [`PUMP_DRAIN_THROTTLE`].
    let mut rx_next_drain: Option<Instant> = None;

    poll_fn(move |cx| {
        let mut budget = PUMP_POLL_BUDGET;
        loop {
            let mut made_progress = false;

            if !shared.lock().connected {
                match inner.poll_connect(cx) {
                    Poll::Ready(Ok(())) => {
                        let mut wakes = WakeList::default();
                        made_progress |= shared.lock().connect(&mut wakes);
                        wakes.wake();
                    }
                    Poll::Ready(Err(_)) => {
                        let mut wakes = WakeList::default();
                        made_progress |= shared.lock().disconnect(&mut wakes);
                        wakes.wake();
                    }
                    Poll::Pending => {}
                }
            }

            if shared.lock().connected {
                // While the RX ring is full we must keep draining the backend
                // (dropping the newest bytes) so the transport never deadlocks,
                // but draining as fast as an always-ready backend can supply
                // data wastes CPU. Bound the drain rate in that case. This does
                // not change semantics: bytes are still dropped when full, the
                // transport is still drained, and full-speed draining resumes
                // the instant the device frees ring space. `throttle` is `None`
                // only in unit tests that drive the un-throttled loop directly.
                let drain_now = if shared.lock().rx.is_full() {
                    match &mut throttle {
                        Some(timer) => {
                            let now = Instant::now();
                            match rx_next_drain {
                                Some(deadline) if now < deadline => {
                                    // Not yet time to drain again. Wake on the
                                    // timer, or early via `pump_waker` when the
                                    // device frees ring space.
                                    timer.poll_until(cx, deadline).is_ready()
                                }
                                _ => {
                                    rx_next_drain = Some(now + PUMP_DRAIN_THROTTLE);
                                    true
                                }
                            }
                        }
                        None => true,
                    }
                } else {
                    rx_next_drain = None;
                    true
                };

                if drain_now {
                    match Pin::new(&mut inner).poll_read(cx, &mut rx_buf) {
                        Poll::Ready(Ok(0)) => {
                            let mut wakes = WakeList::default();
                            made_progress |= shared.lock().disconnect(&mut wakes);
                            wakes.wake();
                        }
                        Poll::Ready(Ok(n)) => {
                            let mut wakes = WakeList::default();
                            {
                                let mut state = shared.lock();
                                let dropped = state.rx.push_drop_newest(&rx_buf[..n]);
                                state.rx_dropped += dropped as u64;
                                if dropped < n {
                                    state.wake_rx(&mut wakes);
                                }
                            }
                            wakes.wake();
                            made_progress = true;
                        }
                        Poll::Ready(Err(_)) => {
                            let mut wakes = WakeList::default();
                            made_progress |= shared.lock().disconnect(&mut wakes);
                            wakes.wake();
                        }
                        Poll::Pending => {}
                    }
                }
            }

            let (tx_len, had_tx) = {
                let mut state = shared.lock();
                if state.connected {
                    let len = state.tx.copy_front(&mut tx_buf);
                    (len, len != 0)
                } else {
                    let dropped = state.tx.clear();
                    state.tx_dropped += dropped as u64;
                    if dropped != 0 {
                        made_progress = true;
                    }
                    (0, dropped != 0)
                }
            };

            if tx_len != 0 {
                match Pin::new(&mut inner).poll_write(cx, &tx_buf[..tx_len]) {
                    Poll::Ready(Ok(0)) => {
                        let mut wakes = WakeList::default();
                        {
                            let mut state = shared.lock();
                            let dropped = state.tx.clear();
                            state.tx_dropped += dropped as u64;
                            made_progress |= state.disconnect(&mut wakes);
                        }
                        wakes.wake();
                    }
                    Poll::Ready(Ok(n)) => {
                        shared.lock().tx.pop_front(n);
                        made_progress = true;
                    }
                    Poll::Ready(Err(_err)) => {
                        let mut wakes = WakeList::default();
                        {
                            let mut state = shared.lock();
                            let dropped = state.tx.clear();
                            state.tx_dropped += dropped as u64;
                            made_progress |= state.disconnect(&mut wakes);
                        }
                        wakes.wake();
                    }
                    Poll::Pending => {}
                }
            }

            if made_progress {
                budget -= 1;
                if budget == 0 {
                    // Yield cooperatively so a continuously-ready backend cannot
                    // monopolize the executor. Reschedule immediately to keep
                    // draining on the next poll.
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                continue;
            }

            let should_park = {
                let mut state = shared.lock();
                if !had_tx && !state.tx.is_empty() {
                    false
                } else {
                    state.pump_waker = Some(cx.waker().clone());
                    true
                }
            };
            if should_park {
                return Poll::Pending;
            }
        }
    })
    .await
}

impl SerialIo for DebuggerRelay {
    fn is_connected(&self) -> bool {
        self.inner.lock().connected
    }

    fn poll_connect(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.inner.lock();
        if state.connected {
            Poll::Ready(Ok(()))
        } else {
            state.device_conn_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    fn poll_disconnect(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.inner.lock();
        if !state.connected {
            Poll::Ready(Ok(()))
        } else {
            state.device_conn_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

impl AsyncRead for DebuggerRelay {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut wakes = WakeList::default();
        let result = {
            let mut state = self.inner.lock();
            if !state.rx.is_empty() || buf.is_empty() {
                let n = state.rx.pop_into(buf);
                if !state.connected && state.rx.is_empty() {
                    state.eof = true;
                }
                state.wake_pump(&mut wakes);
                Poll::Ready(Ok(n))
            } else if state.eof {
                Poll::Ready(Ok(0))
            } else {
                state.device_rx_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        };
        wakes.wake();
        result
    }
}

impl AsyncWrite for DebuggerRelay {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut wakes = WakeList::default();
        {
            let mut state = self.inner.lock();
            let dropped = state.tx.push_drop_newest(buf);
            state.tx_dropped += dropped as u64;
            state.wake_pump(&mut wakes);
        }
        wakes.wake();
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl InspectMut for DebuggerRelay {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        let state = self.inner.lock();
        req.respond()
            .field("connected", state.connected)
            .field("rx_depth", state.rx.len())
            .field("tx_depth", state.tx.len())
            .field("rx_dropped", state.rx_dropped)
            .field("tx_dropped", state.tx_dropped);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::AsyncReadExt;
    use futures::task::AtomicWaker;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use std::io::ErrorKind;
    use std::task::Context;
    use test_with_tracing::test;

    #[derive(Clone)]
    struct MockHandle {
        state: Arc<Mutex<MockState>>,
    }

    struct MockSerialIo {
        state: Arc<Mutex<MockState>>,
    }

    struct MockState {
        connected: bool,
        read_buf: VecDeque<u8>,
        infinite_read: bool,
        read_polls: usize,
        panic_after_read_polls: Option<usize>,
        read_error: bool,
        write_zero: bool,
        written: Vec<u8>,
        write_limit: usize,
        fail_write_disconnect: bool,
        dropped: bool,
        read_waker: Option<Waker>,
        write_waker: Option<Waker>,
        connect_waker: Option<Waker>,
        disconnect_waker: Option<Waker>,
        wait_waker: Option<Waker>,
    }

    impl MockSerialIo {
        fn new() -> (Self, MockHandle) {
            let state = Arc::new(Mutex::new(MockState {
                connected: true,
                read_buf: VecDeque::new(),
                infinite_read: false,
                read_polls: 0,
                panic_after_read_polls: None,
                read_error: false,
                write_zero: false,
                written: Vec::new(),
                write_limit: usize::MAX,
                fail_write_disconnect: false,
                dropped: false,
                read_waker: None,
                write_waker: None,
                connect_waker: None,
                disconnect_waker: None,
                wait_waker: None,
            }));
            (
                Self {
                    state: state.clone(),
                },
                MockHandle { state },
            )
        }
    }

    impl Drop for MockSerialIo {
        fn drop(&mut self) {
            let mut wakes = WakeList::default();
            {
                let mut state = self.state.lock();
                state.dropped = true;
                state.wake_waiter(&mut wakes);
            }
            wakes.wake();
        }
    }

    impl InspectMut for MockSerialIo {
        fn inspect_mut(&mut self, req: inspect::Request<'_>) {
            req.ignore();
        }
    }

    impl SerialIo for MockSerialIo {
        fn is_connected(&self) -> bool {
            self.state.lock().connected
        }

        fn poll_connect(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut state = self.state.lock();
            if state.connected {
                Poll::Ready(Ok(()))
            } else {
                state.connect_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }

        fn poll_disconnect(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut state = self.state.lock();
            if state.connected {
                state.disconnect_waker = Some(cx.waker().clone());
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }
    }

    impl AsyncRead for MockSerialIo {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let mut wakes = WakeList::default();
            let result = {
                let mut state = self.state.lock();
                state.read_polls += 1;
                if let Some(limit) = state.panic_after_read_polls {
                    assert!(
                        state.read_polls <= limit,
                        "backend read polled {} times in one scheduling turn (pump is spinning without yielding)",
                        state.read_polls
                    );
                }
                if state.read_error {
                    state.connected = false;
                    state.wake_waiter(&mut wakes);
                    Poll::Ready(Err(ErrorKind::ConnectionReset.into()))
                } else if !state.connected {
                    state.wake_waiter(&mut wakes);
                    Poll::Ready(Ok(0))
                } else if state.infinite_read {
                    // A synchronously always-ready source, used to prove the pump
                    // keeps draining without spinning the executor.
                    buf.fill(0xAB);
                    state.wake_waiter(&mut wakes);
                    Poll::Ready(Ok(buf.len()))
                } else if state.read_buf.is_empty() {
                    state.read_waker = Some(cx.waker().clone());
                    Poll::Pending
                } else {
                    let n = buf.len().min(state.read_buf.len());
                    for (dst, src) in buf.iter_mut().zip(state.read_buf.drain(..n)) {
                        *dst = src;
                    }
                    state.wake_waiter(&mut wakes);
                    Poll::Ready(Ok(n))
                }
            };
            wakes.wake();
            result
        }
    }

    impl AsyncWrite for MockSerialIo {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut wakes = WakeList::default();
            let result = {
                let mut state = self.state.lock();
                if state.fail_write_disconnect {
                    state.connected = false;
                    state.wake_waiter(&mut wakes);
                    Poll::Ready(Err(ErrorKind::BrokenPipe.into()))
                } else if !state.connected {
                    Poll::Ready(Err(ErrorKind::BrokenPipe.into()))
                } else if state.write_zero {
                    // A misbehaving backend that accepts zero bytes on a
                    // non-empty write; the pump must treat this as a disconnect
                    // rather than looping forever making no progress.
                    state.connected = false;
                    state.wake_waiter(&mut wakes);
                    Poll::Ready(Ok(0))
                } else if state.write_limit == 0 {
                    state.write_waker = Some(cx.waker().clone());
                    Poll::Pending
                } else {
                    let n = state.write_limit.min(buf.len());
                    state.written.extend_from_slice(&buf[..n]);
                    state.wake_waiter(&mut wakes);
                    Poll::Ready(Ok(n))
                }
            };
            wakes.wake();
            result
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl MockState {
        fn wake_waiter(&mut self, wakes: &mut WakeList) {
            wakes.take(&mut self.wait_waker);
        }
    }

    impl MockHandle {
        fn inject_rx(&self, data: &[u8]) {
            let mut wakes = WakeList::default();
            {
                let mut state = self.state.lock();
                state.read_buf.extend(data);
                wakes.take(&mut state.read_waker);
                state.wake_waiter(&mut wakes);
            }
            wakes.wake();
        }

        fn set_infinite_read(&self) {
            let mut wakes = WakeList::default();
            {
                let mut state = self.state.lock();
                state.infinite_read = true;
                wakes.take(&mut state.read_waker);
                state.wake_waiter(&mut wakes);
            }
            wakes.wake();
        }

        fn set_connected(&self, connected: bool) {
            let mut wakes = WakeList::default();
            {
                let mut state = self.state.lock();
                state.connected = connected;
                if connected {
                    wakes.take(&mut state.connect_waker);
                } else {
                    wakes.take(&mut state.disconnect_waker);
                    wakes.take(&mut state.read_waker);
                    wakes.take(&mut state.write_waker);
                }
                state.wake_waiter(&mut wakes);
            }
            wakes.wake();
        }

        fn set_write_limit(&self, limit: usize) {
            let mut wakes = WakeList::default();
            {
                let mut state = self.state.lock();
                state.write_limit = limit;
                wakes.take(&mut state.write_waker);
                state.wake_waiter(&mut wakes);
            }
            wakes.wake();
        }

        fn fail_writes_with_disconnect(&self) {
            let mut wakes = WakeList::default();
            {
                let mut state = self.state.lock();
                state.fail_write_disconnect = true;
                wakes.take(&mut state.write_waker);
                state.wake_waiter(&mut wakes);
            }
            wakes.wake();
        }

        fn fail_reads(&self) {
            let mut wakes = WakeList::default();
            {
                let mut state = self.state.lock();
                state.read_error = true;
                wakes.take(&mut state.read_waker);
            }
            wakes.wake();
        }

        /// Makes the backend accept zero bytes on writes (a `Ok(0)` write-zero).
        fn set_write_zero(&self) {
            let mut wakes = WakeList::default();
            {
                let mut state = self.state.lock();
                state.write_zero = true;
                wakes.take(&mut state.write_waker);
                state.wake_waiter(&mut wakes);
            }
            wakes.wake();
        }

        /// Panic (rather than hang) if the backend is read-polled more than
        /// `limit` times without the pump yielding, so a spin fails cleanly.
        fn panic_after_read_polls(&self, limit: usize) {
            self.state.lock().panic_after_read_polls = Some(limit);
        }

        fn read_polls(&self) -> usize {
            self.state.lock().read_polls
        }

        fn written(&self) -> Vec<u8> {
            self.state.lock().written.clone()
        }

        async fn wait_until(&self, mut predicate: impl FnMut(&MockState) -> bool) {
            poll_fn(|cx| {
                let mut state = self.state.lock();
                if predicate(&state) {
                    Poll::Ready(())
                } else {
                    state.wait_waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            })
            .await
        }
    }

    fn sequence(len: usize) -> Vec<u8> {
        (0..len).map(|x| (x % 251) as u8).collect()
    }

    /// A `Waker` that counts how many times it was woken, for asserting whether
    /// a future re-armed itself (cooperative yield) or stayed parked (idle).
    struct CountingWaker {
        count: std::sync::atomic::AtomicUsize,
        waiter: AtomicWaker,
    }

    impl std::task::Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.count
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.waiter.wake();
        }
    }

    impl CountingWaker {
        fn new() -> (Arc<Self>, Waker) {
            let arc = Arc::new(CountingWaker {
                count: std::sync::atomic::AtomicUsize::new(0),
                waiter: AtomicWaker::new(),
            });
            let waker = Waker::from(arc.clone());
            (arc, waker)
        }
        fn count(&self) -> usize {
            self.count.load(std::sync::atomic::Ordering::Relaxed)
        }

        async fn wait(&self) {
            poll_fn(|cx| {
                self.waiter.register(cx.waker());
                if self.count() > 0 {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await
        }
    }

    fn new_shared(connected: bool) -> Arc<Mutex<Inner>> {
        Arc::new(Mutex::new(Inner {
            rx: RingBuf::new(RX_RING_CAP),
            tx: RingBuf::new(TX_RING_CAP),
            connected,
            eof: !connected,
            device_rx_waker: None,
            device_conn_waker: None,
            pump_waker: None,
            rx_dropped: 0,
            tx_dropped: 0,
        }))
    }

    fn poll_read_now(relay: &mut DebuggerRelay, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut cx = Context::from_waker(Waker::noop());
        Pin::new(relay).poll_read(&mut cx, buf)
    }

    fn poll_write_now(relay: &mut DebuggerRelay, buf: &[u8]) -> Poll<io::Result<usize>> {
        let mut cx = Context::from_waker(Waker::noop());
        Pin::new(relay).poll_write(&mut cx, buf)
    }

    fn poll_connect_now(relay: &mut DebuggerRelay) -> Poll<io::Result<()>> {
        let mut cx = Context::from_waker(Waker::noop());
        relay.poll_connect(&mut cx)
    }

    // Test: Fill the relay while the device does not read.
    // Expected: The backend drains completely and only the oldest ringful
    //       is delivered, leaving a connected reader pending afterward.
    #[async_test]
    async fn rx_drains_without_reader(driver: DefaultDriver) {
        let (io, handle) = MockSerialIo::new();
        let mut relay = DebuggerRelay::new(driver, "rx-drain", Box::new(io));
        let burst = sequence(RX_RING_CAP + 512);

        handle.inject_rx(&burst);
        handle.wait_until(|state| state.read_buf.is_empty()).await;

        let mut delivered = vec![0; burst.len()];
        assert!(matches!(
            poll_read_now(&mut relay, &mut delivered),
            Poll::Ready(Ok(RX_RING_CAP))
        ));
        assert_eq!(&delivered[..RX_RING_CAP], &burst[..RX_RING_CAP]);
        assert_eq!(&delivered[RX_RING_CAP..], &[0; 512]);
        assert!(poll_read_now(&mut relay, &mut [0]).is_pending());
    }

    /// With a synchronously always-ready backend and a full RX ring, the pump
    /// must keep reading and dropping (so the transport never deadlocks) but must
    /// still yield back to the executor rather than spinning forever in a single
    /// poll. Polling `run_pump` directly asserts this deterministically: a fixed
    /// pump returns `Pending` (after bounded work) and re-arms its own waker. The
    /// mock's `panic_after_read_polls` guard turns a regressed spin into a clean
    /// panic instead of a hang.
    // Test: Manually poll a pump with an always-ready RX backend.
    // Expected: It drains beyond the ring capacity, returns Pending within
    //       the guarded scheduling turn, and wakes itself to continue.
    #[test]
    fn pump_yields_instead_of_spinning() {
        let shared = new_shared(true);
        let (io, handle) = MockSerialIo::new();
        handle.set_infinite_read();
        handle.panic_after_read_polls(PUMP_POLL_BUDGET as usize + 16);

        let fut = run_pump(Box::new(io), shared.clone(), None);
        let mut fut = std::pin::pin!(fut);

        let (counter, waker) = CountingWaker::new();
        let mut cx = Context::from_waker(&waker);

        // A single poll must return: the pump drains and drops into the full ring
        // but yields once its per-poll budget is spent.
        assert!(fut.as_mut().poll(&mut cx).is_pending());

        // It kept draining/dropping the always-ready backend within that poll...
        assert!(handle.read_polls() * PUMP_CHUNK >= 2 * RX_RING_CAP);
        // ...and re-armed itself to continue on the next poll (cooperative yield).
        assert!(counter.count() >= 1);
    }

    /// When there is nothing to do, the pump must park (return Pending) after a
    /// single backend poll WITHOUT re-arming its own waker, otherwise it would
    /// spin at 100% CPU while the guest is idle.
    // Test: Poll a relay pump whose backend has no data or queued output.
    // Expected: It polls the backend once and parks without self-waking.
    #[test]
    fn pump_parks_when_idle() {
        let shared = new_shared(true);
        let (io, handle) = MockSerialIo::new();

        let fut = run_pump(Box::new(io), shared.clone(), None);
        let mut fut = std::pin::pin!(fut);

        let (counter, waker) = CountingWaker::new();
        let mut cx = Context::from_waker(&waker);

        assert!(fut.as_mut().poll(&mut cx).is_pending());
        // Parked: polled the backend once, then waited without self-waking.
        assert_eq!(handle.read_polls(), 1);
        assert_eq!(counter.count(), 0);
    }

    /// With the throttle timer present (as in production), a full RX ring fed by
    /// an always-ready backend must be drained at a bounded rate rather than
    /// busy-dropping: a single poll fills the ring and then parks on the timer,
    /// dropping only a bounded amount instead of the whole per-poll budget's
    /// worth. Semantics are unchanged (the ring is still kept full/drained and
    /// the newest bytes are still dropped); only the drop *rate* is bounded.
    // Test: Poll an always-ready backend with the production throttle timer.
    // Expected: It drains a ringful but parks before a full poll budget
    //       can be spent dropping overflow.
    #[async_test]
    async fn pump_throttles_drain_of_full_ring(driver: DefaultDriver) {
        let shared = new_shared(true);
        let (io, handle) = MockSerialIo::new();
        handle.set_infinite_read();
        handle.panic_after_read_polls(PUMP_POLL_BUDGET as usize + 16);

        let timer = PolledTimer::new(&driver);
        let fut = run_pump(Box::new(io), shared.clone(), Some(timer));
        let mut fut = std::pin::pin!(fut);

        let (_counter, waker) = CountingWaker::new();
        let mut cx = Context::from_waker(&waker);

        assert!(fut.as_mut().poll(&mut cx).is_pending());

        let drained = handle.read_polls() * PUMP_CHUNK;
        assert!(drained >= RX_RING_CAP);
        assert!(drained <= RX_RING_CAP + 2 * PUMP_CHUNK);
    }

    // Test: Overflow RX and consume the retained bytes in small reads.
    // Expected: The oldest bytes stay ordered across reads and the dropped
    //       suffix never reaches the device.
    #[async_test]
    async fn rx_fifo_preserves_oldest_and_drops_newest(driver: DefaultDriver) {
        let (io, handle) = MockSerialIo::new();
        let mut relay = DebuggerRelay::new(driver, "rx-drop", Box::new(io));
        let burst = sequence(RX_RING_CAP + 123);

        handle.inject_rx(&burst);
        handle.wait_until(|state| state.read_buf.is_empty()).await;

        let mut delivered = Vec::new();
        for len in [3, 1021, RX_RING_CAP - 1024] {
            let mut chunk = vec![0; len];
            relay.read_exact(&mut chunk).await.unwrap();
            delivered.extend(chunk);
        }
        assert_eq!(delivered, burst[..RX_RING_CAP]);
        assert!(poll_read_now(&mut relay, &mut [0]).is_pending());
    }

    // Test: Disconnect with buffered RX, drain to EOF, and reconnect.
    // Expected: Buffered input precedes EOF; reconnect clears EOF and new
    //       payload is delivered without leaking bytes from the old session.
    #[async_test]
    async fn rx_eof_and_reconnect(driver: DefaultDriver) {
        let (io, handle) = MockSerialIo::new();
        let mut relay = DebuggerRelay::new(driver, "rx-eof", Box::new(io));

        handle.inject_rx(&[1, 2, 3]);
        handle.wait_until(|state| state.read_buf.is_empty()).await;
        handle.set_connected(false);
        poll_fn(|cx| relay.poll_disconnect(cx)).await.unwrap();
        assert!(!relay.is_connected());

        let mut delivered = [0; 8];
        assert!(matches!(
            poll_read_now(&mut relay, &mut delivered),
            Poll::Ready(Ok(3))
        ));
        assert_eq!(&delivered[..3], &[1, 2, 3]);
        assert_eq!(&delivered[3..], &[0; 5]);
        assert!(matches!(
            poll_read_now(&mut relay, &mut delivered),
            Poll::Ready(Ok(0))
        ));
        assert!(matches!(poll_connect_now(&mut relay), Poll::Pending));

        handle.set_connected(true);
        poll_fn(|cx| relay.poll_connect(cx)).await.unwrap();
        assert!(matches!(poll_connect_now(&mut relay), Poll::Ready(Ok(()))));
        assert!(relay.is_connected());
        assert!(poll_read_now(&mut relay, &mut delivered).is_pending());
        handle.inject_rx(b"new");
        let mut fresh = [0; 3];
        relay.read_exact(&mut fresh).await.unwrap();
        assert_eq!(&fresh, b"new");
    }

    // Test: Overflow TX while the backend stalls, then resume forwarding.
    // Expected: Every device write completes in full but the backend gets
    //       only the oldest ringful, in order.
    #[async_test]
    async fn tx_never_blocks_and_drops_overflow(driver: DefaultDriver) {
        let (io, handle) = MockSerialIo::new();
        handle.set_write_limit(0); // backend stalled
        let mut relay = DebuggerRelay::new(driver, "tx-drop", Box::new(io));

        // Write more than the TX ring holds; device writes must never block.
        let data = sequence(TX_RING_CAP + 1024);
        for chunk in data.chunks(1024) {
            assert!(matches!(
                poll_write_now(&mut relay, chunk),
                Poll::Ready(Ok(n)) if n == chunk.len()
            ));
        }

        // Unstall the backend: the retained bytes must be the earliest ones
        // (drop-newest), forwarded in order.
        handle.set_write_limit(usize::MAX);
        handle
            .wait_until(|state| state.written.len() >= TX_RING_CAP)
            .await;
        assert_eq!(handle.written(), data[..TX_RING_CAP]);
    }

    /// A backend that accepts zero bytes on a non-empty write must be treated as
    /// a disconnect by the pump, not an infinite no-progress loop.
    // Test: Have the backend accept zero bytes on a nonempty TX write.
    // Expected: The device write completes but the relay disconnects and
    //       produces EOF instead of spinning on the stalled output.
    #[async_test]
    async fn tx_write_zero_disconnects(driver: DefaultDriver) {
        let (io, handle) = MockSerialIo::new();
        handle.set_write_zero();
        let mut relay = DebuggerRelay::new(driver, "tx-write-zero", Box::new(io));

        // The device-facing write still never blocks.
        assert!(matches!(
            poll_write_now(&mut relay, b"windbg"),
            Poll::Ready(Ok(6))
        ));
        // The pump forwards, receives Ok(0), and disconnects rather than spinning.
        poll_fn(|cx| relay.poll_disconnect(cx)).await.unwrap();
        assert!(!relay.is_connected());
        assert!(matches!(
            poll_read_now(&mut relay, &mut [0xaa]),
            Poll::Ready(Ok(0))
        ));
    }

    /// The relay must wake a device that is blocked in `poll_read` when new RX
    /// arrives. Guards against a lost wakeup that would hang guest input forever.
    // Test: Register a pending device read, then inject backend input.
    // Expected: The registered waker fires without polling the device again,
    //       and the next read returns the exact payload.
    #[async_test]
    async fn device_read_waker_is_woken_on_new_rx(driver: DefaultDriver) {
        let (io, handle) = MockSerialIo::new();
        let mut relay = DebuggerRelay::new(driver, "rx-wake", Box::new(io));
        let (counter, waker) = CountingWaker::new();

        // With the relay empty, the device read is Pending and registers `waker`.
        let mut buf = [0u8; 4];
        assert!(matches!(
            Pin::new(&mut relay).poll_read(&mut Context::from_waker(&waker), &mut buf),
            Poll::Pending
        ));
        assert_eq!(counter.count(), 0);

        // New RX arrives at the backend; the pump must drain it and wake `waker`.
        handle.inject_rx(b"hi");
        counter.wait().await;

        // And the bytes are now readable.
        assert!(matches!(
            Pin::new(&mut relay).poll_read(&mut Context::from_waker(&waker), &mut buf),
            Poll::Ready(Ok(2))
        ));
        assert_eq!(&buf[..2], b"hi");
        assert_eq!(&buf[2..], &[0; 2]);
    }

    // Test: Forward a payload through a backend accepting three bytes at a time.
    // Expected: Every byte reaches the backend once and in FIFO order.
    #[async_test]
    async fn tx_forwards_in_fifo_order(driver: DefaultDriver) {
        let (io, handle) = MockSerialIo::new();
        handle.set_write_limit(3);
        let mut relay = DebuggerRelay::new(driver, "tx-forward", Box::new(io));
        let data = sequence(97);

        assert!(matches!(
            poll_write_now(&mut relay, &data),
            Poll::Ready(Ok(97))
        ));
        handle
            .wait_until(|state| state.written.len() == data.len())
            .await;

        assert_eq!(handle.written(), data);
    }

    // Test: Make backend TX fail with BrokenPipe.
    // Expected: The relay reports disconnect and EOF while still accepting
    //       device writes without backpressure.
    #[async_test]
    async fn tx_error_disconnects_without_blocking(driver: DefaultDriver) {
        let (io, handle) = MockSerialIo::new();
        handle.fail_writes_with_disconnect();
        let mut relay = DebuggerRelay::new(driver, "tx-error", Box::new(io));

        assert!(matches!(
            poll_write_now(&mut relay, b"debug"),
            Poll::Ready(Ok(5))
        ));
        poll_fn(|cx| relay.poll_disconnect(cx)).await.unwrap();
        assert!(!relay.is_connected());
        assert!(handle.written().is_empty());
        assert!(matches!(
            poll_read_now(&mut relay, &mut [0xaa]),
            Poll::Ready(Ok(0))
        ));
        assert!(matches!(
            poll_write_now(&mut relay, b"still accepted"),
            Poll::Ready(Ok(14))
        ));
    }

    // Test: Drop a relay whose pump owns a serial backend.
    // Expected: Cancellation releases that backend without explicit shutdown.
    #[async_test]
    async fn dropping_relay_cancels_pump_and_drops_inner(driver: DefaultDriver) {
        let (io, handle) = MockSerialIo::new();
        let relay = DebuggerRelay::new(driver, "teardown", Box::new(io));

        drop(relay);
        handle.wait_until(|state| state.dropped).await;
    }

    /// TX must keep being forwarded to the backend even while the RX side is a
    /// firehose that is always ready. Driven by a single manual poll so it does
    /// not depend on executor fairness: within one scheduling turn the pump must
    /// service TX, not drain RX forever. The read-poll guard turns a regressed
    /// spin into a clean panic instead of a hang.
    // Test: Queue TX while the pump's RX backend is continuously ready.
    // Expected: One bounded scheduling turn forwards the exact TX payload
    //       and also drains RX past its capacity without starving output.
    #[test]
    fn tx_is_serviced_even_with_always_ready_rx() {
        let shared = new_shared(true);
        // Queue guest->host TX directly in the ring.
        shared.lock().tx.push_drop_newest(b"windbg-tx");

        let (io, handle) = MockSerialIo::new();
        handle.set_infinite_read();
        handle.panic_after_read_polls(PUMP_POLL_BUDGET as usize + 16);

        let fut = run_pump(Box::new(io), shared.clone(), None);
        let mut fut = std::pin::pin!(fut);
        let (_counter, waker) = CountingWaker::new();
        let mut cx = Context::from_waker(&waker);

        // One scheduling turn is enough to forward the queued TX despite the RX
        // firehose.
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        assert_eq!(handle.written(), b"windbg-tx");
        // And RX was concurrently drained/dropped (both directions ran).
        assert!(handle.read_polls() * PUMP_CHUNK > RX_RING_CAP);
    }

    /// A backend that is already disconnected at construction must be reflected:
    /// the relay reports disconnected, reads return EOF, and a later connect is
    /// observable. Guards the `connected`/`eof` initialization in `new`.
    // Test: Construct from a disconnected backend and then connect it.
    // Expected: Initial reads return EOF; reconnect reports readiness and
    //       an empty read waits for new data rather than returning stale EOF.
    #[async_test]
    async fn reflects_backend_disconnected_at_construction(driver: DefaultDriver) {
        let (io, handle) = MockSerialIo::new();
        handle.set_connected(false);
        let mut relay = DebuggerRelay::new(driver, "start-disconnected", Box::new(io));

        assert!(!relay.is_connected());
        let mut buf = [0; 4];
        assert!(matches!(
            poll_read_now(&mut relay, &mut buf),
            Poll::Ready(Ok(0))
        ));
        assert!(matches!(poll_connect_now(&mut relay), Poll::Pending));

        // Once the backend connects, the relay follows.
        handle.set_connected(true);
        poll_fn(|cx| relay.poll_connect(cx)).await.unwrap();
        assert!(relay.is_connected());
        assert!(matches!(poll_connect_now(&mut relay), Poll::Ready(Ok(()))));
        assert!(poll_read_now(&mut relay, &mut buf).is_pending());
    }

    /// `apply_debugger_mode` wraps the backend in a relay only when enabled: a
    /// stalled backend blocks device writes when passed through, but the relay
    /// accepts them immediately when debugger mode is on.
    // Test: Select passthrough and debugger mode with stalled backends.
    // Expected: Only the relay accepts writes immediately; after resuming,
    //       each backend receives the entire binary payload exactly once.
    #[async_test]
    async fn apply_debugger_mode_wraps_only_when_enabled(driver: DefaultDriver) {
        let (io, handle) = MockSerialIo::new();
        handle.set_write_limit(0); // backend writes stall
        let mut passthrough = apply_debugger_mode(false, driver.clone(), "serial", Box::new(io));
        let data: Vec<u8> = (0..=255).collect();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut passthrough).poll_write(&mut cx, &data),
            Poll::Pending
        ));
        assert!(handle.written().is_empty());
        handle.set_write_limit(usize::MAX);
        assert!(matches!(
            Pin::new(&mut passthrough).poll_write(&mut cx, &data),
            Poll::Ready(Ok(256))
        ));
        assert_eq!(handle.written(), data);

        let (io, handle) = MockSerialIo::new();
        handle.set_write_limit(0);
        let mut wrapped = apply_debugger_mode(true, driver, "serial", Box::new(io));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut wrapped).poll_write(&mut cx, &data),
            Poll::Ready(Ok(256))
        ));
        assert!(handle.written().is_empty());
        handle.set_write_limit(3);
        handle
            .wait_until(|state| state.written.len() == data.len())
            .await;
        assert_eq!(handle.written(), data);
    }

    // Test: Cancel a pending device read, then deliver every byte value.
    // Expected: The abandoned read consumes nothing; a replacement reader
    //       receives the full payload across differently sized reads.
    #[async_test]
    async fn cancelled_read_preserves_binary_payload(driver: DefaultDriver) {
        let (io, handle) = MockSerialIo::new();
        let mut relay = DebuggerRelay::new(driver, "cancel-read", Box::new(io));
        let mut abandoned_buffer = [0xaa; 17];
        {
            let read = relay.read(&mut abandoned_buffer);
            let mut read = std::pin::pin!(read);
            assert!(
                read.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        assert_eq!(abandoned_buffer, [0xaa; 17]);
        let data: Vec<u8> = (0..=255).collect();
        handle.inject_rx(&data);
        let mut delivered = [0xaa; 256];
        relay.read_exact(&mut delivered[..17]).await.unwrap();
        relay.read_exact(&mut delivered[17..]).await.unwrap();
        assert_eq!(delivered.as_slice(), data);
        assert!(poll_read_now(&mut relay, &mut [0xaa]).is_pending());
    }

    // Test: Fail backend input after a final payload is buffered.
    // Expected: The relay disconnects but retains the entire buffered
    //       payload before returning EOF without modifying the read tail.
    #[async_test]
    async fn rx_error_preserves_buffered_bytes_before_eof(driver: DefaultDriver) {
        let (io, handle) = MockSerialIo::new();
        let mut relay = DebuggerRelay::new(driver, "rx-error", Box::new(io));
        handle.inject_rx(b"last\0\xff");
        handle.wait_until(|state| state.read_buf.is_empty()).await;
        handle.fail_reads();
        poll_fn(|cx| relay.poll_disconnect(cx)).await.unwrap();
        assert!(!relay.is_connected());
        let mut delivered = [0xaa; 8];
        assert!(matches!(
            poll_read_now(&mut relay, &mut delivered),
            Poll::Ready(Ok(6))
        ));
        assert_eq!(&delivered[..6], b"last\0\xff");
        assert_eq!(&delivered[6..], &[0xaa; 2]);
        assert!(matches!(
            poll_read_now(&mut relay, &mut delivered),
            Poll::Ready(Ok(0))
        ));
        assert_eq!(&delivered[..6], b"last\0\xff");
    }

    // Test: Cancel one relay with queued output while a peer remains live,
    //       then construct a fresh relay on the same driver.
    // Expected: Only the cancelled backend is released; the peer and fresh
    //       relay exchange their own payloads without inherited RX or TX.
    #[async_test]
    async fn cancellation_preserves_peer_and_fresh_relay(driver: DefaultDriver) {
        let (io, cancelled) = MockSerialIo::new();
        cancelled.set_write_limit(0);
        let mut relay = DebuggerRelay::new(driver.clone(), "cancelled", Box::new(io));
        assert!(matches!(
            poll_write_now(&mut relay, b"cancelled-output"),
            Poll::Ready(Ok(16))
        ));
        let (io, peer) = MockSerialIo::new();
        let mut peer_relay = DebuggerRelay::new(driver.clone(), "peer", Box::new(io));
        drop(relay);
        cancelled.wait_until(|state| state.dropped).await;
        assert!(cancelled.written().is_empty());
        assert!(!peer.state.lock().dropped);
        peer.inject_rx(b"peer-input");
        let mut input = [0; 10];
        peer_relay.read_exact(&mut input).await.unwrap();
        assert_eq!(&input, b"peer-input");
        assert!(matches!(
            poll_write_now(&mut peer_relay, b"peer-output"),
            Poll::Ready(Ok(11))
        ));
        peer.wait_until(|state| state.written.len() == 11).await;
        assert_eq!(peer.written(), b"peer-output");

        let (io, fresh) = MockSerialIo::new();
        let mut fresh_relay = DebuggerRelay::new(driver, "fresh", Box::new(io));
        assert!(fresh_relay.is_connected());
        assert!(poll_read_now(&mut fresh_relay, &mut input).is_pending());
        fresh.inject_rx(b"fresh-data");
        fresh_relay.read_exact(&mut input).await.unwrap();
        assert_eq!(&input, b"fresh-data");
        assert!(matches!(
            poll_write_now(&mut fresh_relay, b"fresh-output"),
            Poll::Ready(Ok(12))
        ));
        fresh.wait_until(|state| state.written.len() == 12).await;
        assert_eq!(fresh.written(), b"fresh-output");
        assert_eq!(peer.written(), b"peer-output");
        assert!(cancelled.written().is_empty());
    }
}
