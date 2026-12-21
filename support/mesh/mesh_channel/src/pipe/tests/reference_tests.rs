// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for mesh pipe reader wakeup and waker replacement semantics.

use crate::pipe::ReadPipe;
use crate::pipe::pipe;
use futures::io::AsyncRead;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::task::Wake;
use std::task::Waker;
use test_with_tracing::test;

#[derive(Default)]
struct ReadWake(AtomicBool);

impl Wake for ReadWake {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl ReadWake {
    fn new_waker() -> (Arc<Self>, Waker) {
        let flag = Arc::new(Self::default());
        let waker = Waker::from(flag.clone());
        (flag, waker)
    }

    fn woken(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

fn poll_read_with(
    reader: &mut ReadPipe,
    waker: &Waker,
    buf: &mut [u8],
) -> Poll<std::io::Result<usize>> {
    let mut cx = Context::from_waker(waker);
    Pin::new(reader).poll_read(&mut cx, buf)
}

// Test: Drop the writer after an empty pipe registers a pending reader.
// Expected: Closure wakes the reader, returning sticky EOF with buf unchanged.
#[test]
fn writer_drop_wakes_pending_reader_for_eof() {
    let (mut reader, writer) = pipe();
    let (notified, waker) = ReadWake::new_waker();
    let mut buffer = [0xa5; 4];
    assert!(poll_read_with(&mut reader, &waker, &mut buffer).is_pending());
    assert!(!notified.woken());
    drop(writer);
    assert!(notified.woken());
    for _ in 0..2 {
        assert!(matches!(
            poll_read_with(&mut reader, &waker, &mut buffer),
            Poll::Ready(Ok(0))
        ));
        assert_eq!(buffer, [0xa5; 4]);
    }
}

// Test: Replace a pending reader's waker before writing chunks and closing.
// Expected: Only the latest waker fires; queued bytes drain before EOF.
#[test]
fn pending_reader_replaces_waker_and_drains_before_eof() {
    let (mut reader, writer) = pipe();
    let (previous, prev_waker) = ReadWake::new_waker();
    let (current, cur_waker) = ReadWake::new_waker();
    let mut buffer = [0xa5; 6];
    assert!(poll_read_with(&mut reader, &prev_waker, &mut buffer).is_pending());
    assert!(poll_read_with(&mut reader, &cur_waker, &mut buffer).is_pending());
    assert_eq!(writer.write_nonblocking(b"ab").unwrap(), 2);
    assert!(!previous.woken() && current.woken());
    assert_eq!(writer.write_nonblocking(b"cde").unwrap(), 3);
    drop(writer);
    assert!(matches!(
        poll_read_with(&mut reader, &cur_waker, &mut buffer[..3]),
        Poll::Ready(Ok(3))
    ));
    assert_eq!(&buffer[..3], b"abc");
    assert!(matches!(
        poll_read_with(&mut reader, &cur_waker, &mut buffer[3..]),
        Poll::Ready(Ok(2))
    ));
    assert_eq!(&buffer, b"abcde\xa5");
    assert!(matches!(
        poll_read_with(&mut reader, &cur_waker, &mut buffer),
        Poll::Ready(Ok(0))
    ));
    assert_eq!(&buffer, b"abcde\xa5");
}
