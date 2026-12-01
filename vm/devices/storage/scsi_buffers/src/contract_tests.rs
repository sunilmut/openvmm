// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

// Test: Mix sequential writes and fills across scattered pages, including
//       empty operations and oversized requests before and after exhaustion.
// Expected: Remaining space follows successful operations only, exact bytes
//       follow descriptor order, and all neighboring guest bytes are preserved.
#[test]
fn writer_remaining_space_tracks_mixed_operations_and_bounds() {
    let memory = GuestMemory::allocate(3 * PAGE_SIZE);
    let mut expected = vec![0x5a; 3 * PAGE_SIZE];
    memory.write_at(0, &expected).unwrap();
    let owned = OwnedRequestBuffers::new_unaligned(&[2, 0], PAGE_SIZE - 2, 6);
    let buffers = owned.buffer(&memory);
    let mut writer = buffers.writer();

    assert_eq!(writer.len(), 6);
    writer.write(&[]).unwrap();
    writer.fill(0x99, 0).unwrap();
    assert_eq!(writer.len(), 6);
    assert!(matches!(
        writer.write(&[0xee; 7]),
        Err(AccessError::OutOfRange(6, 7))
    ));
    assert!(matches!(
        writer.fill(0xee, 7),
        Err(AccessError::OutOfRange(6, 7))
    ));
    assert_eq!(writer.len(), 6);
    let mut actual = vec![0; expected.len()];
    memory.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, expected);

    writer.write(&[0x81, 0x27]).unwrap();
    assert_eq!(writer.len(), 4);
    writer.fill(0xe3, 1).unwrap();
    assert_eq!(writer.len(), 3);
    assert!(matches!(
        writer.write(&[0xee; 4]),
        Err(AccessError::OutOfRange(3, 4))
    ));
    assert!(matches!(
        writer.fill(0xee, 4),
        Err(AccessError::OutOfRange(3, 4))
    ));
    assert_eq!(writer.len(), 3);
    writer.write(&[0xff]).unwrap();
    assert_eq!(writer.len(), 2);
    writer.fill(0x19, 2).unwrap();
    assert_eq!(writer.len(), 0);

    writer.write(&[]).unwrap();
    writer.fill(0x99, 0).unwrap();
    assert!(matches!(
        writer.write(&[0xee]),
        Err(AccessError::OutOfRange(0, 1))
    ));
    assert!(matches!(
        writer.fill(0xee, 1),
        Err(AccessError::OutOfRange(0, 1))
    ));
    assert_eq!(writer.len(), 0);
    assert_eq!(buffers.len(), 6);

    expected[3 * PAGE_SIZE - 2..].copy_from_slice(&[0x81, 0x27]);
    expected[..4].copy_from_slice(&[0xe3, 0xff, 0x19, 0x19]);
    memory.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, expected);
}

// Test: Start with a partial fill, then cap the advancing writer and fill its
//       exact remaining space using two writes.
// Expected: The cap uses remaining space, not original request capacity, and
//       payload and surrounding guard bytes match the requested sequence.
#[test]
fn writer_remaining_space_after_fill_limits_subsequent_writes() {
    let memory = GuestMemory::allocate(PAGE_SIZE);
    let mut expected = vec![0x5a; PAGE_SIZE];
    memory.write_at(0, &expected).unwrap();
    let owned = OwnedRequestBuffers::linear(7, 5, true);
    let buffers = owned.buffer(&memory);
    let mut writer = buffers.writer();
    writer.fill(0x27, 2).unwrap();
    assert_eq!(writer.len(), 3);
    let mut limited = writer.limit(usize::MAX);
    assert_eq!(limited.len(), 3);
    limited.write(&[0x81]).unwrap();
    assert_eq!(limited.len(), 2);
    limited.write(&[0xff, 0x23]).unwrap();
    assert_eq!(limited.len(), 0);
    assert!(matches!(
        limited.write(&[0xee]),
        Err(AccessError::OutOfRange(0, 1))
    ));
    expected[7..12].copy_from_slice(&[0x27, 0x27, 0x81, 0xff, 0x23]);
    let mut actual = vec![0; PAGE_SIZE];
    memory.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, expected);
    assert_eq!(buffers.len(), 5);
}

// Test: Attempt writes and fills through read-only and unmapped-page requests.
// Expected: Permission and memory errors stay distinct; failed operations do
//       not advance the cursor. An invalid first page touches no valid bytes.
#[test]
fn writer_errors_preserve_remaining_space_and_permission_precedence() {
    let memory = GuestMemory::allocate(PAGE_SIZE);
    let expected = vec![0x5a; PAGE_SIZE];
    memory.write_at(0, &expected).unwrap();

    for offset in [17, PAGE_SIZE + 17] {
        let owned = OwnedRequestBuffers::linear(offset as u64, 4, false);
        let buffers = owned.buffer(&memory);
        let mut writer = buffers.writer();
        assert_eq!(writer.len(), 0);
        writer.write(&[]).unwrap();
        writer.fill(0x27, 0).unwrap();
        assert!(matches!(writer.write(&[0x81]), Err(AccessError::ReadOnly)));
        assert!(matches!(writer.fill(0x27, 1), Err(AccessError::ReadOnly)));
        assert_eq!(writer.len(), 0);
    }

    let owned = OwnedRequestBuffers::new_unaligned(&[1], 0, 4);
    let buffers = owned.buffer(&memory);
    let mut writer = buffers.writer();
    assert_eq!(writer.len(), 4);
    writer.write(&[]).unwrap();
    writer.fill(0x27, 0).unwrap();
    assert!(matches!(writer.write(&[0x81]), Err(AccessError::Memory(_))));
    assert_eq!(writer.len(), 4);
    assert!(matches!(writer.fill(0x27, 1), Err(AccessError::Memory(_))));
    assert_eq!(writer.len(), 4);
    let mut actual = vec![0; PAGE_SIZE];
    memory.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, expected);
}

// Test: Wrap offset atomic slices and reinterpret multiple live IO descriptors.
// Expected: Views retain slice boundaries and order, share the original
//       storage, and cannot change neighboring bytes through a short view.
#[test]
fn io_buffer_adapters_preserve_slice_boundaries_and_atomic_aliasing() {
    let bytes = [0x27, 0x81, 0xff, 0x5a].map(AtomicU8::new);
    let direct = IoBuffer::new(&bytes[1..3]);
    assert_eq!(direct.as_ptr(), bytes[1..].as_ptr());
    assert_eq!(direct.len(), 2);
    assert_eq!(
        direct
            .iter()
            .map(|b| b.load(Ordering::Relaxed))
            .collect::<Vec<_>>(),
        [0x81, 0xff]
    );
    direct[1].store(0xe3, Ordering::Relaxed);

    let descriptors = [
        AtomicIoVec::from(&bytes[2..3]),
        AtomicIoVec::from(&bytes[..1]),
        AtomicIoVec::from(&bytes[4..]),
    ];
    // SAFETY: Each descriptor references a live slice in bytes for this scope.
    let views = unsafe { IoBuffer::from_io_vecs(&descriptors) };
    assert_eq!(
        views.iter().map(|view| view.len()).collect::<Vec<_>>(),
        [1, 1, 0]
    );
    assert_eq!(
        views
            .iter()
            .flat_map(|view| view.iter())
            .map(|b| b.load(Ordering::Relaxed))
            .collect::<Vec<_>>(),
        [0xe3, 0x27]
    );
    // SAFETY: The first descriptor references bytes[2], which is still live.
    let single = unsafe { IoBuffer::from_io_vec(&descriptors[0]) };
    single[0].store(0x19, Ordering::Relaxed);
    assert_eq!(
        bytes
            .iter()
            .map(|b| b.load(Ordering::Relaxed))
            .collect::<Vec<_>>(),
        [0x27, 0x81, 0x19, 0x5a]
    );
}

// Test: Check sector alignment when offset, length, or page granularity is the
//       limiting factor for a direct IO request.
// Expected: Either a misaligned offset or length rejects direct IO, and a
//       page-sized descriptor cannot promise alignment larger than one page.
#[test]
fn request_alignment_checks_offset_length_and_page_granularity() {
    let memory = GuestMemory::allocate(2 * PAGE_SIZE);
    for (offset, len, alignment, expected) in [
        (0, 2 * PAGE_SIZE, PAGE_SIZE, true),
        (0, 2 * PAGE_SIZE, 2 * PAGE_SIZE, false),
        (512, 1024, 512, true),
        (512, 1024, 1024, false),
        (0, 512, 1024, false),
    ] {
        let owned = OwnedRequestBuffers::new_unaligned(&[0, 1], offset, len);
        assert_eq!(
            owned.buffer(&memory).is_aligned(alignment),
            expected,
            "offset={offset}, len={len}, alignment={alignment}"
        );
    }
}

// Test: Cancel a pending allocation beside a live waiter, then cancel an
//       oversized allocation while a smaller request can still progress.
// Expected: Cancellation leaks no budget or wakeup, small requests are not
//       blocked by an impossible request, and the full budget is reusable.
#[test]
fn bounce_budget_cancellation_preserves_waiters_and_capacity() {
    use std::future::Future;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::task::Context;
    use std::task::Poll;
    use std::task::Wake;
    use std::task::Waker;

    #[derive(Default)]
    struct Notified(AtomicBool);
    impl Wake for Notified {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    let tracker = BounceBufferTracker::new(1, 1);
    let notified = Arc::new(Notified::default());
    let waker = Waker::from(notified.clone());
    let mut context = Context::from_waker(&waker);
    let mut first = Box::pin(tracker.acquire_bounce_buffers(PAGE_SIZE, 0));
    let Poll::Ready(held) = first.as_mut().poll(&mut context) else {
        panic!("initial capacity must be available");
    };
    let mut cancelled = Box::pin(tracker.acquire_bounce_buffers(1, 0));
    let mut survivor = Box::pin(tracker.acquire_bounce_buffers(1, 0));
    assert!(cancelled.as_mut().poll(&mut context).is_pending());
    assert!(survivor.as_mut().poll(&mut context).is_pending());
    drop(cancelled);
    drop(held);
    assert!(notified.0.load(Ordering::Relaxed));
    let Poll::Ready(granted) = survivor.as_mut().poll(&mut context) else {
        panic!("the remaining waiter must receive released capacity");
    };
    drop(granted);

    let mut oversized = Box::pin(tracker.acquire_bounce_buffers(PAGE_SIZE + 1, 0));
    assert!(oversized.as_mut().poll(&mut context).is_pending());
    let mut smaller = Box::pin(tracker.acquire_bounce_buffers(PAGE_SIZE, 0));
    let Poll::Ready(held) = smaller.as_mut().poll(&mut context) else {
        panic!("an oversized waiter must not reserve the available page");
    };
    assert!(oversized.as_mut().poll(&mut context).is_pending());
    drop(oversized);
    drop(held);
    let mut restored = Box::pin(tracker.acquire_bounce_buffers(PAGE_SIZE, 0));
    assert!(restored.as_mut().poll(&mut context).is_ready());
}
