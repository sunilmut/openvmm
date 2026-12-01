// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::io::Read;
use test_with_tracing::test;

// Test: Signal a newly created event before waiting.
// Expected: The wait returns and consumes the signal.
#[test]
fn test_event() {
    let event = crate::Event::new();
    event.signal();
    event.wait();
    assert!(!event.try_wait());
}

// Test: Poll an unready event, signal it repeatedly, and compare it with
//       an independent event.
// Expected: Signals coalesce without leaking between events, and consumed
//       events can be signaled again.
#[test]
fn signals_coalesce_and_events_remain_independent() {
    let event = crate::Event::new();
    let other = crate::Event::new();
    assert!(!event.try_wait());
    assert!(!event.try_wait());
    for _ in 0..4 {
        event.signal();
    }
    assert!(!other.try_wait());
    assert!(event.try_wait());
    assert!(!event.try_wait());
    other.signal();
    assert!(!event.try_wait());
    assert!(other.try_wait());
    event.signal();
    assert!(event.try_wait());
    assert!(!event.try_wait());
}

// Test: Clone an event and round-trip owned and borrowed descriptors,
//       then drop the original owners.
// Expected: Surviving handles share readiness and remain usable after
//       the other handles are dropped.
#[cfg(unix)]
#[test]
fn descriptor_round_trips_preserve_shared_readiness_and_ownership() {
    use std::os::fd::AsFd;
    use std::os::fd::OwnedFd;

    let event = crate::Event::new();
    let cloned = event.clone();
    let borrowed = crate::Event::from(event.as_fd().try_clone_to_owned().unwrap());
    event.signal();
    let descriptor: OwnedFd = event.into();
    let restored = crate::Event::from(descriptor);
    assert!(cloned.try_wait());
    assert!(!borrowed.try_wait());
    assert!(!restored.try_wait());
    restored.signal();
    drop(restored);
    assert!(borrowed.try_wait());
    assert!(!cloned.try_wait());
    borrowed.signal();
    drop(borrowed);
    assert!(cloned.try_wait());
    assert!(!cloned.try_wait());
}

// Bound a blocking-wait regression to its own child process. The supervisor
// owns, terminates on timeout, and reaps that child even if wait never returns.
fn in_wait_child(body: impl FnOnce()) {
    const CHILD: &str = "PAL_EVENT_WAIT_TEST_CHILD";
    if std::env::var_os(CHILD).is_some() {
        body();
        return;
    }

    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::blocking_wait_wakes_and_consumes_a_cross_thread_signal",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = child.stdout.take().unwrap();
    let (finished_send, finished_recv) = std::sync::mpsc::channel();
    let supervisor = std::thread::spawn(move || {
        let timed_out = finished_recv
            .recv_timeout(std::time::Duration::from_secs(10))
            .is_err();
        if timed_out {
            child.kill().unwrap();
        }
        (timed_out, child.wait().unwrap())
    });

    let mut text = String::new();
    let read_result = output.read_to_string(&mut text);
    let _ = finished_send.send(());
    let (timed_out, status) = supervisor.join().unwrap();
    read_result.unwrap();
    assert!(!timed_out, "wait child did not finish: {text}");
    assert!(status.success(), "wait child failed ({status}): {text}");
}

// Test: Race a worker's wait with a signal from another thread.
// Expected: The worker makes progress, consumes the signal exactly once,
//       and joins; no timing observation is used to infer blocking.
#[test]
fn blocking_wait_wakes_and_consumes_a_cross_thread_signal() {
    in_wait_child(|| {
        let event = std::sync::Arc::new(crate::Event::new());
        let waiter_event = event.clone();
        let (started_send, started_recv) = std::sync::mpsc::channel();
        let (finished_send, finished_recv) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            started_send.send(()).unwrap();
            waiter_event.wait();
            finished_send.send(()).unwrap();
        });
        started_recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        event.signal();
        finished_recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        waiter.join().unwrap();
        assert!(!event.try_wait());
    });
}

// Test: Signal an eventfd whose counter is at its maximum permitted value.
// Expected: Backpressure preserves readiness, and draining the counter
//       allows later signals to succeed.
#[cfg(target_os = "linux")]
#[test]
fn saturated_eventfd_preserves_readiness_and_recovers_after_drain() {
    use std::io::Write;
    use std::os::fd::AsFd;

    let event = crate::Event::new();
    let mut writer = std::fs::File::from(event.as_fd().try_clone_to_owned().unwrap());
    writer.write_all(&(u64::MAX - 1).to_ne_bytes()).unwrap();
    event.signal();
    assert!(event.try_wait());
    assert!(!event.try_wait());
    event.signal();
    assert!(event.try_wait());
    assert!(!event.try_wait());
}

// Test: Wait on repeatedly signaled events, including after reuse.
// Expected: Each wait consumes all coalesced signals, not just one signal.
#[test]
fn wait_consumes_coalesced_signals_and_allows_reuse() {
    let event = crate::Event::new();
    for signals in [1, 4, 2] {
        for _ in 0..signals {
            event.signal();
        }
        event.wait();
        assert!(!event.try_wait());
    }
}

// Test: Observe a borrowed event descriptor using poll before and after
//       signaling, then consume its signal through a clone.
// Expected: Readiness persists across observations until any owner
//       consumes it, matching executor wake-event use.
#[cfg(target_os = "linux")]
#[test]
fn descriptor_readiness_persists_until_a_clone_consumes_it() {
    use std::os::fd::AsFd;
    use std::os::fd::AsRawFd;

    let event = crate::Event::new();
    let observer = event.clone();
    let ready = || {
        let mut fd = libc::pollfd {
            fd: event.as_fd().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: fd describes one live, task-owned event descriptor.
        let count = unsafe { libc::poll(&mut fd, 1, 0) };
        assert!(count == 0 || count == 1);
        assert_eq!(fd.revents & !libc::POLLIN, 0);
        (count, fd.revents)
    };
    assert_eq!(ready(), (0, 0));
    event.signal();
    assert_eq!(ready(), (1, libc::POLLIN));
    assert_eq!(ready(), (1, libc::POLLIN));
    assert!(observer.try_wait());
    assert_eq!(ready(), (0, 0));
    observer.signal();
    assert_eq!(ready(), (1, libc::POLLIN));
    assert!(event.try_wait());
    assert_eq!(ready(), (0, 0));
}

// Test: Serialize two differently signaled events and restore their
//       resources, retaining a clone of the first event.
// Expected: Resource order, readiness and shared ownership survive the
//       mesh adapter and the decoded owner's subsequent destruction.
#[cfg(feature = "mesh")]
#[test]
fn mesh_round_trip_preserves_resource_order_and_shared_readiness() {
    #[cfg(unix)]
    use std::os::fd::OwnedFd as Resource;
    #[cfg(windows)]
    use std::os::windows::io::OwnedHandle as Resource;

    let first = crate::Event::new();
    let survivor = first.clone();
    first.signal();
    let message =
        mesh_protobuf::SerializedMessage::<Resource>::from_message((first, crate::Event::new()));
    assert_eq!(message.resources.len(), 2);
    let (first, second): (crate::Event, crate::Event) = message.into_message().unwrap();
    assert!(!second.try_wait());
    assert!(first.try_wait());
    assert!(!survivor.try_wait());
    first.signal();
    drop(first);
    assert!(survivor.try_wait());
    assert!(!survivor.try_wait());
    second.signal();
    assert!(!survivor.try_wait());
    assert!(second.try_wait());
    assert!(!second.try_wait());
}

// Test: Decode an event message with no associated operating-system
//       resource, both with empty data and a resource-reference field.
// Expected: The mesh adapter rejects missing resources instead of
//       constructing a fresh or invalid event.
#[cfg(feature = "mesh")]
#[test]
fn mesh_decode_rejects_missing_event_resources() {
    #[cfg(unix)]
    use std::os::fd::OwnedFd as Resource;
    #[cfg(windows)]
    use std::os::windows::io::OwnedHandle as Resource;

    use std::error::Error as _;

    for data in [vec![], vec![0x0f]] {
        let message = mesh_protobuf::SerializedMessage::<Resource> {
            data,
            resources: Vec::new(),
        };
        let error = message.into_message::<(crate::Event,)>().unwrap_err();
        assert_eq!(error.source().unwrap().to_string(), "missing resource");
    }
}
