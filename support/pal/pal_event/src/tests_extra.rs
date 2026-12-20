// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::Event;
use std::io::Read;
use std::time::Duration;
use test_with_tracing::test;

const CHILD_ENV_VAR: &str = "PAL_EVENT_WAIT_TEST_CHILD";
const CHILD_TIMEOUT: Duration = Duration::from_secs(10);
const THREAD_SYNC_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(target_os = "linux")]
const EVENTFD_MAX_COUNTER: u64 = u64::MAX - 1;
#[cfg(feature = "mesh")]
const MISSING_RESOURCE_WIRE_TAG: u8 = 0x0f;

// Bound a blocking-wait regression to its own child process. The supervisor
// owns, terminates on timeout, and reaps that child even if wait never returns.
fn run_in_wait_child(test_path: &str, body: impl FnOnce()) {
    if std::env::var_os(CHILD_ENV_VAR).is_some() {
        body();
        return;
    }

    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_path, "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV_VAR, "1")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = child.stdout.take().unwrap();
    let (finished_send, finished_recv) = std::sync::mpsc::channel();
    let supervisor = std::thread::spawn(move || {
        let timed_out = finished_recv.recv_timeout(CHILD_TIMEOUT).is_err();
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

#[cfg(target_os = "linux")]
fn poll_event_readiness(event: &Event) -> (libc::c_int, libc::c_short) {
    use std::os::fd::AsFd;
    use std::os::fd::AsRawFd;

    let mut fd = libc::pollfd {
        fd: event.as_fd().as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `fd` describes one live, caller-owned event descriptor.
    let count = unsafe { libc::poll(&mut fd, 1, 0) };
    assert!(count == 0 || count == 1);
    assert_eq!(fd.revents & !libc::POLLIN, 0);
    (count, fd.revents)
}

// Test: Poll an unready event, signal it repeatedly, and compare it with an
// independent event.
// Expected: Signals coalesce without leaking between events, and consumed
// events can be signaled again.
#[test]
fn signals_coalesce_and_events_remain_independent() {
    let event = Event::new();
    let other = Event::new();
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

// Test: Clone an event, round-trip owned and borrowed descriptors, and drop
// the original owners.
// Expected: Surviving handles share readiness and remain usable after other
// handles are dropped.
#[cfg(unix)]
#[test]
fn descriptor_round_trips_preserve_shared_readiness_and_ownership() {
    use std::os::fd::AsFd;
    use std::os::fd::OwnedFd;

    let event = Event::new();
    let cloned = event.clone();
    let borrowed = Event::from(event.as_fd().try_clone_to_owned().unwrap());
    event.signal();
    let descriptor: OwnedFd = event.into();
    let restored = Event::from(descriptor);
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

// Test: Race a worker thread's wait with a signal from another thread inside a
// supervised child process.
// Expected: The worker wakes, consumes the signal once, and joins cleanly.
#[test]
fn blocking_wait_wakes_and_consumes_a_cross_thread_signal() {
    run_in_wait_child(
        "tests_extra::blocking_wait_wakes_and_consumes_a_cross_thread_signal",
        || {
            let event = std::sync::Arc::new(Event::new());
            let waiter_event = event.clone();
            let (started_send, started_recv) = std::sync::mpsc::channel();
            let (finished_send, finished_recv) = std::sync::mpsc::channel();
            let waiter = std::thread::spawn(move || {
                started_send.send(()).unwrap();
                waiter_event.wait();
                finished_send.send(()).unwrap();
            });
            started_recv.recv_timeout(THREAD_SYNC_TIMEOUT).unwrap();
            event.signal();
            finished_recv.recv_timeout(THREAD_SYNC_TIMEOUT).unwrap();
            waiter.join().unwrap();
            assert!(!event.try_wait());
        },
    );
}

// Test: Signal an eventfd whose counter is already at its maximum value.
// Expected: Saturation backpressure preserves readiness, and draining the
// counter allows subsequent signals to succeed.
#[cfg(target_os = "linux")]
#[test]
fn saturated_eventfd_preserves_readiness_and_recovers_after_drain() {
    use std::io::Write;
    use std::os::fd::AsFd;

    let event = Event::new();
    let mut writer = std::fs::File::from(event.as_fd().try_clone_to_owned().unwrap());
    writer
        .write_all(&EVENTFD_MAX_COUNTER.to_ne_bytes())
        .unwrap();
    event.signal();
    assert!(event.try_wait());
    assert!(!event.try_wait());
    event.signal();
    assert!(event.try_wait());
    assert!(!event.try_wait());
}

// Test: Wait on repeatedly signaled events across multiple reuse cycles.
// Expected: Each wait consumes all coalesced signals and leaves the event
// unready for the next cycle.
#[test]
fn wait_consumes_coalesced_signals_and_allows_reuse() {
    let event = Event::new();
    for signals in [1, 4, 2] {
        for _ in 0..signals {
            event.signal();
        }
        event.wait();
        assert!(!event.try_wait());
    }
}

// Test: Observe a borrowed event descriptor with poll before and after
// signaling, then consume readiness through a clone.
// Expected: Readiness persists across repeated polls until any handle
// consumes the signal.
#[cfg(target_os = "linux")]
#[test]
fn descriptor_readiness_persists_until_a_clone_consumes_it() {
    let event = Event::new();
    let observer = event.clone();
    assert_eq!(poll_event_readiness(&event), (0, 0));
    event.signal();
    assert_eq!(poll_event_readiness(&event), (1, libc::POLLIN));
    assert_eq!(poll_event_readiness(&event), (1, libc::POLLIN));
    assert!(observer.try_wait());
    assert_eq!(poll_event_readiness(&event), (0, 0));
    observer.signal();
    assert_eq!(poll_event_readiness(&event), (1, libc::POLLIN));
    assert!(event.try_wait());
    assert_eq!(poll_event_readiness(&event), (0, 0));
}

// Test: Serialize two differently signaled events via mesh and restore them
// while retaining a clone of the first event.
// Expected: Resource order, readiness, and shared ownership survive mesh
// round-trip and dropping the decoded owner.
#[cfg(feature = "mesh")]
#[test]
fn mesh_round_trip_preserves_resource_order_and_shared_readiness() {
    #[cfg(unix)]
    use std::os::fd::OwnedFd as Resource;
    #[cfg(windows)]
    use std::os::windows::io::OwnedHandle as Resource;

    let first = Event::new();
    let survivor = first.clone();
    first.signal();
    let message = mesh_protobuf::SerializedMessage::<Resource>::from_message((first, Event::new()));
    assert_eq!(message.resources.len(), 2);
    let (first, second): (Event, Event) = message.into_message().unwrap();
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

// Test: Decode a mesh event message carrying no operating-system resources,
// with both empty payload bytes and a resource-reference tag.
// Expected: Decoding fails with a missing-resource error instead of creating
// an event.
#[cfg(feature = "mesh")]
#[test]
fn mesh_decode_rejects_missing_event_resources() {
    #[cfg(unix)]
    use std::os::fd::OwnedFd as Resource;
    #[cfg(windows)]
    use std::os::windows::io::OwnedHandle as Resource;

    use std::error::Error as _;

    for data in [vec![], vec![MISSING_RESOURCE_WIRE_TAG]] {
        let message = mesh_protobuf::SerializedMessage::<Resource> {
            data,
            resources: Vec::new(),
        };
        let error = message.into_message::<(Event,)>().unwrap_err();
        assert_eq!(error.source().unwrap().to_string(), "missing resource");
    }
}
