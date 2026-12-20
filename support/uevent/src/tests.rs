// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use pal_async::DefaultDriver;
use pal_async::task::Spawn;
use std::collections::VecDeque;
use std::os::unix::net::UnixDatagram;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use test_with_tracing::test;

const BLOCK_MAJOR_SCSI: u32 = 8;
const BLOCK_MINOR_FIRST: u32 = 1;
const BLOCK_MINOR_SECOND: u32 = 2;
const INVALID_UTF8_DATAGRAM: &[u8] = &[0xff];
const RESCAN_DATAGRAM: &[u8] = b"rescan\0RESCAN=true\0";
const SYSFS_ROOT: &str = "/sys";

// (property payload without header, cumulative resize callback count).
const RESIZE_FILTER_CASES: &[(&str, usize)] = &[
    (
        "RESIZE=1\0SUBSYSTEM=block\0ACTION=change\0MAJOR=8\0MINOR=1",
        1,
    ),
    ("RESIZE=1\0SUBSYSTEM=block\0ACTION=add\0MAJOR=8\0MINOR=1", 1),
    (
        "RESIZE=1\0SUBSYSTEM=other\0ACTION=change\0MAJOR=8\0MINOR=1",
        1,
    ),
    (
        "RESIZE=1\0SUBSYSTEM=block\0ACTION=change\0MAJOR=bad\0MINOR=1",
        1,
    ),
    (
        "RESIZE=1\0SUBSYSTEM=block\0ACTION=change\0MAJOR=9\0MINOR=1",
        1,
    ),
    (
        "RESIZE=1\0SUBSYSTEM=block\0ACTION=change\0MAJOR=8\0MINOR=bad",
        1,
    ),
    (
        "RESIZE=1\0SUBSYSTEM=block\0ACTION=change\0MAJOR=8\0MINOR=2",
        1,
    ),
    ("RESIZE=1\0SUBSYSTEM=block\0ACTION=change\0MAJOR=8", 1),
    (
        "RESIZE=0\0SUBSYSTEM=block\0ACTION=change\0MAJOR=8\0MINOR=1",
        1,
    ),
    ("RESCAN=true", 2),
    ("RESCAN=false", 2),
];

const DECODED_EVENT_KEYS: [&str; 5] = ["ACTION", "DEVPATH", "DRIVER", "SEQNUM", "VALUE"];

// (raw datagram, expected header, expected values for DECODED_EVENT_KEYS).
const DATAGRAM_DECODE_CASES: &[(&str, &str, [Option<&str>; 5])] = &[
    (
        "add@/devices/example\0VALUE=left=右\0SEQNUM=18446744073709551615\0DRIVER=\0DEVPATH=/devices/example\0ACTION=add\0",
        "add@/devices/example",
        [
            Some("add"),
            Some("/devices/example"),
            Some(""),
            Some("18446744073709551615"),
            Some("left=右"),
        ],
    ),
    (
        "remove@/devices/example\0ACTION=remove\0DEVPATH=/devices/example",
        "remove@/devices/example",
        [Some("remove"), Some("/devices/example"), None, None, None],
    ),
    ("rescan\0RESCAN=true\0", "rescan", [None; 5]),
];

fn fixture(driver: &DefaultDriver) -> (UeventListener, UnixDatagram) {
    let (receive, peer) = UnixDatagram::pair().unwrap();
    let socket = PolledSocket::new(driver, Socket::from(receive)).unwrap();
    let (send, recv) = mesh::mpsc_channel();
    let task = ListenerTask {
        socket,
        callbacks: Vec::new(),
        recv,
        next_id: 0,
    };
    let task = driver.spawn("uevent-test", task.run());
    (UeventListener { _task: task, send }, peer)
}

async fn barrier(listener: &UeventListener) {
    drop(listener.add_custom_callback(|_| {}).await);
}

fn emit(peer: &UnixDatagram, bytes: &[u8]) {
    assert_eq!(peer.send(bytes).unwrap(), bytes.len());
}

async fn register_counter(listener: &UeventListener) -> (CallbackHandle, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::new(0));
    let handle = listener
        .add_custom_callback({
            let count = count.clone();
            move |_| {
                count.fetch_add(1, Ordering::SeqCst);
            }
        })
        .await;
    (handle, count)
}

async fn register_resize_counter(
    listener: &UeventListener,
    major: u32,
    minor: u32,
) -> (CallbackHandle, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::new(0));
    let handle = listener
        .add_block_resize_callback(major, minor, {
            let count = count.clone();
            move || {
                count.fetch_add(1, Ordering::SeqCst);
            }
        })
        .await;
    (handle, count)
}

async fn register_event_observer<const N: usize>(
    listener: &UeventListener,
    keys: [&'static str; N],
) -> (
    CallbackHandle,
    mesh::Receiver<(String, [Option<String>; N])>,
) {
    let (send, receive) = mesh::channel();
    let handle = listener
        .add_custom_callback(move |Notification::Event(event)| {
            send.send((
                event.header().to_owned(),
                keys.map(|key| event.get(key).map(str::to_owned)),
            ));
        })
        .await;
    (handle, receive)
}

async fn register_signal_observer(
    listener: &UeventListener,
) -> (CallbackHandle, mesh::Receiver<()>) {
    let (send, receive) = mesh::channel();
    let handle = listener.add_custom_callback(move |_| send.send(())).await;
    (handle, receive)
}

async fn emit_and_sync(
    listener: &UeventListener,
    peer: &UnixDatagram,
    observer: &mut mesh::Receiver<()>,
    payload: &[u8],
) {
    emit(peer, payload);
    observer.next().await.unwrap();
    barrier(listener).await;
}

fn block_resize_payload(major: u32, minor: u32) -> Vec<u8> {
    format!(
        "change@/devices/disk{minor}\0ACTION=change\0SUBSYSTEM=block\0MAJOR={major}\0MINOR={minor}\0RESIZE=1\0"
    )
    .into_bytes()
}

// Test: Decode an injected datagram and deliver it to multiple callbacks.
// Expected: Header and properties survive unsorted input, malformed fields are
//       ignored, embedded equals survive, and drop unregisters the callback.
#[pal_async::async_test]
async fn callbacks_decode_properties_and_unregister(driver: DefaultDriver) {
    let (listener, peer) = fixture(&driver);
    let (handle, count) = register_counter(&listener).await;
    let (_observer, mut receive) =
        register_event_observer(&listener, ["A", "B", "VAL", "MISSING"]).await;
    emit(
        &peer,
        b"change@/devices/example\0B=second\0ignored\0VAL=left=right\0A=first\0",
    );
    let (header, properties) = receive.next().await.unwrap();
    assert_eq!(header, "change@/devices/example");
    assert_eq!(
        properties,
        [
            Some("first".into()),
            Some("second".into()),
            Some("left=right".into()),
            None,
        ]
    );
    assert_eq!(count.load(Ordering::SeqCst), 1);
    drop(handle);
    barrier(&listener).await;
    emit(&peer, b"another\0");
    assert_eq!(receive.next().await.unwrap().0, "another");
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

// Test: Inject block-resize events with matching, absent and malformed filters.
// Expected: Only the exact block/change/major/minor/resize tuple or a rescan
//       notification invokes the resize callback.
#[pal_async::async_test]
async fn resize_callbacks_require_matching_fields_or_rescan(driver: DefaultDriver) {
    let (listener, peer) = fixture(&driver);
    let (_resize, count) =
        register_resize_counter(&listener, BLOCK_MAJOR_SCSI, BLOCK_MINOR_FIRST).await;
    let (_observer, mut receive) = register_signal_observer(&listener).await;
    for &(fields, expected) in RESIZE_FILTER_CASES {
        emit(&peer, format!("event\0{fields}\0").as_bytes());
        receive.next().await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), expected, "{fields:?}");
    }
}

// Test: Wait for a nonexistent path, ignore irrelevant events, then create it.
// Expected: The waiter stays pending until an add event observes the new path.
#[pal_async::async_test]
async fn devpath_waiter_observes_creation_after_registration(driver: DefaultDriver) {
    let (listener, peer) = fixture(&driver);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("device");
    let wait = listener.wait_for_devpath(&path);
    let mut wait = std::pin::pin!(wait);
    assert!(futures::poll!(wait.as_mut()).is_pending());
    barrier(&listener).await;
    assert!(futures::poll!(wait.as_mut()).is_pending());
    let (_observer, mut receive) = register_signal_observer(&listener).await;
    for bytes in [&b"event\0ACTION=change\0"[..], &b"event\0ACTION=add\0"[..]] {
        emit(&peer, bytes);
        receive.next().await.unwrap();
        assert!(futures::poll!(wait.as_mut()).is_pending());
    }
    std::fs::write(&path, []).unwrap();
    emit(&peer, b"event\0ACTION=add\0");
    wait.await.unwrap();
}

// Test: Check existing paths, dangling symlinks and a path through a file.
// Expected: Existing paths and symlink metadata complete successfully, while
//       NotADirectory is returned rather than waiting forever.
#[pal_async::async_test]
async fn devpath_fast_paths_and_metadata_errors(driver: DefaultDriver) {
    let (listener, _) = fixture(&driver);
    let directory = tempfile::tempdir().unwrap();
    listener.wait_for_devpath(directory.path()).await.unwrap();
    let link = directory.path().join("dangling");
    std::os::unix::fs::symlink(directory.path().join("absent"), &link).unwrap();
    listener.wait_for_devpath(&link).await.unwrap();
    let file = directory.path().join("file");
    std::fs::write(&file, []).unwrap();
    assert_eq!(
        listener
            .wait_for_devpath(&file.join("child"))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotADirectory
    );
}

// Test: Look for an existing child, reject a non-directory, and request a slow
//       scan outside sysfs when no child matches.
// Expected: Matching children return with the filesystem flag, and invalid
//       parent paths return explicit filesystem or devpath errors.
#[pal_async::async_test]
async fn child_scan_returns_matches_and_rejects_invalid_parents(driver: DefaultDriver) {
    let (listener, _) = fixture(&driver);
    let directory = tempfile::tempdir().unwrap();
    let child = directory.path().join("child");
    std::fs::write(&child, []).unwrap();
    let found = listener
        .wait_for_matching_child(directory.path(), |path, from_event| async move {
            assert!(!from_event);
            (path.file_name().unwrap() == "child").then_some(path)
        })
        .await
        .unwrap();
    assert_eq!(found, child);
    assert_eq!(
        listener
            .wait_for_matching_child(&child, |_, _| async { None::<()> })
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotADirectory
    );
    assert_eq!(
        listener
            .wait_for_matching_child(directory.path(), |_, _| async { None::<()> })
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

// Test: Wait for a direct sysfs child on an isolated simulated uevent socket.
// Expected: Non-add events, missing paths and unrelated parents are ignored;
//       the matching add event supplies its child path and event-origin flag.
#[pal_async::async_test]
async fn child_waiter_filters_events_without_modifying_sysfs(driver: DefaultDriver) {
    let (listener, peer) = fixture(&driver);
    let wait = listener
        .wait_for_matching_child(Path::new(SYSFS_ROOT), |path, from_event| async move {
            from_event.then_some(path)
        });
    let mut wait = std::pin::pin!(wait);
    assert!(futures::poll!(wait.as_mut()).is_pending());
    barrier(&listener).await;
    assert!(futures::poll!(wait.as_mut()).is_pending());
    let (_observer, mut receive) = register_signal_observer(&listener).await;
    for bytes in [
        &b"event\0ACTION=change\0DEVPATH=/unit-test-child\0"[..],
        &b"event\0ACTION=add\0"[..],
        &b"event\0ACTION=add\0DEVPATH=/unrelated/child\0"[..],
    ] {
        emit(&peer, bytes);
        receive.next().await.unwrap();
        assert!(futures::poll!(wait.as_mut()).is_pending());
    }
    emit(&peer, b"event\0ACTION=add\0DEVPATH=/unit-test-child\0");
    assert_eq!(wait.await.unwrap(), Path::new("/sys/unit-test-child"));
}

// Test: Change a child's matching condition after the waiter is registered and
//       issue a rescan notification through the simulated event socket.
// Expected: Rescan revisits existing sysfs children and reports a filesystem
//       match without requiring any host sysfs modification.
#[pal_async::async_test]
async fn rescan_rechecks_existing_children(driver: DefaultDriver) {
    let (listener, peer) = fixture(&driver);
    let ready = Arc::new(AtomicBool::new(false));
    let wait = listener.wait_for_matching_child(Path::new(SYSFS_ROOT), {
        let ready = ready.clone();
        move |path, from_event| {
            let ready = ready.clone();
            async move {
                assert!(!from_event);
                ready.load(Ordering::SeqCst).then_some(path)
            }
        }
    });
    let mut wait = std::pin::pin!(wait);
    assert!(futures::poll!(wait.as_mut()).is_pending());
    barrier(&listener).await;
    assert!(futures::poll!(wait.as_mut()).is_pending());
    ready.store(true, Ordering::SeqCst);
    emit(&peer, RESCAN_DATAGRAM);
    let found = wait.await.unwrap();
    assert_eq!(found.parent(), Some(Path::new(SYSFS_ROOT)));
    assert!(found.exists());
}

// Test: Create a devpath while callback registration is being acknowledged.
// Expected: The registration-race recheck finds it without needing an event.
#[pal_async::async_test]
async fn devpath_registration_race_does_not_lose_creation(driver: DefaultDriver) {
    let (listener, _) = fixture(&driver);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("device");
    let wait = listener.wait_for_devpath(&path);
    let mut wait = std::pin::pin!(wait);
    assert!(futures::poll!(wait.as_mut()).is_pending());
    barrier(&listener).await;
    std::fs::write(&path, []).unwrap();
    wait.await.unwrap();
}

// Test: Inject invalid UTF-8 while a callback is registered.
// Expected: The listener closes the callback stream instead of delivering a
//       partially decoded event, and its worker terminates cleanly.
#[pal_async::async_test]
async fn invalid_utf8_terminates_delivery_without_partial_notification(driver: DefaultDriver) {
    let (listener, peer) = fixture(&driver);
    let (handle, mut receive) = register_signal_observer(&listener).await;
    emit(&peer, INVALID_UTF8_DATAGRAM);
    assert!(receive.next().await.is_none());
    drop(handle);
    listener._task.await;
}

// Test: Drop the listener owner with and without a surviving callback handle.
// Expected: An idle worker stops; a retained handle keeps delivery alive until
//       its removal closes the callback stream and allows the worker to stop.
#[pal_async::async_test]
async fn listener_worker_stops_when_its_owner_is_dropped(driver: DefaultDriver) {
    let (listener, _peer) = fixture(&driver);
    let UeventListener { _task, send } = listener;
    drop(send);
    _task.await;

    let (listener, peer) = fixture(&driver);
    let (handle, mut receive) = register_event_observer(&listener, []).await;
    let UeventListener { _task, send } = listener;
    drop(send);
    emit(&peer, b"change@/devices/retained\0");
    assert_eq!(receive.next().await.unwrap().0, "change@/devices/retained");
    drop(handle);
    assert!(receive.next().await.is_none());
    _task.await;
}

// Test: Construct the public listener on its real read-only netlink source.
// Expected: Removing one callback releases its captured sender but preserves
//       its peer's resources, without injecting events or changing devices.
#[pal_async::async_test]
async fn real_listener_registers_and_removes_callbacks(driver: DefaultDriver) {
    let listener = UeventListener::new(&driver).unwrap();
    // Unsent oneshots signal when callbacks release captured resources.
    let (send, receive) = mesh::oneshot::<()>();
    let handle = listener
        .add_custom_callback(move |_| {
            let _ = &send;
        })
        .await;
    let (peer_send, peer_receive) = mesh::oneshot::<()>();
    let peer_handle = listener
        .add_custom_callback(move |_| {
            let _ = &peer_send;
        })
        .await;
    drop(handle);
    barrier(&listener).await;
    assert!(receive.await.is_err());
    let mut peer_receive = std::pin::pin!(peer_receive);
    assert!(futures::poll!(peer_receive.as_mut()).is_pending());
    drop(peer_handle);
    barrier(&listener).await;
    assert!(peer_receive.await.is_err());
}

// Test: Lose the listener to an invalid datagram while waiting for a child.
// Expected: The pending child search returns an explicit error instead of
//       hanging after its event source has terminated.
#[pal_async::async_test]
async fn child_waiter_reports_a_failed_event_source(driver: DefaultDriver) {
    let (listener, peer) = fixture(&driver);
    let wait = listener.wait_for_matching_child(Path::new(SYSFS_ROOT), |_, _| async { None::<()> });
    let mut wait = std::pin::pin!(wait);
    assert!(futures::poll!(wait.as_mut()).is_pending());
    barrier(&listener).await;
    assert!(futures::poll!(wait.as_mut()).is_pending());
    emit(&peer, INVALID_UTF8_DATAGRAM);
    let error = wait.await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("Did not find a matching path"));
}

// Test: Change a child's matching condition during callback registration.
// Expected: The post-registration scan returns the filesystem match without
//       requiring a device event.
#[pal_async::async_test]
async fn child_registration_race_rechecks_the_matching_condition(driver: DefaultDriver) {
    let (listener, _peer) = fixture(&driver);
    let ready = AtomicBool::new(false);
    let wait = listener.wait_for_matching_child(Path::new(SYSFS_ROOT), |path, from_event| {
        let matches = ready.load(Ordering::SeqCst);
        async move {
            assert!(!from_event);
            matches.then_some(path)
        }
    });
    let mut wait = std::pin::pin!(wait);
    assert!(futures::poll!(wait.as_mut()).is_pending());
    barrier(&listener).await;
    ready.store(true, Ordering::SeqCst);
    let found = wait.await.unwrap();
    assert_eq!(found.parent(), Some(Path::new(SYSFS_ROOT)));
    assert!(found.exists());
}

fn load_counts(counts: &[&Arc<AtomicUsize>; 2]) -> [usize; 2] {
    [
        counts[0].load(Ordering::SeqCst),
        counts[1].load(Ordering::SeqCst),
    ]
}

// Test: Interleave resize events for two devices and remove their callbacks.
// Expected: Each resize reaches only its device, rescan reaches both, and
//       removing one callback leaves the other's delivery and removal intact.
#[pal_async::async_test]
async fn resize_subscriptions_stay_independent_during_removal(driver: DefaultDriver) {
    let (listener, peer) = fixture(&driver);
    let (first_h, first_c) =
        register_resize_counter(&listener, BLOCK_MAJOR_SCSI, BLOCK_MINOR_FIRST).await;
    let (second_h, second_c) =
        register_resize_counter(&listener, BLOCK_MAJOR_SCSI, BLOCK_MINOR_SECOND).await;
    let (_observer, mut receive) = register_signal_observer(&listener).await;
    let counts = [&first_c, &second_c];
    for (minor, expected) in [
        (BLOCK_MINOR_SECOND, [0, 1]),
        (BLOCK_MINOR_FIRST, [1, 1]),
        (BLOCK_MINOR_SECOND, [1, 2]),
    ] {
        let payload = block_resize_payload(BLOCK_MAJOR_SCSI, minor);
        emit_and_sync(&listener, &peer, &mut receive, &payload).await;
        assert_eq!(load_counts(&counts), expected);
    }
    let mut handles = VecDeque::from([first_h, second_h]);
    for expected in [[2, 3], [2, 4], [2, 4]] {
        emit_and_sync(&listener, &peer, &mut receive, RESCAN_DATAGRAM).await;
        assert_eq!(load_counts(&counts), expected);
        if let Some(handle) = handles.pop_front() {
            drop(handle);
            barrier(&listener).await;
        }
    }
}

// Test: Deliver differently sized datagrams containing device properties.
// Expected: Each callback receives its own complete header and field values;
//       Unicode, empty values and embedded equals signs survive decoding.
#[pal_async::async_test]
async fn datagram_payloads_do_not_leak_into_following_events(driver: DefaultDriver) {
    let (listener, peer) = fixture(&driver);
    let (_handle, mut receive) = register_event_observer(&listener, DECODED_EVENT_KEYS).await;
    for &(bytes, header, fields) in DATAGRAM_DECODE_CASES {
        emit(&peer, bytes.as_bytes());
        assert_eq!(
            receive.next().await.unwrap(),
            (
                header.to_owned(),
                fields.map(|value| value.map(str::to_owned)),
            )
        );
    }
}

// Test: Cancel one registered devpath waiter while another is still pending.
// Expected: Cancellation leaves the listener usable, and a later add event
//       completes the surviving waiter with its own path.
#[pal_async::async_test]
async fn cancelled_devpath_waiter_preserves_peer_progress(driver: DefaultDriver) {
    let (listener, peer) = fixture(&driver);
    let directory = tempfile::tempdir().unwrap();
    let cancelled_path = directory.path().join("cancelled");
    let surviving_path = directory.path().join("surviving");
    let mut cancelled = Box::pin(listener.wait_for_devpath(&cancelled_path));
    let mut surviving = Box::pin(listener.wait_for_devpath(&surviving_path));
    assert!(futures::poll!(cancelled.as_mut()).is_pending());
    assert!(futures::poll!(surviving.as_mut()).is_pending());
    barrier(&listener).await;
    assert!(futures::poll!(cancelled.as_mut()).is_pending());
    assert!(futures::poll!(surviving.as_mut()).is_pending());
    drop(cancelled);
    barrier(&listener).await;
    let (_observer, mut receive) = register_event_observer(&listener, []).await;
    std::fs::write(&cancelled_path, []).unwrap();
    emit(&peer, b"add@/devices/cancelled\0ACTION=add\0");
    assert_eq!(receive.next().await.unwrap().0, "add@/devices/cancelled");
    assert!(futures::poll!(surviving.as_mut()).is_pending());
    std::fs::write(&surviving_path, []).unwrap();
    emit(&peer, b"add@/devices/surviving\0ACTION=add\0");
    surviving.await.unwrap();
    assert_eq!(receive.next().await.unwrap().0, "add@/devices/surviving");
}
