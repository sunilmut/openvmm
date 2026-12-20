// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral unit tests for `net_backend` endpoints, queues, packet
//! linearization, and `DisconnectableEndpoint` lifecycle contracts.

use crate::BufferAccess;
use crate::DisconnectableEndpoint;
use crate::DisconnectableEndpointControl;
use crate::Endpoint;
use crate::EndpointAction;
use crate::Queue;
use crate::QueueConfig;
use crate::RssConfig;
use crate::RxId;
use crate::RxMetadata;
use crate::RxOffloadSupport;
use crate::TxId;
use crate::TxMetadata;
use crate::TxSegment;
use crate::TxSegmentType;
use crate::VlanMetadata;
use crate::linearize;
use crate::loopback::LoopbackEndpoint;
use crate::null::NullEndpoint;
use crate::null::NullResolver;
use crate::resolve::ResolveEndpointParams;
use crate::tests::Bufs;
use async_trait::async_trait;
use futures::StreamExt;
use guestmem::GuestMemory;
use guestmem::GuestMemoryError;
use guestmem::GuestMemoryErrorKind;
use inspect::InspectMut;
use net_backend_resources::mac_address::MacAddress;
use net_backend_resources::null::NullHandle;
use pal_async::DefaultDriver;
use std::future::pending;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Waker;
use test_with_tracing::test;
use vm_resource::ResolveResource;

fn pool() -> Bufs {
    Bufs::new(GuestMemory::allocate(256 * 1024))
}

fn configs(driver: &DefaultDriver, count: usize) -> Vec<QueueConfig> {
    (0..count)
        .map(|_| QueueConfig {
            driver: Box::new(driver.clone()),
            enabled_rx_offloads: RxOffloadSupport::default(),
        })
        .collect()
}

fn packet(gpa: u64, len: u32) -> TxSegment {
    TxSegment {
        gpa,
        len,
        ty: TxSegmentType::Head(TxMetadata {
            id: TxId(7),
            segment_count: 1,
            len,
            ..Default::default()
        }),
    }
}

fn two_segment_packet(head_gpa: u64, tail_gpa: u64, vlan: Option<VlanMetadata>) -> [TxSegment; 2] {
    [
        TxSegment {
            gpa: head_gpa,
            len: 4,
            ty: TxSegmentType::Head(TxMetadata {
                id: TxId(5),
                segment_count: 2,
                len: 8,
                vlan,
                ..Default::default()
            }),
        },
        TxSegment {
            gpa: tail_gpa,
            len: 4,
            ty: TxSegmentType::Tail,
        },
    ]
}

fn context() -> Context<'static> {
    Context::from_waker(Waker::noop())
}

fn received(pool: &Bufs, id: RxId, expected: &[u8]) {
    let mut addresses = Vec::new();
    pool.push_guest_addresses(id, &mut addresses);
    assert!(pool.capacity(id) as usize >= expected.len());
    let mut actual = vec![0; expected.len()];
    pool.guest_memory()
        .read_at(addresses[0].gpa, &mut actual)
        .unwrap();
    assert_eq!(actual, expected);
    let metadata = pool.rx_metadata(id).unwrap();
    assert_eq!((metadata.len, metadata.offset), (expected.len(), 0));
}

fn poll_one_rx(queue: &mut dyn Queue, pool: &mut Bufs) -> RxId {
    let mut done = [RxId(99)];
    assert_eq!(queue.rx_poll(pool, &mut done).unwrap(), 1);
    done[0]
}

fn write_head_tail(pool: &Bufs) {
    pool.guest_memory().write_at(0x20000, b"head").unwrap();
    pool.guest_memory().write_at(0x21000, b"tail").unwrap();
}

async fn connect_and_ack(
    endpoint: &mut DisconnectableEndpoint,
    control: &mut DisconnectableEndpointControl,
    backend: Box<dyn Endpoint>,
) {
    control.connect(backend).unwrap();
    assert_eq!(
        endpoint.wait_for_endpoint_action().await,
        EndpointAction::RestartRequired
    );
}

async fn open_queues(
    endpoint: &mut dyn Endpoint,
    driver: &DefaultDriver,
    count: usize,
    rss: Option<&RssConfig<'_>>,
) -> Vec<Box<dyn Queue>> {
    let mut queues = Vec::new();
    endpoint
        .get_queues(configs(driver, count), rss, &mut queues)
        .await
        .unwrap();
    queues
}

#[derive(InspectMut)]
#[inspect(skip)]
struct ScriptedEndpoint {
    ordered: bool,
    inner: NullEndpoint,
    events: mesh::Receiver<EndpointAction>,
    stops: Arc<AtomicUsize>,
    vf: AtomicBool,
}

#[async_trait]
impl Endpoint for ScriptedEndpoint {
    fn endpoint_type(&self) -> &'static str {
        "scripted"
    }

    async fn get_queues(
        &mut self,
        config: Vec<QueueConfig>,
        rss: Option<&RssConfig<'_>>,
        queues: &mut Vec<Box<dyn Queue>>,
    ) -> anyhow::Result<()> {
        self.inner.get_queues(config, rss, queues).await
    }

    async fn stop(&mut self) {
        self.stops.fetch_add(1, Ordering::SeqCst);
    }

    fn is_ordered(&self) -> bool {
        self.ordered
    }

    fn tx_fast_completions(&self) -> bool {
        true
    }

    fn link_speed(&self) -> u64 {
        123_000_000
    }

    async fn set_data_path_to_guest_vf(&self, use_vf: bool) -> anyhow::Result<()> {
        self.vf.store(use_vf, Ordering::SeqCst);
        Ok(())
    }

    async fn get_data_path_to_guest_vf(&self) -> anyhow::Result<bool> {
        Ok(self.vf.load(Ordering::SeqCst))
    }

    async fn wait_for_endpoint_action(&mut self) -> EndpointAction {
        match self.events.next().await {
            Some(action) => action,
            None => pending().await,
        }
    }
}

fn scripted(
    ordered: bool,
) -> (
    ScriptedEndpoint,
    mesh::Sender<EndpointAction>,
    Arc<AtomicUsize>,
) {
    let (send, events) = mesh::channel();
    let stops = Arc::new(AtomicUsize::new(0));
    (
        ScriptedEndpoint {
            ordered,
            inner: NullEndpoint::new(),
            events,
            stops: stops.clone(),
            vf: AtomicBool::new(false),
        },
        send,
        stops,
    )
}

async fn disconnect(
    endpoint: &mut DisconnectableEndpoint,
    control: &mut DisconnectableEndpointControl,
) -> Option<Box<dyn Endpoint>> {
    let mut disconnect = std::pin::pin!(control.disconnect());
    assert!(futures::poll!(disconnect.as_mut()).is_pending());
    assert_eq!(
        endpoint.wait_for_endpoint_action().await,
        EndpointAction::RestartRequired
    );
    // The documented acknowledgement waits until the next action poll.
    let mut next_action = std::pin::pin!(endpoint.wait_for_endpoint_action());
    assert!(futures::poll!(next_action.as_mut()).is_pending());
    disconnect.await.unwrap()
}

// Test: Resolve a null endpoint and inspect its capabilities and VF errors.
// Expected: Offloads, multiqueue sizing, and link speed match null defaults,
// and enabling or querying a guest VF returns explicit errors.
#[pal_async::async_test]
async fn null_endpoint_advertises_capabilities_and_rejects_vf(_driver: DefaultDriver) {
    let params = ResolveEndpointParams {
        mac_address: MacAddress::new([2, 0, 0, 0, 0, 1]),
    };
    let endpoint = NullResolver.resolve(NullHandle, params).unwrap().0;
    assert_eq!(endpoint.endpoint_type(), "null");
    assert!(endpoint.is_ordered() && !endpoint.tx_fast_completions());
    let offloads = endpoint.tx_offload_support();
    assert!(offloads.ipv4_header && offloads.tcp && offloads.udp && offloads.tso && offloads.uso);
    assert!(endpoint.multiqueue_support().max_queues >= 2);
    assert_eq!(endpoint.multiqueue_support().indirection_table_size, 128);
    assert_eq!(endpoint.link_speed(), 10_000_000_000);
    let err = endpoint.set_data_path_to_guest_vf(true).await.unwrap_err();
    assert_eq!(err.to_string(), "Null endpoint cannot switch to a guest VF");
    endpoint.set_data_path_to_guest_vf(false).await.unwrap();
    let err = endpoint.get_data_path_to_guest_vf().await.unwrap_err();
    assert_eq!(err.to_string(), "Unsupported in current endpoint");
}

// Test: Allocate two null queues and post TX and RX work to each.
// Expected: Transmits complete synchronously without reading memory, while
// posted receives stay pending and uncompleted.
#[pal_async::async_test]
async fn null_endpoint_drops_transmits_and_never_completes_receives(driver: DefaultDriver) {
    let mut endpoint = NullEndpoint::new();
    let mut queues = open_queues(&mut endpoint, &driver, 2, None).await;
    assert_eq!(queues.len(), 2);
    let mut pool = pool();
    for queue in &mut queues {
        queue.update_target_vp(1).await;
        assert!(queue.queue_stats().is_none());
        queue.rx_avail(&mut pool, &[RxId(1)]);
        assert!(queue.poll_ready(&mut context(), &mut pool).is_pending());
        let mut done = [RxId(99)];
        assert_eq!(queue.rx_poll(&mut pool, &mut done).unwrap(), 0);
        assert_eq!(done[0].0, 99);
        let seg = [packet(u64::MAX, 1)];
        assert_eq!(queue.tx_avail(&mut pool, &seg).unwrap(), (true, 1));
        assert_eq!(queue.tx_poll(&mut pool, &mut [TxId(99)]).unwrap(), 0);
        assert!(pool.rx_metadata(RxId(1)).is_none());
    }
    drop(queues);
    endpoint.stop().await;
}

// Test: Inspect loopback endpoint capabilities and guest-VF rejection.
// Expected: Capabilities advertise ordered multiqueue without TX offloads,
// and guest-VF switching is rejected as unsupported.
#[pal_async::async_test]
async fn loopback_advertises_capabilities_and_rejects_vf(_driver: DefaultDriver) {
    let endpoint = LoopbackEndpoint::new();
    assert_eq!(endpoint.endpoint_type(), "loopback");
    assert!(endpoint.is_ordered());
    assert!(endpoint.multiqueue_support().max_queues >= 2);
    assert_eq!(endpoint.multiqueue_support().indirection_table_size, 64);
    assert!(!endpoint.tx_offload_support().tcp);
    let err = endpoint.set_data_path_to_guest_vf(false).await.unwrap_err();
    assert_eq!(err.to_string(), "Unsupported in current endpoint");
}

// Test: Loop back a two-segment VLAN packet while another queue has RX credit.
// Expected: Payload and VLAN metadata reach only the originating queue in FIFO
// order, and an empty poll buffer does not consume a completion.
#[pal_async::async_test]
async fn loopback_preserves_segment_data_vlan_and_queue_isolation(driver: DefaultDriver) {
    let mut endpoint = LoopbackEndpoint::new();
    let rss = RssConfig {
        key: &[1; 40],
        indirection_table: &[0, 1],
        flags: 0,
    };
    let mut queues = open_queues(&mut endpoint, &driver, 2, Some(&rss)).await;
    let mut pool = pool();
    write_head_tail(&pool);
    let vlan = VlanMetadata::new().with_vlan_id(55).with_priority(3);
    let segs = two_segment_packet(0x20000, 0x21000, Some(vlan));
    queues[0].rx_avail(&mut pool, &[RxId(3), RxId(5)]);
    queues[1].rx_avail(&mut pool, &[RxId(4)]);
    assert_eq!(queues[0].tx_avail(&mut pool, &segs).unwrap(), (true, 2));
    assert!(queues[0].poll_ready(&mut context(), &mut pool).is_ready());
    assert!(queues[1].poll_ready(&mut context(), &mut pool).is_pending());
    assert_eq!(queues[0].rx_poll(&mut pool, &mut []).unwrap(), 0);
    let first = poll_one_rx(&mut *queues[0], &mut pool);
    assert_eq!(first.0, 3);
    received(&pool, first, b"headtail");
    let rx_vlan = pool.rx_metadata(first).unwrap().vlan.unwrap();
    assert_eq!((rx_vlan.vlan_id(), rx_vlan.priority()), (55, 3));
    assert!(pool.rx_metadata(RxId(4)).is_none());
    assert_eq!(queues[0].tx_avail(&mut pool, &segs).unwrap(), (true, 2));
    assert_eq!(poll_one_rx(&mut *queues[0], &mut pool).0, 5);
    assert_eq!(queues[0].tx_avail(&mut pool, &segs).unwrap(), (true, 0));
    assert_eq!(queues[0].tx_poll(&mut pool, &mut [TxId(99)]).unwrap(), 0);
    assert_eq!(queues[1].rx_poll(&mut pool, &mut [RxId(99)]).unwrap(), 0);
}

// Test: Fail loopback's packet read and retry with the same posted RX buffer.
// Expected: Out-of-range GPA returns a GuestMemoryError without consuming RX
// credit, and the valid retry completes on that original buffer.
#[pal_async::async_test]
async fn loopback_guest_memory_failure_preserves_receive_credit(driver: DefaultDriver) {
    let mut endpoint = LoopbackEndpoint::new();
    let mut queues = open_queues(&mut endpoint, &driver, 1, None).await;
    let queue = &mut queues[0];
    let mut pool = pool();
    queue.rx_avail(&mut pool, &[RxId(1)]);
    let err = queue
        .tx_avail(&mut pool, &[packet(0x100000, 4)])
        .unwrap_err();
    let mem_err = err.downcast_ref::<GuestMemoryError>().unwrap();
    assert_eq!(mem_err.kind(), GuestMemoryErrorKind::OutOfRange);
    assert!(queue.poll_ready(&mut context(), &mut pool).is_pending());
    assert_eq!(queue.rx_poll(&mut pool, &mut [RxId(0)]).unwrap(), 0);
    pool.guest_memory().write_at(0x20000, b"good").unwrap();
    let ok = queue.tx_avail(&mut pool, &[packet(0x20000, 4)]).unwrap();
    assert_eq!(ok, (true, 1));
    let mut done = [RxId(0)];
    assert_eq!(queue.rx_poll(&mut pool, &mut done).unwrap(), 1);
    assert_eq!(done[0].0, 1);
    received(&pool, done[0], b"good");
}

// Test: Write receive packets from zero, one, and discontiguous slices.
// Expected: Exact concatenated bytes and metadata are written without
// disturbing trailing sentinel bytes.
#[test]
fn receive_packet_segments_write_exact_payload_and_metadata() {
    let mut pool = pool();
    pool.set_capacity(RxId(2), 32);
    for (segments, expected) in [
        (&[][..], &b""[..]),
        (&[&b"single"[..]][..], &b"single"[..]),
        (
            &[&b"head"[..], &b""[..], &b"tail"[..]][..],
            &b"headtail"[..],
        ),
    ] {
        let mut addresses = Vec::new();
        pool.push_guest_addresses(RxId(2), &mut addresses);
        pool.guest_memory()
            .write_at(addresses[0].gpa, &[0xa5; 32])
            .unwrap();
        let meta = RxMetadata {
            len: expected.len(),
            ..Default::default()
        };
        pool.write_packet_segments(RxId(2), &meta, segments);
        received(&pool, RxId(2), expected);
        let mut sentinel = vec![0; 32 - expected.len()];
        pool.guest_memory()
            .read_at(addresses[0].gpa + expected.len() as u64, &mut sentinel)
            .unwrap();
        assert_eq!(sentinel, vec![0xa5; 32 - expected.len()]);
    }
}

// Test: Connect a scripted backend, exercise queues, VF switches, link events,
// and stop through DisconnectableEndpoint.
// Expected: Public methods and actions forward to the active backend.
#[pal_async::async_test]
async fn disconnectable_endpoint_forwards_active_backend_lifecycle(driver: DefaultDriver) {
    let (mut endpoint, mut control) = DisconnectableEndpoint::new();
    assert_eq!(endpoint.endpoint_type(), "null");
    let (backend, events, stops) = scripted(false);
    control.connect(Box::new(backend)).unwrap();
    assert_eq!(
        endpoint.wait_for_endpoint_action().await,
        EndpointAction::RestartRequired
    );
    assert_eq!(endpoint.endpoint_type(), "scripted");
    assert!(!endpoint.is_ordered() && endpoint.tx_fast_completions());
    assert_eq!(endpoint.link_speed(), 123_000_000);
    assert!(!endpoint.tx_offload_support().tcp);
    assert_eq!(endpoint.multiqueue_support().max_queues, 1);
    let queues = open_queues(&mut endpoint, &driver, 1, None).await;
    assert_eq!(queues.len(), 1);
    endpoint.set_data_path_to_guest_vf(true).await.unwrap();
    assert!(endpoint.get_data_path_to_guest_vf().await.unwrap());
    events.send(EndpointAction::LinkStatusNotify(true));
    assert_eq!(
        endpoint.wait_for_endpoint_action().await,
        EndpointAction::LinkStatusNotify(true)
    );
    drop(queues);
    endpoint.stop().await;
    assert_eq!(stops.load(Ordering::SeqCst), 1);
}

// Test: Disconnect a scripted backend and later reconnect an ordered backend.
// Expected: Disconnect returns ownership, null fallback keeps cached metadata
// while rejecting VF calls, and reconnect preserves advertised ordering.
#[pal_async::async_test]
async fn disconnectable_endpoint_falls_back_to_null_and_preserves_ordering(driver: DefaultDriver) {
    let (mut endpoint, mut control) = DisconnectableEndpoint::new();
    let (backend, _events, _stops) = scripted(false);
    control.connect(Box::new(backend)).unwrap();
    assert_eq!(
        endpoint.wait_for_endpoint_action().await,
        EndpointAction::RestartRequired
    );
    let old = disconnect(&mut endpoint, &mut control).await.unwrap();
    assert_eq!(old.endpoint_type(), "scripted");
    assert_eq!(endpoint.endpoint_type(), "null");
    assert!(endpoint.tx_fast_completions());
    assert_eq!(endpoint.link_speed(), 123_000_000);
    let _queues = open_queues(&mut endpoint, &driver, 1, None).await;
    endpoint.stop().await;
    let err = endpoint.set_data_path_to_guest_vf(true).await.unwrap_err();
    assert_eq!(err.to_string(), "Null endpoint cannot switch to a guest VF");
    let err = endpoint.get_data_path_to_guest_vf().await.unwrap_err();
    assert_eq!(err.to_string(), "Unsupported in current endpoint");
    let (backend, _events, _stops) = scripted(true);
    control.connect(Box::new(backend)).unwrap();
    assert_eq!(
        endpoint.wait_for_endpoint_action().await,
        EndpointAction::RestartRequired
    );
    assert!(!endpoint.is_ordered());
}

// Test: Disconnect before any connection and drop the controlling sender.
// Expected: An empty disconnect returns None, and closing control does not
// manufacture a restart or link notification.
#[test]
fn empty_disconnect_and_closed_control_do_not_create_spurious_actions() {
    futures::executor::block_on(async {
        let (mut endpoint, mut control) = DisconnectableEndpoint::new();
        assert!(disconnect(&mut endpoint, &mut control).await.is_none());
        drop(control);
        let mut action = std::pin::pin!(endpoint.wait_for_endpoint_action());
        assert!(futures::poll!(action.as_mut()).is_pending());
    });
}

// Test: Submit two packets with receive credit for only the first packet.
// Expected: Accepted segments stop at a packet boundary; retrying the
// remaining packet after replenishment delivers both once in order.
#[pal_async::async_test]
async fn loopback_backpressure_preserves_the_unaccepted_packet(driver: DefaultDriver) {
    let mut endpoint = LoopbackEndpoint::new();
    let mut queues = open_queues(&mut endpoint, &driver, 1, None).await;
    let queue = &mut queues[0];
    let mut pool = pool();
    pool.guest_memory().write_at(0x20000, b"head").unwrap();
    pool.guest_memory().write_at(0x21000, b"tail").unwrap();
    pool.guest_memory().write_at(0x22000, b"next").unwrap();
    let [h, t] = two_segment_packet(0x20000, 0x21000, None);
    let segments = [h, t, packet(0x22000, 4)];
    assert_eq!(queue.tx_avail(&mut pool, &segments).unwrap(), (true, 0));
    queue.rx_avail(&mut pool, &[RxId(1)]);
    assert_eq!(queue.tx_avail(&mut pool, &segments).unwrap(), (true, 2));
    let remaining = &segments[2..];
    assert_eq!(queue.tx_avail(&mut pool, remaining).unwrap(), (true, 0));
    queue.rx_avail(&mut pool, &[RxId(2)]);
    assert_eq!(queue.tx_avail(&mut pool, remaining).unwrap(), (true, 1));
    let mut done = [RxId(99); 3];
    assert_eq!(queue.rx_poll(&mut pool, &mut done).unwrap(), 2);
    assert_eq!(done.map(|id| id.0), [1, 2, 99]);
    received(&pool, done[0], b"headtail");
    received(&pool, done[1], b"next");
    assert_eq!(queue.rx_poll(&mut pool, &mut done).unwrap(), 0);
    assert!(queue.poll_ready(&mut context(), &mut pool).is_pending());
}

// Test: Read a scattered packet whose second segment has an invalid GPA.
// Expected: Failure leaves the slice cursor intact; fixing the GPA reads the
// full packet, advances one packet, and preserves the trailing packet.
#[test]
fn linearize_failed_tail_preserves_packet_and_retry_suffix() {
    let pool = pool();
    pool.guest_memory().write_at(0x20000, b"head").unwrap();
    pool.guest_memory().write_at(0x21000, b"tail").unwrap();
    pool.guest_memory().write_at(0x22000, b"next").unwrap();
    let [h, t] = two_segment_packet(0x20000, 0x100000, None);
    let mut segments = [h, t, packet(0x22000, 4)];
    let mut remaining = &segments[..];
    let err = linearize(&pool, &mut remaining).unwrap_err();
    assert_eq!(err.kind(), GuestMemoryErrorKind::OutOfRange);
    assert!(std::ptr::eq(remaining, &segments[..]));
    segments[1].gpa = 0x21000;
    let mut remaining = &segments[..];
    assert_eq!(linearize(&pool, &mut remaining).unwrap(), b"headtail");
    assert!(std::ptr::eq(remaining, &segments[2..]));
    assert_eq!(linearize(&pool, &mut remaining).unwrap(), b"next");
    assert!(remaining.is_empty());
}

// Test: Cancel a pending action wait before sending a link status event.
// Expected: Cancellation does not lose the event or block subsequent waits.
#[test]
fn cancelled_action_wait_preserves_pending_link_event() {
    futures::executor::block_on(async {
        let (mut endpoint, mut control) = DisconnectableEndpoint::new();
        let (backend, events, _stops) = scripted(true);
        control.connect(Box::new(backend)).unwrap();
        assert_eq!(
            endpoint.wait_for_endpoint_action().await,
            EndpointAction::RestartRequired
        );
        {
            let mut action = std::pin::pin!(endpoint.wait_for_endpoint_action());
            assert!(futures::poll!(action.as_mut()).is_pending());
        }
        events.send(EndpointAction::LinkStatusNotify(false));
        assert_eq!(
            endpoint.wait_for_endpoint_action().await,
            EndpointAction::LinkStatusNotify(false)
        );
    });
}

async fn disconnect_via_cancelled_wait(
    endpoint: &mut DisconnectableEndpoint,
    control: &mut DisconnectableEndpointControl,
) -> Box<dyn Endpoint> {
    let mut disconnect = std::pin::pin!(control.disconnect());
    assert!(futures::poll!(disconnect.as_mut()).is_pending());
    assert_eq!(
        endpoint.wait_for_endpoint_action().await,
        EndpointAction::RestartRequired
    );
    assert!(futures::poll!(disconnect.as_mut()).is_pending());
    {
        let mut action = std::pin::pin!(endpoint.wait_for_endpoint_action());
        assert!(futures::poll!(action.as_mut()).is_pending());
    }
    disconnect.await.unwrap().unwrap()
}

// Test: Cancel the post-restart action wait during disconnect, then reconnect.
// Expected: Disconnect returns the live backend with its state intact, and the
// replacement backend advertises its own capabilities.
#[pal_async::async_test]
async fn cancelled_wait_during_disconnect_preserves_backend_ownership(_driver: DefaultDriver) {
    let (mut endpoint, mut control) = DisconnectableEndpoint::new();
    let (backend, _events, stops) = scripted(true);
    connect_and_ack(&mut endpoint, &mut control, Box::new(backend)).await;
    endpoint.set_data_path_to_guest_vf(true).await.unwrap();
    let mut old = disconnect_via_cancelled_wait(&mut endpoint, &mut control).await;
    assert_eq!(old.endpoint_type(), "scripted");
    assert!(old.get_data_path_to_guest_vf().await.unwrap());
    old.stop().await;
    assert_eq!(stops.load(Ordering::SeqCst), 1);
    assert_eq!(endpoint.endpoint_type(), "null");
    let err = endpoint.set_data_path_to_guest_vf(true).await.unwrap_err();
    assert_eq!(err.to_string(), "Null endpoint cannot switch to a guest VF");
    connect_and_ack(
        &mut endpoint,
        &mut control,
        Box::new(LoopbackEndpoint::new()),
    )
    .await;
    assert_eq!(endpoint.endpoint_type(), "loopback");
    assert!(endpoint.is_ordered() && !endpoint.tx_fast_completions());
    assert_eq!(endpoint.link_speed(), 10_000_000_000);
    assert_eq!(endpoint.multiqueue_support().indirection_table_size, 64);
    let mut action = std::pin::pin!(endpoint.wait_for_endpoint_action());
    assert!(futures::poll!(action.as_mut()).is_pending());
}

async fn seed_and_drop_loopback_queue(
    endpoint: &mut LoopbackEndpoint,
    driver: &DefaultDriver,
    pool: &mut Bufs,
) {
    let mut queues = open_queues(endpoint, driver, 1, None).await;
    queues[0].rx_avail(pool, &[RxId(1), RxId(2)]);
    assert_eq!(
        queues[0].tx_avail(pool, &[packet(0x20000, 4)]).unwrap(),
        (true, 1)
    );
    assert!(queues[0].poll_ready(&mut context(), pool).is_ready());
    drop(queues);
    endpoint.stop().await;
}

// Test: Recreate loopback queues after dropping unused credit and a completed
// packet, then transmit with fresh receive credit.
// Expected: Old completions and credits are gone; only the fresh buffer
// receives new data while old payload stays intact in guest memory.
#[pal_async::async_test]
async fn loopback_recreated_queue_requires_fresh_receive_credit(driver: DefaultDriver) {
    let mut endpoint = LoopbackEndpoint::new();
    let mut pool = pool();
    pool.guest_memory().write_at(0x20000, b"old!").unwrap();
    pool.guest_memory().write_at(0x21000, b"new!").unwrap();
    seed_and_drop_loopback_queue(&mut endpoint, &driver, &mut pool).await;

    let mut queues = open_queues(&mut endpoint, &driver, 1, None).await;
    let queue = &mut queues[0];
    let mut done = [RxId(99); 2];
    assert!(queue.poll_ready(&mut context(), &mut pool).is_pending());
    assert_eq!(queue.rx_poll(&mut pool, &mut done).unwrap(), 0);
    assert_eq!(
        queue.tx_avail(&mut pool, &[packet(0x21000, 4)]).unwrap(),
        (true, 0)
    );
    queue.rx_avail(&mut pool, &[RxId(3)]);
    assert_eq!(
        queue.tx_avail(&mut pool, &[packet(0x21000, 4)]).unwrap(),
        (true, 1)
    );
    assert_eq!(queue.rx_poll(&mut pool, &mut done).unwrap(), 1);
    assert_eq!(done.map(|id| id.0), [3, 99]);
    received(&pool, RxId(3), b"new!");
    received(&pool, RxId(1), b"old!");
    assert!(pool.rx_metadata(RxId(2)).is_none());
    drop(queues);
    endpoint.stop().await;
}
