// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! End-to-end VmbusServer control, relay, interrupt, and restore unit tests.

use super::*;
use mesh::CancelContext;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use test_with_tracing::test;

async fn bounded<F: Future>(future: F) -> F::Output {
    CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(future)
        .await
        .expect("server control test timed out")
}

struct ControlSynicInner {
    message_port: Option<Arc<dyn MessagePort>>,
    event_ports: Vec<(u32, Arc<dyn EventPort>)>,
    monitor_page: Option<MonitorPageGpas>,
    fail_message_port_target: Option<(u32, u8)>,
}

struct ControlSynic {
    inner: Mutex<ControlSynicInner>,
    message_send: mesh::Sender<Vec<u8>>,
    guest_interrupts: Arc<AtomicUsize>,
    guest_interrupt_event: Event,
    message_targets: Arc<Mutex<Vec<(Vtl, u32, u8)>>>,
    guest_target_vps: Arc<Mutex<Vec<u32>>>,
    fail_next_event_retarget: Arc<AtomicBool>,
}

impl ControlSynic {
    fn new(message_send: mesh::Sender<Vec<u8>>) -> Self {
        Self {
            inner: Mutex::new(ControlSynicInner {
                message_port: None,
                event_ports: Vec::new(),
                monitor_page: None,
                fail_message_port_target: None,
            }),
            message_send,
            guest_interrupts: Arc::new(AtomicUsize::new(0)),
            guest_interrupt_event: Event::new(),
            message_targets: Default::default(),
            guest_target_vps: Default::default(),
            fail_next_event_retarget: Default::default(),
        }
    }

    fn send_message(&self, msg: impl VmbusMessage + IntoBytes + Immutable + KnownLayout) {
        self.send_message_core(OutgoingMessage::new(&msg), false);
    }

    fn send_message_trusted(&self, msg: impl VmbusMessage + IntoBytes + Immutable + KnownLayout) {
        self.send_message_core(OutgoingMessage::new(&msg), true);
    }

    fn send_message_core(&self, msg: OutgoingMessage, trusted: bool) {
        assert_eq!(
            self.inner
                .lock()
                .message_port
                .as_ref()
                .unwrap()
                .poll_handle_message(
                    &mut std::task::Context::from_waker(std::task::Waker::noop()),
                    msg.data(),
                    trusted,
                ),
            Poll::Ready(())
        );
    }

    fn fail_next_guest_message_port(&self, vp: u32, sint: u8) {
        self.inner.lock().fail_message_port_target = Some((vp, sint));
    }
}

#[derive(Debug)]
struct ControlGuestEventPort {
    interrupt: Interrupt,
    target_vps: Arc<Mutex<Vec<u32>>>,
    fail_next_retarget: Arc<AtomicBool>,
}

impl GuestEventPort for ControlGuestEventPort {
    fn interrupt(&self) -> Interrupt {
        self.interrupt.clone()
    }

    fn set_target_vp(&mut self, vp: u32) -> Result<(), vmcore::synic::HypervisorError> {
        if self.fail_next_retarget.swap(false, Ordering::SeqCst) {
            return Err(vmcore::synic::HypervisorError(Box::new(
                std::io::Error::other("injected event retarget failure"),
            )));
        }
        self.target_vps.lock().push(vp);
        Ok(())
    }
}

struct ControlGuestMessagePort {
    send: mesh::Sender<Vec<u8>>,
    vtl: Vtl,
    target: ConnectionTarget,
    targets: Arc<Mutex<Vec<(Vtl, u32, u8)>>>,
}

impl GuestMessagePort for ControlGuestMessagePort {
    fn poll_post_message(
        &mut self,
        _cx: &mut std::task::Context<'_>,
        _typ: u32,
        payload: &[u8],
    ) -> Poll<()> {
        self.targets
            .lock()
            .push((self.vtl, self.target.vp, self.target.sint));
        self.send.send(payload.into());
        Poll::Ready(())
    }

    fn set_target_vp(&mut self, vp: u32) -> Result<(), vmcore::synic::HypervisorError> {
        self.target.vp = vp;
        Ok(())
    }
}

impl Inspect for ControlGuestMessagePort {
    fn inspect(&self, _req: inspect::Request<'_>) {}
}

impl SynicPortAccess for ControlSynic {
    fn add_message_port(
        &self,
        connection_id: u32,
        _minimum_vtl: Vtl,
        port: Arc<dyn MessagePort>,
    ) -> Result<Box<dyn Sync + Send>, vmcore::synic::Error> {
        self.inner.lock().message_port = Some(port);
        Ok(Box::new(connection_id))
    }

    fn add_event_port(
        &self,
        connection_id: u32,
        _minimum_vtl: Vtl,
        port: Arc<dyn EventPort>,
        _monitor_info: Option<MonitorInfo>,
    ) -> Result<Box<dyn Sync + Send>, vmcore::synic::Error> {
        self.inner.lock().event_ports.push((connection_id, port));
        Ok(Box::new(connection_id))
    }

    fn new_guest_message_port(
        &self,
        vtl: Vtl,
        vp: u32,
        sint: u8,
    ) -> Result<Box<dyn GuestMessagePort>, vmcore::synic::HypervisorError> {
        let mut inner = self.inner.lock();
        if inner.fail_message_port_target == Some((vp, sint)) {
            inner.fail_message_port_target = None;
            return Err(vmcore::synic::HypervisorError(Box::new(
                std::io::Error::other("injected message port failure"),
            )));
        }
        drop(inner);
        Ok(Box::new(ControlGuestMessagePort {
            send: self.message_send.clone(),
            vtl,
            target: ConnectionTarget { vp, sint },
            targets: self.message_targets.clone(),
        }))
    }

    fn new_guest_event_port(
        &self,
        _port_id: u32,
        _vtl: Vtl,
        vp: u32,
        _sint: u8,
        _flag: u16,
        _monitor_info: Option<MonitorInfo>,
    ) -> Result<Box<dyn GuestEventPort>, vmcore::synic::HypervisorError> {
        let count = self.guest_interrupts.clone();
        let event = self.guest_interrupt_event.clone();
        self.guest_target_vps.lock().push(vp);
        Ok(Box::new(ControlGuestEventPort {
            interrupt: Interrupt::from_fn(move || {
                count.fetch_add(1, Ordering::SeqCst);
                event.signal();
            }),
            target_vps: self.guest_target_vps.clone(),
            fail_next_retarget: self.fail_next_event_retarget.clone(),
        }))
    }

    fn prefer_os_events(&self) -> bool {
        false
    }

    fn monitor_support(&self) -> Option<&dyn SynicMonitorAccess> {
        Some(self)
    }
}

impl SynicMonitorAccess for ControlSynic {
    fn set_monitor_page(&self, vtl: Vtl, gpa: Option<MonitorPageGpas>) -> anyhow::Result<()> {
        assert_eq!(vtl, Vtl::Vtl0);
        self.inner.lock().monitor_page = gpa;
        Ok(())
    }

    fn allocate_monitor_page(&self, vtl: Vtl) -> anyhow::Result<Option<MonitorPageGpas>> {
        assert_eq!(vtl, Vtl::Vtl0);
        Ok(None)
    }
}

struct ControlChannel {
    request_recv: mesh::Receiver<ChannelRequest>,
    server_request_send: mesh::Sender<ChannelServerRequest>,
    resources: OfferResources,
}

impl ControlChannel {
    async fn next_request(&mut self) -> ChannelRequest {
        bounded(self.request_recv.next()).await.unwrap()
    }

    async fn handle_gpadl(&mut self) {
        let ChannelRequest::Gpadl(rpc) = self.next_request().await else {
            panic!("expected GPADL request");
        };
        rpc.complete(true);
    }

    async fn handle_open(&mut self, f: impl FnOnce(&OpenRequest)) {
        let ChannelRequest::Open(rpc) = self.next_request().await else {
            panic!("expected Open request");
        };
        f(rpc.input());
        rpc.complete(true);
    }
}

struct ControlEnv {
    vmbus: VmbusServer,
    synic: Arc<ControlSynic>,
    message_recv: mesh::Receiver<Vec<u8>>,
    trusted: bool,
}

impl ControlEnv {
    fn build(
        spawner: DefaultDriver,
        gm: GuestMemory,
        configure: impl FnOnce(VmbusServerBuilder<DefaultDriver>) -> VmbusServerBuilder<DefaultDriver>,
    ) -> Self {
        let (message_send, message_recv) = mesh::channel();
        let synic = Arc::new(ControlSynic::new(message_send));
        let vmbus = configure(VmbusServerBuilder::new(spawner, synic.clone(), gm).enable_mnf(true))
            .build()
            .unwrap();
        Self {
            vmbus,
            synic,
            message_recv,
            trusted: false,
        }
    }

    async fn offer(&self, id: u32) -> ControlChannel {
        self.offer_with_event(id, Interrupt::from_fn(|| {})).await
    }

    async fn offer_with_event(&self, id: u32, event: Interrupt) -> ControlChannel {
        let guid = Guid {
            data1: id,
            ..Guid::ZERO
        };
        let params = OfferParams {
            interface_name: "test".into(),
            instance_id: guid,
            interface_id: guid,
            channel_type: vmbus_channel::bus::ChannelType::Device {
                pipe_packets: false,
            },
            ..Default::default()
        };
        self.offer_params(params, event).await
    }

    async fn offer_params(&self, params: OfferParams, event: Interrupt) -> ControlChannel {
        let (request_send, request_recv) = mesh::channel();
        let (server_request_send, server_request_recv) = mesh::channel();
        let offer = OfferInput {
            event,
            request_send,
            server_request_recv,
            params,
        };
        let resources = self.vmbus.control().add_child(offer).await.unwrap();
        ControlChannel {
            request_recv,
            server_request_send,
            resources,
        }
    }

    async fn gpadl(&mut self, channel_id: u32, gpadl_id: u32, channel: &mut ControlChannel) {
        self.synic.send_message_core(
            OutgoingMessage::with_data(
                &protocol::GpadlHeader {
                    channel_id: ChannelId(channel_id),
                    gpadl_id: GpadlId(gpadl_id),
                    count: 1,
                    len: 16,
                },
                [1u64, 0u64].as_bytes(),
            ),
            self.trusted,
        );
        channel.handle_gpadl().await;
        self.expect_response(protocol::MessageType::GPADL_CREATED)
            .await;
    }

    async fn open_channel(
        &mut self,
        channel_id: u32,
        ring_gpadl_id: u32,
        channel: &mut ControlChannel,
        f: fn(&OpenRequest),
    ) {
        self.gpadl(channel_id, ring_gpadl_id, channel).await;
        self.synic.send_message_core(
            OutgoingMessage::new(&protocol::OpenChannel {
                channel_id: ChannelId(channel_id),
                open_id: 0,
                ring_buffer_gpadl_id: GpadlId(ring_gpadl_id),
                target_vp: 0,
                downstream_ring_buffer_page_offset: 0,
                user_data: UserDefinedData::default(),
            }),
            self.trusted,
        );
        channel.handle_open(f).await;
        self.expect_response(protocol::MessageType::OPEN_CHANNEL_RESULT)
            .await;
    }

    async fn expect_response(&mut self, expected: protocol::MessageType) {
        let data = self.message_recv.next().await.unwrap();
        let header = protocol::MessageHeader::read_from_prefix(&data).unwrap().0;
        assert_eq!(expected, header.message_type());
    }

    async fn get_response<T: VmbusMessage + FromBytes + Immutable + KnownLayout>(&mut self) -> T {
        let data = self.message_recv.next().await.unwrap();
        let (header, message) = protocol::MessageHeader::read_from_prefix(&data).unwrap();
        assert_eq!(T::MESSAGE_TYPE, header.message_type());
        T::read_from_prefix(message).unwrap().0
    }

    fn initiate_contact(
        &mut self,
        version: protocol::Version,
        feature_flags: protocol::FeatureFlags,
        trusted: bool,
        use_mnf: bool,
    ) {
        self.synic.send_message_core(
            OutgoingMessage::new(&protocol::InitiateContact {
                version_requested: version as u32,
                target_message_vp: 0,
                child_to_parent_monitor_page_gpa: if use_mnf { 0x123f000 } else { 0 },
                parent_to_child_monitor_page_gpa: if use_mnf { 0x321f000 } else { 0 },
                interrupt_page_or_target_info: protocol::TargetInfo::new()
                    .with_sint(2)
                    .with_vtl(0)
                    .with_feature_flags(feature_flags.into())
                    .into(),
            }),
            trusted,
        );
        self.trusted = trusted;
    }

    async fn connect(
        &mut self,
        offer_count: u32,
        feature_flags: protocol::FeatureFlags,
        trusted: bool,
    ) {
        self.initiate_contact(protocol::Version::Copper, feature_flags, trusted, false);
        self.expect_response(protocol::MessageType::VERSION_RESPONSE)
            .await;
        self.synic
            .send_message_core(OutgoingMessage::new(&protocol::RequestOffers {}), trusted);
        for _ in 0..offer_count {
            self.expect_response(protocol::MessageType::OFFER_CHANNEL)
                .await;
        }
        self.expect_response(protocol::MessageType::ALL_OFFERS_DELIVERED)
            .await;
    }
}

async fn open_ring(env: &mut ControlEnv, channel: &mut ControlChannel) {
    env.synic.send_message_core(
        OutgoingMessage::with_data(
            &protocol::GpadlHeader {
                channel_id: ChannelId(1),
                gpadl_id: GpadlId(42),
                count: 1,
                len: 40,
            },
            [4 * 4096u64, 0, 1, 2, 3].as_bytes(),
        ),
        false,
    );
    channel.handle_gpadl().await;
    env.expect_response(protocol::MessageType::GPADL_CREATED)
        .await;
    env.synic.send_message(protocol::OpenChannel {
        channel_id: ChannelId(1),
        open_id: 17,
        ring_buffer_gpadl_id: GpadlId(42),
        target_vp: 0,
        downstream_ring_buffer_page_offset: 2,
        user_data: Default::default(),
    });
    channel.handle_open(|_| {}).await;
    let response: protocol::OpenResult = env.get_response().await;
    assert_eq!((response.open_id, response.status), (17, 0));
}

fn pending_ring_notifications(gm: &GuestMemory) {
    // Both rings have unread bytes and enough free space for a blocked writer.
    for offset in [0, 8192] {
        gm.write_at(offset, [16u32, 0, 0, 1].as_bytes()).unwrap();
    }
}

async fn wait_for_guest_interrupts(synic: &ControlSynic, driver: &DefaultDriver, expected: usize) {
    let mut notify = vmcore::notify::Notify::from_event(synic.guest_interrupt_event.clone())
        .pollable(driver)
        .unwrap();
    while synic.guest_interrupts.load(Ordering::SeqCst) < expected {
        notify.wait().await;
    }
    assert_eq!(synic.guest_interrupts.load(Ordering::SeqCst), expected);
}

async fn run_rejected_device_open(driver: DefaultDriver) {
    let mut env = ControlEnv::build(driver, GuestMemory::empty(), |b| {
        b.channel_unstick_delay(None)
    });
    let mut first = env.offer(1).await;
    let mut peer = env.offer(2).await;
    env.vmbus.start();
    env.connect(2, protocol::FeatureFlags::new(), false).await;
    env.gpadl(1, 41, &mut first).await;
    env.gpadl(2, 42, &mut peer).await;
    for (channel_id, open_id, ring, target) in [(1, 17, 41, 3), (2, 23, 42, 7)] {
        env.synic.send_message(protocol::OpenChannel {
            channel_id: ChannelId(channel_id),
            open_id,
            ring_buffer_gpadl_id: GpadlId(ring),
            target_vp: target,
            downstream_ring_buffer_page_offset: 0,
            user_data: [target as u8; 120].into(),
        });
    }
    let ChannelRequest::Open(failed) = first.next_request().await else {
        panic!("expected first open");
    };
    let ChannelRequest::Open(accepted) = peer.next_request().await else {
        panic!("expected peer open");
    };
    assert_eq!(failed.input().open_data.target_vp, Some(3));
    assert_eq!(accepted.input().open_data.target_vp, Some(7));
    assert_eq!(accepted.input().open_data.user_data, [7; 120].into());
    accepted.complete(true);
    let r: protocol::OpenResult = env.get_response().await;
    assert_eq!(
        (r.channel_id, r.open_id, r.status),
        (ChannelId(2), 23, protocol::STATUS_SUCCESS as u32)
    );
    failed.complete(false);
    let r: protocol::OpenResult = env.get_response().await;
    assert_eq!(
        (r.channel_id, r.open_id, r.status),
        (ChannelId(1), 17, protocol::STATUS_UNSUCCESSFUL as u32)
    );
    env.synic.send_message(protocol::OpenChannel {
        channel_id: ChannelId(1),
        open_id: 29,
        ring_buffer_gpadl_id: GpadlId(41),
        target_vp: 9,
        downstream_ring_buffer_page_offset: 0,
        user_data: Default::default(),
    });
    first
        .handle_open(|req| assert_eq!(req.open_data.target_vp, Some(9)))
        .await;
    let r: protocol::OpenResult = env.get_response().await;
    assert_eq!(
        (r.channel_id, r.open_id, r.status),
        (ChannelId(1), 29, protocol::STATUS_SUCCESS as u32)
    );
    assert!(matches!(poll!(peer.request_recv.next()), Poll::Pending));
    assert!(matches!(poll!(env.message_recv.next()), Poll::Pending));
}

async fn run_legacy_restore_recovery(driver: DefaultDriver) {
    let gm = GuestMemory::allocate(4 * 4096);
    pending_ring_notifications(&gm);
    let mut env = ControlEnv::build(driver.clone(), gm.clone(), |b| {
        b.channel_unstick_delay(None)
    });
    let mut channel = env.offer(1).await;
    env.vmbus.start();
    env.connect(1, protocol::FeatureFlags::new(), false).await;
    open_ring(&mut env, &mut channel).await;
    env.vmbus.stop().await;
    let mut state = env.vmbus.save().await;
    state.lost_synic_bug_fixed = false;

    let restored = ControlEnv::build(driver.clone(), gm, |b| b.channel_unstick_delay(None));
    let host_interrupts = Arc::new(AtomicUsize::new(0));
    let count = host_interrupts.clone();
    let irq = Interrupt::from_fn(move || {
        count.fetch_add(1, Ordering::SeqCst);
    });
    let channel = restored.offer_with_event(1, irq).await;
    restored.vmbus.restore(state).await.unwrap();
    let result = channel
        .server_request_send
        .call(ChannelServerRequest::Restore, true)
        .await
        .unwrap()
        .unwrap();
    let open = result.open_request.unwrap();
    assert_eq!(
        (open.open_data.ring_gpadl_id, open.open_data.ring_offset),
        (GpadlId(42), 2)
    );
    assert_eq!(result.gpadls.len(), 1);
    assert!(result.gpadls[0].accepted);
    assert_eq!(result.gpadls[0].request.buf, [4 * 4096, 0, 1, 2, 3]);
    restored.vmbus.start();
    wait_for_guest_interrupts(&restored.synic, &driver, 2).await;
    assert_eq!(host_interrupts.load(Ordering::SeqCst), 2);
}

async fn run_hvsock_relay_case(driver: DefaultDriver, configured: bool) {
    let relay = HvsockRelayChannel::new();
    let mut receiver = relay.relay_half;
    let mut env = ControlEnv::build(driver, GuestMemory::empty(), |b| {
        b.hvsock_notify(configured.then_some(relay.server_half))
    });
    env.vmbus.start();
    env.connect(0, protocol::FeatureFlags::new(), false).await;
    // A rejected duplicate must not block later socket traffic.
    env.synic.send_message(protocol::RequestOffers {});
    let service = Guid::new_random();
    let endpoint = Guid::new_random();
    let silo = Guid::new_random();
    env.synic.send_message(protocol::TlConnectRequest2 {
        base: protocol::TlConnectRequest {
            service_id: service,
            endpoint_id: endpoint,
        },
        silo_id: silo,
    });
    if configured {
        let request = receiver.request_receive.next().await.unwrap();
        assert_eq!(
            (request.service_id, request.endpoint_id, request.silo_id),
            (service, endpoint, silo)
        );
        receiver
            .response_send
            .send(HvsockConnectResult::from_request(&request, false));
    }
    let result: protocol::TlConnectResult = env.get_response().await;
    assert_eq!((result.service_id, result.endpoint_id), (service, endpoint));
    assert_eq!(result.status, protocol::STATUS_CONNECTION_REFUSED);
}

async fn run_relay_negotiation_retries(driver: DefaultDriver) {
    let relay = VmbusRelayChannel::new();
    let mut receiver = relay.relay_half;
    let mut env = ControlEnv::build(driver, GuestMemory::empty(), |b| {
        b.enable_mnf(false).server_relay(Some(relay.server_half))
    });
    env.vmbus.start();
    for (reply, supported, state) in [
        (
            ModifyRelayResponse::Unsupported,
            0,
            protocol::ConnectionState::SUCCESSFUL,
        ),
        (
            ModifyRelayResponse::Supported(
                protocol::ConnectionState::FAILED_UNKNOWN_FAILURE,
                protocol::FeatureFlags::new(),
            ),
            1,
            protocol::ConnectionState::FAILED_UNKNOWN_FAILURE,
        ),
        (
            ModifyRelayResponse::Supported(
                protocol::ConnectionState::SUCCESSFUL,
                protocol::FeatureFlags::new(),
            ),
            1,
            protocol::ConnectionState::SUCCESSFUL,
        ),
    ] {
        env.initiate_contact(
            protocol::Version::Win10Rs5,
            protocol::FeatureFlags::new(),
            false,
            false,
        );
        let request = receiver.request_receive.next().await.unwrap();
        assert_eq!(request.version, Some(protocol::Version::Win10Rs5 as u32));
        assert!(matches!(request.monitor_page, Update::Reset));
        assert_eq!(request.use_interrupt_page, Some(false));
        receiver.response_send.send(reply);
        let response: protocol::VersionResponse = env.get_response().await;
        assert_eq!(
            (response.version_supported, response.connection_state),
            (supported, state)
        );
    }
    env.synic.send_message(protocol::RequestOffers {});
    env.expect_response(protocol::MessageType::ALL_OFFERS_DELIVERED)
        .await;
}

async fn run_version_cap_case(driver: DefaultDriver, delayed: bool) {
    let mut env = ControlEnv::build(driver, GuestMemory::empty(), |b| {
        b.max_version(Some(MaxVersionInfo::new(
            protocol::Version::Win10Rs5 as u32,
        )))
        .delay_max_version(delayed)
    });
    env.vmbus.start();
    env.initiate_contact(
        protocol::Version::Copper,
        protocol::FeatureFlags::new(),
        false,
        false,
    );
    if delayed {
        let response: protocol::VersionResponse2 = env.get_response().await;
        assert_eq!(response.version_response.version_supported, 1);
        env.synic.send_message(protocol::Unload {});
        env.expect_response(protocol::MessageType::UNLOAD_COMPLETE)
            .await;
        env.initiate_contact(
            protocol::Version::Copper,
            protocol::FeatureFlags::new(),
            false,
            false,
        );
    }
    let response: protocol::VersionResponse = env.get_response().await;
    assert_eq!(response.version_supported, 0);
    env.initiate_contact(
        protocol::Version::Win10Rs5,
        protocol::FeatureFlags::new(),
        false,
        false,
    );
    let response: protocol::VersionResponse = env.get_response().await;
    assert_eq!(
        (response.version_supported, response.connection_state),
        (1, protocol::ConnectionState::SUCCESSFUL)
    );
}

async fn run_forced_confidential_pinned(driver: DefaultDriver) {
    let gm = GuestMemory::allocate(4096);
    gm.write_at(0, &[0x11]).unwrap();
    let private = GuestMemory::allocate(4096);
    private.write_at(0, &[0x22]).unwrap();
    let mut env = ControlEnv::build(driver, gm, |b| {
        b.private_gm(Some(private))
            .use_message_redirect(true)
            .force_confidential_external_memory(true)
            .support_gpa_pinning(true)
            .force_gpa_pinning(true)
            .channel_unstick_delay(None)
    });
    let mut channel = env.offer(1).await;
    env.vmbus.start();
    let flags = protocol::FeatureFlags::new()
        .with_confidential_channels(true)
        .with_gpa_pinning(true);
    env.initiate_contact(protocol::Version::Copper, flags, true, false);
    let version: protocol::VersionResponse2 = env.get_response().await;
    assert!(protocol::FeatureFlags::from_bits(version.supported_features).gpa_pinning());
    env.synic.send_message_trusted(protocol::RequestOffers {});
    let offer: protocol::OfferChannel = env.get_response().await;
    assert!(
        offer.flags.confidential_external_memory() && offer.flags.require_pinned_external_memory()
    );
    env.expect_response(protocol::MessageType::ALL_OFFERS_DELIVERED)
        .await;
    env.gpadl(1, 42, &mut channel).await;
    env.synic.send_message_trusted(protocol::OpenChannel {
        channel_id: ChannelId(1),
        open_id: 0,
        ring_buffer_gpadl_id: GpadlId(42),
        target_vp: 0,
        downstream_ring_buffer_page_offset: 0,
        user_data: Default::default(),
    });
    let ChannelRequest::Open(rpc) = channel.next_request().await else {
        panic!("expected open");
    };
    assert!(rpc.input().use_confidential_ring);
    assert!(rpc.input().use_confidential_external_memory);
    assert!(rpc.input().is_external_memory_pinned);
    let mut value = [0];
    channel
        .resources
        .guest_memory(rpc.input())
        .read_at(0, &mut value)
        .unwrap();
    assert_eq!(value, [0x22]);
    rpc.complete(true);
    let response: protocol::OpenResult = env.get_response().await;
    assert_eq!(response.status, 0);
}

async fn run_legacy_interrupt_page(driver: DefaultDriver) {
    let gm = GuestMemory::allocate(8192);
    let mut env = ControlEnv::build(driver, gm.clone(), |b| b.channel_unstick_delay(None));
    let host_interrupts = Arc::new(AtomicUsize::new(0));
    let count = host_interrupts.clone();
    let irq = Interrupt::from_fn(move || {
        count.fetch_add(1, Ordering::SeqCst);
    });
    let mut channel = env.offer_with_event(1, irq).await;
    env.vmbus.start();
    env.synic.send_message(protocol::InitiateContact {
        version_requested: protocol::Version::Win7 as u32,
        target_message_vp: 0,
        interrupt_page_or_target_info: 4096,
        child_to_parent_monitor_page_gpa: 0,
        parent_to_child_monitor_page_gpa: 0,
    });
    let response: protocol::VersionResponse = env.get_response().await;
    assert_eq!(response.version_supported, 1);
    env.synic.send_message(protocol::RequestOffers {});
    env.expect_response(protocol::MessageType::OFFER_CHANNEL)
        .await;
    env.expect_response(protocol::MessageType::ALL_OFFERS_DELIVERED)
        .await;
    env.gpadl(1, 42, &mut channel).await;
    env.synic.send_message(protocol::OpenChannel {
        channel_id: ChannelId(1),
        open_id: 0,
        ring_buffer_gpadl_id: GpadlId(42),
        target_vp: 7,
        downstream_ring_buffer_page_offset: 0,
        user_data: Default::default(),
    });
    let ChannelRequest::Open(rpc) = channel.next_request().await else {
        panic!("expected open");
    };
    rpc.input().interrupt.deliver();
    rpc.complete(true);
    env.expect_response(protocol::MessageType::OPEN_CHANNEL_RESULT)
        .await;
    let mut bits = [0; 8];
    gm.read_at(4096, &mut bits).unwrap();
    assert_eq!(u64::from_le_bytes(bits), 2);
    assert_eq!(env.synic.guest_interrupts.load(Ordering::SeqCst), 1);
    let shared = env
        .synic
        .inner
        .lock()
        .event_ports
        .iter()
        .find(|(id, _)| *id == SHARED_EVENT_CONNECTION_ID)
        .unwrap()
        .1
        .clone();
    gm.write_at(4096 + 2048, &2u64.to_le_bytes()).unwrap();
    shared.handle_event(0);
    assert_eq!(host_interrupts.load(Ordering::SeqCst), 1);
    gm.read_at(4096 + 2048, &mut bits).unwrap();
    assert_eq!(bits, [0; 8]);
    env.synic.send_message(protocol::CloseChannel {
        channel_id: ChannelId(1),
    });
    let ChannelRequest::Close(rpc) = channel.next_request().await else {
        panic!("expected close");
    };
    rpc.complete(());
    gm.write_at(4096 + 2048, &2u64.to_le_bytes()).unwrap();
    shared.handle_event(0);
    assert_eq!(host_interrupts.load(Ordering::SeqCst), 1);
    gm.read_at(4096 + 2048, &mut bits).unwrap();
    assert_eq!(bits, [0; 8]);
}

async fn run_proxy_restore_case(
    driver: DefaultDriver,
    gm: GuestMemory,
    saved: &SavedState,
    rejected: bool,
) {
    let (send, mut receive) = mesh::channel();
    let restored = ControlEnv::build(driver, gm, |b| {
        b.saved_state_notify(Some(send)).channel_unstick_delay(None)
    });
    let channel = restored.offer(1).await;
    let proxy = async {
        let SavedStateRequest::Set(rpc) = receive.next().await.unwrap() else {
            panic!("expected saved state");
        };
        let data = channels::SavedStateData::from((**rpc.input()).clone());
        let guid = Guid {
            data1: 1,
            ..Guid::ZERO
        };
        let key = OfferKey {
            interface_id: guid,
            instance_id: guid,
            subchannel_index: 0,
        };
        let ch = data.find_channel(key).unwrap();
        assert_eq!((ch.channel_id(), ch.key()), (1, key));
        let open = ch.open_request().unwrap();
        assert_eq!(
            (
                open.ring_buffer_gpadl_id,
                open.downstream_ring_buffer_page_offset
            ),
            (GpadlId(42), 2)
        );
        let (channels, gpadls) = data.channels_and_gpadls();
        assert_eq!((channels.len(), gpadls.len()), (1, 1));
        assert_eq!(gpadls[0].buf, [4 * 4096, 0, 1, 2, 3]);
        if rejected {
            rpc.handle_failable_sync(|_| anyhow::bail!("injected proxy failure"));
        } else {
            rpc.complete(Ok(()));
        }
    };
    let snapshot = SavedState {
        server: saved.server.clone(),
        lost_synic_bug_fixed: saved.lost_synic_bug_fixed,
    };
    let (result, ()) = futures::join!(restored.vmbus.restore(snapshot), proxy);
    if rejected {
        assert!(matches!(result, Err(RestoreError::ServerError(_))));
        assert!(matches!(poll!(receive.next()), Poll::Pending));
    } else {
        result.unwrap();
        channel
            .server_request_send
            .call(ChannelServerRequest::Restore, true)
            .await
            .unwrap()
            .unwrap();
        restored.vmbus.start();
        let SavedStateRequest::Clear(rpc) = receive.next().await.unwrap() else {
            panic!("expected cache clear");
        };
        rpc.complete(());
        restored.vmbus.stop().await;
        assert!(matches!(poll!(receive.next()), Poll::Pending));
    }
}

async fn run_ordered_public_offers(driver: DefaultDriver) {
    let mut env = ControlEnv::build(driver, GuestMemory::empty(), |b| {
        b.use_absolute_channel_order(true)
    });
    let silo = Guid::new_random();
    let types = [
        vmbus_channel::bus::ChannelType::Device { pipe_packets: true },
        vmbus_channel::bus::ChannelType::Interface {
            user_defined: [0x5a; 120].into(),
        },
        vmbus_channel::bus::ChannelType::HvSocket {
            is_connect: true,
            is_for_container: true,
            silo_id: silo,
        },
        vmbus_channel::bus::ChannelType::Pipe {
            message_mode: false,
            user_defined: [0xa5; 112].into(),
            pipe_flags: protocol::PipeFlags::new().with_gpa_direct(true),
        },
    ];
    let mut channels = Vec::new();
    for (index, channel_type) in types.into_iter().enumerate() {
        let id = index as u32 + 1;
        let guid = Guid {
            data1: id,
            ..Guid::ZERO
        };
        let params = OfferParams {
            interface_name: format!("kind-{id}"),
            interface_id: guid,
            instance_id: guid,
            channel_type,
            offer_order: Some(5 - u64::from(id)),
            ..Default::default()
        };
        channels.push(env.offer_params(params, Interrupt::null()).await);
    }
    env.vmbus.start();
    env.initiate_contact(
        protocol::Version::Copper,
        protocol::FeatureFlags::new(),
        false,
        false,
    );
    env.expect_response(protocol::MessageType::VERSION_RESPONSE)
        .await;
    env.synic.send_message(protocol::RequestOffers {});
    for expected in [4, 3, 2, 1] {
        let offer: protocol::OfferChannel = env.get_response().await;
        assert_eq!(offer.instance_id.data1, expected);
        match expected {
            1 => {
                assert!(offer.flags.named_pipe_mode());
                assert_eq!(
                    offer.user_defined.as_pipe_params().pipe_type,
                    protocol::PipeType::MESSAGE
                );
            }
            2 => {
                assert!(offer.flags.enumerate_device_interface());
                assert_eq!(offer.user_defined.as_bytes(), [0x5a; 120]);
            }
            3 => {
                assert!(offer.flags.tlnpi_provider());
                let p = offer.user_defined.as_hvsock_params();
                assert_eq!(
                    (p.pipe_type, p.is_for_guest_accept, p.is_for_guest_container),
                    (protocol::PipeType::BYTE, 1, 1)
                );
                assert_eq!(p.silo_id.get(), silo);
            }
            4 => {
                let p = offer.user_defined.as_pipe_params();
                assert_eq!(
                    (p.pipe_type, p.flags.gpa_direct()),
                    (protocol::PipeType::BYTE, true)
                );
                assert_eq!(p.user_defined.as_bytes(), [0xa5; 112]);
            }
            _ => unreachable!(),
        }
    }
    env.expect_response(protocol::MessageType::ALL_OFFERS_DELIVERED)
        .await;
}

async fn run_reserved_channel_targets(driver: DefaultDriver) {
    let mut env = ControlEnv::build(driver, GuestMemory::empty(), |b| {
        b.channel_unstick_delay(None)
    });
    let mut channel = env.offer(1).await;
    env.vmbus.start();
    env.connect(1, protocol::FeatureFlags::new(), false).await;
    env.gpadl(1, 42, &mut channel).await;
    for (open_vp, open_sint, close_vp, close_sint) in [(1, 3, 2, 3), (3, 4, 4, 5)] {
        env.synic.send_message(protocol::OpenReservedChannel {
            channel_id: ChannelId(1),
            target_vp: open_vp,
            target_sint: open_sint,
            ring_buffer_gpadl: GpadlId(42),
            downstream_page_offset: 0,
        });
        channel
            .handle_open(|req| assert_eq!(req.open_data.target_vp, None))
            .await;
        let response: protocol::OpenResult = env.get_response().await;
        assert_eq!(response.status, 0);
        assert_eq!(
            env.synic.message_targets.lock().last(),
            Some(&(Vtl::Vtl0, open_vp, open_sint as u8))
        );
        env.synic.send_message(protocol::CloseReservedChannel {
            channel_id: ChannelId(1),
            target_vp: close_vp,
            target_sint: close_sint,
        });
        let ChannelRequest::Close(rpc) = channel.next_request().await else {
            panic!("expected close");
        };
        rpc.complete(());
        let response: protocol::CloseReservedChannelResponse = env.get_response().await;
        assert_eq!(response.channel_id, ChannelId(1));
        assert_eq!(
            env.synic.message_targets.lock().last(),
            Some(&(Vtl::Vtl0, close_vp, close_sint as u8))
        );
    }
}

async fn run_multiclient_contact_forwarding(driver: DefaultDriver) {
    let (send, receive) = mesh::channel();
    let primary = ControlEnv::build(driver.clone(), GuestMemory::empty(), |b| {
        b.external_server(Some(send))
    });
    let mut secondary = ControlEnv::build(driver, GuestMemory::empty(), |b| {
        b.vtl(Vtl::Vtl2)
            .enable_mnf(false)
            .external_requests(Some(receive))
            .enable_channel_id_offset(true)
    });
    let _channel = secondary.offer(1).await;
    primary.vmbus.start();
    secondary.vmbus.start();
    primary.synic.send_message(protocol::InitiateContact {
        version_requested: protocol::Version::Copper as u32,
        target_message_vp: 0,
        interrupt_page_or_target_info: protocol::TargetInfo::new().with_sint(2).with_vtl(2).into(),
        child_to_parent_monitor_page_gpa: 0,
        parent_to_child_monitor_page_gpa: 0,
    });
    let response: protocol::VersionResponse2 = secondary.get_response().await;
    assert_eq!(response.version_response.version_supported, 1);
    assert_eq!(
        response.version_response.selected_version_or_connection_id,
        0x0080_0024
    );
    secondary.synic.send_message(protocol::RequestOffers {});
    let offer: protocol::OfferChannel = secondary.get_response().await;
    assert_eq!(offer.channel_id, ChannelId(1025));
    secondary
        .expect_response(protocol::MessageType::ALL_OFFERS_DELIVERED)
        .await;
}

async fn run_active_monitored_channel_rejection(driver: DefaultDriver) {
    let mut env = ControlEnv::build(driver, GuestMemory::empty(), |b| {
        b.channel_unstick_delay(None)
    });
    let params = OfferParams {
        interface_name: "monitored".into(),
        interface_id: Guid::new_random(),
        instance_id: Guid::new_random(),
        mnf_interrupt_latency: Some(Duration::from_micros(100)),
        ..Default::default()
    };
    let mut channel = env.offer_params(params, Interrupt::null()).await;
    env.vmbus.start();
    let flags = protocol::FeatureFlags::new().with_modify_connection(true);
    env.initiate_contact(protocol::Version::Copper, flags, false, true);
    env.expect_response(protocol::MessageType::VERSION_RESPONSE)
        .await;
    env.synic.send_message(protocol::RequestOffers {});
    let offer: protocol::OfferChannel = env.get_response().await;
    assert_eq!(offer.monitor_allocated, 1);
    env.expect_response(protocol::MessageType::ALL_OFFERS_DELIVERED)
        .await;
    env.open_channel(1, 42, &mut channel, |_| {}).await;
    env.synic.send_message(protocol::ModifyConnection {
        child_to_parent_monitor_page_gpa: 0x5000,
        parent_to_child_monitor_page_gpa: 0x6000,
    });
    let response: protocol::ModifyConnectionResponse = env.get_response().await;
    assert_eq!(
        response.connection_state,
        protocol::ConnectionState::FAILED_UNKNOWN_FAILURE
    );
    assert_eq!(
        env.synic.inner.lock().monitor_page,
        Some(MonitorPageGpas {
            child_to_parent: 0x123f000,
            parent_to_child: 0x321f000,
        })
    );
}

async fn run_unsupported_multiclient_case(driver: DefaultDriver, port_fails: bool) {
    let mut env = ControlEnv::build(driver, GuestMemory::empty(), std::convert::identity);
    env.vmbus.start();
    if port_fails {
        env.synic.fail_next_guest_message_port(5, 3);
    }
    env.synic.send_message(protocol::InitiateContact {
        version_requested: protocol::Version::Copper as u32,
        target_message_vp: 5,
        interrupt_page_or_target_info: protocol::TargetInfo::new().with_sint(3).with_vtl(0).into(),
        child_to_parent_monitor_page_gpa: 0,
        parent_to_child_monitor_page_gpa: 0,
    });
    if !port_fails {
        let response: protocol::VersionResponse = env.get_response().await;
        assert_eq!(response.version_supported, 0);
        assert_eq!(
            env.synic.message_targets.lock().last(),
            Some(&(Vtl::Vtl0, 5, 3))
        );
    }
    env.initiate_contact(
        protocol::Version::Copper,
        protocol::FeatureFlags::new(),
        false,
        false,
    );
    let response: protocol::VersionResponse2 = env.get_response().await;
    assert_eq!(response.version_response.version_supported, 1);
    env.synic.send_message(protocol::RequestOffers {});
    env.expect_response(protocol::MessageType::ALL_OFFERS_DELIVERED)
        .await;
}

// Test: Reject one device open while a peer opens, then retry the rejected one.
// Expected: Wire replies correlate channel/open IDs; peer and retry succeed.
#[async_test]
async fn rejected_device_open_preserves_peer_and_retry_correlation(driver: DefaultDriver) {
    bounded(run_rejected_device_open(driver)).await;
}

// Test: Open rings with pending work while guest misses initial interrupts.
// Expected: Delayed recovery wakes guest rings without waking the host.
#[async_test]
async fn delayed_channel_recovery_signals_pending_guest_ring_work(driver: DefaultDriver) {
    bounded(async {
        let gm = GuestMemory::allocate(4 * 4096);
        pending_ring_notifications(&gm);
        let mut env = ControlEnv::build(driver.clone(), gm, |b| {
            b.channel_unstick_delay(Some(Duration::from_millis(10)))
        });
        let host_interrupts = Arc::new(AtomicUsize::new(0));
        let count = host_interrupts.clone();
        let irq = Interrupt::from_fn(move || {
            count.fetch_add(1, Ordering::SeqCst);
        });
        let mut channel = env.offer_with_event(1, irq).await;
        env.vmbus.start();
        env.connect(1, protocol::FeatureFlags::new(), false).await;
        open_ring(&mut env, &mut channel).await;
        wait_for_guest_interrupts(&env.synic, &driver, 2).await;
        assert_eq!(host_interrupts.load(Ordering::SeqCst), 0);
    })
    .await;
}

// Test: Restore an open channel saved before the lost-SynIC fix.
// Expected: GPADL/open state restore and startup wakes both sides of rings.
#[async_test]
async fn legacy_restore_recovers_pending_host_and_guest_ring_notifications(driver: DefaultDriver) {
    bounded(run_legacy_restore_recovery(driver)).await;
}

// Test: Forward hvsocket requests with a relay or the default rejection path.
// Expected: Failure replies retain both IDs; relay gets full guest request.
#[async_test]
async fn hvsocket_requests_reach_the_relay_and_return_correlated_failures(driver: DefaultDriver) {
    bounded(async {
        for configured in [false, true] {
            run_hvsock_relay_case(driver.clone(), configured).await;
        }
    })
    .await;
}

// Test: Relay rejects a version, fails a connection, then accepts a retry.
// Expected: Guest sees each result and succeeds on the subsequent retry.
#[async_test]
async fn relay_negotiation_failures_allow_a_successful_retry(driver: DefaultDriver) {
    bounded(run_relay_negotiation_retries(driver)).await;
}

// Test: Enforce version cap immediately or only after first guest unload.
// Expected: Delayed cap allows first Copper link; later links require Win10Rs5.
#[async_test]
async fn version_cap_takes_effect_at_the_configured_connection_boundary(driver: DefaultDriver) {
    bounded(async {
        for delayed in [false, true] {
            run_version_cap_case(driver.clone(), delayed).await;
        }
    })
    .await;
}

// Test: Force confidential, pinned external memory on a paravisor server.
// Expected: Offers/opens carry flags and resources select private memory.
#[async_test]
async fn forced_confidential_pinned_channels_use_the_private_memory_view(driver: DefaultDriver) {
    bounded(run_forced_confidential_pinned(driver)).await;
}

// Test: Send a VTL2 contact to primary and forward it to a VTL2 server.
// Expected: Secondary negotiates its port and uses offset channel IDs.
#[async_test]
async fn multiclient_contact_is_forwarded_to_the_requested_vtl(driver: DefaultDriver) {
    bounded(run_multiclient_contact_forwarding(driver)).await;
}

// Test: Deliver offers while stopped, force-reset, and shut down server.
// Expected: Stopped offer delivers, reset allows reconnect, shutdown fails ctl.
#[async_test]
async fn stopped_delivery_force_reset_and_shutdown_obey_the_control_contract(
    driver: DefaultDriver,
) {
    bounded(async {
        let mut env = ControlEnv::build(driver, GuestMemory::empty(), |b| {
            b.send_messages_while_stopped(true)
        });
        env.vmbus.start();
        env.connect(0, protocol::FeatureFlags::new(), false).await;
        env.vmbus.stop().await;
        let _channel = env.offer(1).await;
        let offer: protocol::OfferChannel = env.get_response().await;
        assert_eq!(offer.channel_id, ChannelId(1));
        let control = env.vmbus.control();
        control.force_reset().await.unwrap();
        env.vmbus.start();
        env.initiate_contact(
            protocol::Version::Copper,
            protocol::FeatureFlags::new(),
            false,
            false,
        );
        let response: protocol::VersionResponse2 = env.get_response().await;
        assert_eq!(response.version_response.version_supported, 1);
        env.vmbus.shutdown().await;
        let error = control.force_reset().await.unwrap_err();
        assert_eq!(error.to_string(), "vmbus server is gone");
    })
    .await;
}

// Test: Open a pre-Win8 channel with shared interrupt page, signal, and close.
// Expected: Bits/callbacks fire and clear; close unregisters host callback.
#[async_test]
async fn legacy_interrupt_page_routes_and_unregisters_channel_signals(driver: DefaultDriver) {
    bounded(run_legacy_interrupt_page(driver)).await;
}

// Test: Negotiate a legacy interrupt page misaligned or outside guest RAM.
// Expected: Legacy negotiation returns unsupported instead of accepting it.
#[async_test]
async fn invalid_legacy_interrupt_pages_fail_negotiation(driver: DefaultDriver) {
    bounded(async {
        for address in [1, 8192] {
            let mut env = ControlEnv::build(
                driver.clone(),
                GuestMemory::allocate(4096),
                std::convert::identity,
            );
            env.vmbus.start();
            env.synic.send_message(protocol::InitiateContact {
                version_requested: protocol::Version::Win7 as u32,
                target_message_vp: 0,
                interrupt_page_or_target_info: address,
                child_to_parent_monitor_page_gpa: 0,
                parent_to_child_monitor_page_gpa: 0,
            });
            let response: protocol::VersionResponse = env.get_response().await;
            assert_eq!(response.version_supported, 0);
            assert_eq!(response.selected_version_or_connection_id, 0);
        }
    })
    .await;
}

// Test: Restore an open channel with a proxy accepting or rejecting state.
// Expected: Proxy gets channel/GPADL data; accepted restore clears cache.
#[async_test]
async fn proxy_acknowledgement_controls_restore_and_startup_cache_clear(driver: DefaultDriver) {
    bounded(async {
        let gm = GuestMemory::allocate(4 * 4096);
        let mut env = ControlEnv::build(driver.clone(), gm.clone(), |b| {
            b.channel_unstick_delay(None)
        });
        let mut channel = env.offer(1).await;
        env.vmbus.start();
        env.connect(1, protocol::FeatureFlags::new(), false).await;
        open_ring(&mut env, &mut channel).await;
        env.vmbus.stop().await;
        let saved = env.vmbus.save().await;
        for rejected in [false, true] {
            run_proxy_restore_case(driver.clone(), gm.clone(), &saved, rejected).await;
        }
    })
    .await;
}

// Test: Restore a Copper snapshot into a server with a lower restore cap.
// Expected: Independent restore limit rejects with UnsupportedVersion(Copper).
#[async_test]
async fn restore_version_limit_is_independent_of_live_negotiation(driver: DefaultDriver) {
    bounded(async {
        let mut env =
            ControlEnv::build(driver.clone(), GuestMemory::empty(), std::convert::identity);
        env.vmbus.start();
        env.connect(0, protocol::FeatureFlags::new(), false).await;
        env.vmbus.stop().await;
        let saved = env.vmbus.save().await;
        let restored = ControlEnv::build(driver, GuestMemory::empty(), |b| {
            b.max_restore_version(Some(MaxVersionInfo::new(
                protocol::Version::Win10Rs5 as u32,
            )))
        });
        assert!(matches!(
            restored.vmbus.restore(saved).await,
            Err(RestoreError::UnsupportedVersion(v)) if v == protocol::Version::Copper as u32
        ));
    })
    .await;
}

// Test: Retarget an open channel and have the device reject the change.
// Expected: Interrupt target updates before device work; status reaches guest.
#[async_test]
async fn channel_retarget_updates_the_interrupt_before_notifying_the_device(driver: DefaultDriver) {
    bounded(async {
        let mut env = ControlEnv::build(driver, GuestMemory::empty(), |b| {
            b.channel_unstick_delay(None)
        });
        let mut channel = env.offer(1).await;
        env.vmbus.start();
        env.connect(1, protocol::FeatureFlags::new(), false).await;
        env.open_channel(1, 42, &mut channel, |_| {}).await;
        env.synic.send_message(protocol::ModifyChannel {
            channel_id: ChannelId(1),
            target_vp: 7,
        });
        let ChannelRequest::Modify(rpc) = channel.next_request().await else {
            panic!("expected retarget");
        };
        assert!(matches!(
            rpc.input(),
            ModifyRequest::TargetVp { target_vp: 7 }
        ));
        assert_eq!(env.synic.guest_target_vps.lock().as_slice(), [0, 7]);
        rpc.complete(-42);
        let response: protocol::ModifyChannelResponse = env.get_response().await;
        assert_eq!((response.channel_id, response.status), (ChannelId(1), -42));
    })
    .await;
}

// Test: Close reserved channels with a changed VP or a changed SINT.
// Expected: Open and close replies follow each requested message target.
#[async_test]
async fn reserved_channel_responses_follow_changed_message_targets(driver: DefaultDriver) {
    bounded(run_reserved_channel_targets(driver)).await;
}

// Test: Offer several channel kinds with explicit reverse order hints.
// Expected: Wire offers follow configured order and keep type metadata.
#[async_test]
async fn ordered_public_offers_preserve_channel_type_wire_metadata(driver: DefaultDriver) {
    bounded(run_ordered_public_offers(driver)).await;
}

// Test: Replace monitor pages while an active channel uses MNF.
// Expected: Guest receives failure and SynIC retains original monitor pages.
#[async_test]
async fn active_monitored_channels_prevent_monitor_page_replacement(driver: DefaultDriver) {
    bounded(run_active_monitored_channel_rejection(driver)).await;
}

// Test: Contact a nonstandard SINT, including reply-port creation failure.
// Expected: Rejection uses target when possible; retries succeed cleanly.
#[async_test]
async fn unsupported_multiclient_target_replies_do_not_poison_negotiation(driver: DefaultDriver) {
    bounded(async {
        for port_fails in [false, true] {
            run_unsupported_multiclient_case(driver.clone(), port_fails).await;
        }
    })
    .await;
}

async fn run_failed_interrupt_retarget(driver: DefaultDriver) {
    let mut env = ControlEnv::build(driver, GuestMemory::empty(), |b| {
        b.channel_unstick_delay(None)
    });
    let mut channel = env.offer(1).await;
    env.vmbus.start();
    env.connect(1, protocol::FeatureFlags::new(), false).await;
    env.open_channel(1, 42, &mut channel, |_| {}).await;
    env.synic
        .fail_next_event_retarget
        .store(true, Ordering::SeqCst);
    env.synic.send_message(protocol::ModifyChannel {
        channel_id: ChannelId(1),
        target_vp: 7,
    });
    let r: protocol::ModifyChannelResponse = env.get_response().await;
    assert_eq!(
        (r.channel_id, r.status),
        (ChannelId(1), protocol::STATUS_UNSUCCESSFUL)
    );
    assert_eq!(env.synic.guest_target_vps.lock().as_slice(), [0]);
    assert!(matches!(poll!(channel.request_recv.next()), Poll::Pending));
    env.synic.send_message(protocol::ModifyChannel {
        channel_id: ChannelId(1),
        target_vp: 9,
    });
    let ChannelRequest::Modify(rpc) = channel.next_request().await else {
        panic!("expected retry");
    };
    assert!(matches!(
        rpc.input(),
        ModifyRequest::TargetVp { target_vp: 9 }
    ));
    assert_eq!(env.synic.guest_target_vps.lock().as_slice(), [0, 9]);
    rpc.complete(0);
    assert_eq!(
        env.get_response::<protocol::ModifyChannelResponse>()
            .await
            .status,
        0
    );
}

// Test: Fail an interrupt-port retarget before notifying device, then retry.
// Expected: Failure preserves old target, skips device, and retry succeeds.
#[async_test]
async fn failed_interrupt_retarget_does_not_notify_the_device_or_block_retry(
    driver: DefaultDriver,
) {
    bounded(run_failed_interrupt_retarget(driver)).await;
}
