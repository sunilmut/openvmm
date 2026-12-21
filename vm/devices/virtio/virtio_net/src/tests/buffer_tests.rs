// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Receive buffer segmentation, fault, and descriptor-boundary tests.

use super::*;
use test_with_tracing::test;

#[derive(Clone, Copy, Default)]
enum RxWriteMode {
    #[default]
    Packet,
    Segments,
    Incomplete,
}

#[derive(Debug)]
struct RxBufferInfo {
    id: RxId,
    capacity: u32,
    segments: Vec<(u64, u32)>,
    prefix: Option<u8>,
}

#[derive(InspectMut)]
#[inspect(skip)]
struct RxModeMockQueue {
    rx_pending: Arc<Mutex<VecDeque<RxId>>>,
    rx_ready: Arc<Mutex<VecDeque<(RxId, Vec<u8>, RxMetadata)>>>,
    rx_write_mode: Arc<Mutex<RxWriteMode>>,
    rx_buffer_info: Arc<Mutex<Vec<RxBufferInfo>>>,
    ready_waker: Arc<Mutex<Option<Waker>>>,
    rx_avail_notify: mesh::Sender<()>,
}

#[async_trait]
impl net_backend::Queue for RxModeMockQueue {
    fn poll_ready(
        &mut self,
        cx: &mut Context<'_>,
        _pool: &mut dyn net_backend::BufferAccess,
    ) -> Poll<()> {
        if !self.rx_ready.lock().is_empty() {
            return Poll::Ready(());
        }
        *self.ready_waker.lock() = Some(cx.waker().clone());
        Poll::Pending
    }

    fn rx_avail(&mut self, pool: &mut dyn net_backend::BufferAccess, done: &[RxId]) {
        for &id in done {
            let mut segments = Vec::new();
            pool.push_guest_addresses(id, &mut segments);
            let mut prefix = [0];
            let prefix = pool
                .guest_memory()
                .read_at(segments[0].gpa, &mut prefix)
                .ok()
                .map(|_| prefix[0]);
            self.rx_buffer_info.lock().push(RxBufferInfo {
                id,
                capacity: pool.capacity(id),
                segments: segments
                    .into_iter()
                    .map(|segment| (segment.gpa, segment.len))
                    .collect(),
                prefix,
            });
        }
        self.rx_pending.lock().extend(done.iter().copied());
        for _ in done {
            self.rx_avail_notify.send(());
        }
    }

    fn rx_poll(
        &mut self,
        pool: &mut dyn net_backend::BufferAccess,
        packets: &mut [RxId],
    ) -> anyhow::Result<usize> {
        let mut ready = self.rx_ready.lock();
        let n = ready.len().min(packets.len());
        for packet in packets.iter_mut().take(n) {
            let (rx_id, data, metadata) = ready.pop_front().unwrap();
            match *self.rx_write_mode.lock() {
                RxWriteMode::Packet => pool.write_packet(rx_id, &metadata, &data),
                RxWriteMode::Segments => {
                    let split = data.len() / 2;
                    pool.write_packet_segments(
                        rx_id,
                        &metadata,
                        &[&data[..split], &[], &data[split..]],
                    );
                }
                RxWriteMode::Incomplete => {}
            }
            *packet = rx_id;
        }
        Ok(n)
    }

    fn tx_avail(
        &mut self,
        _pool: &mut dyn net_backend::BufferAccess,
        segments: &[TxSegment],
    ) -> anyhow::Result<(bool, usize)> {
        Ok((true, segments.len()))
    }

    fn tx_poll(
        &mut self,
        _pool: &mut dyn net_backend::BufferAccess,
        _done: &mut [TxId],
    ) -> Result<usize, TxError> {
        Ok(0)
    }
}

struct RxModeQueueHandle {
    rx_pending: Arc<Mutex<VecDeque<RxId>>>,
    rx_ready: Arc<Mutex<VecDeque<(RxId, Vec<u8>, RxMetadata)>>>,
    rx_write_mode: Arc<Mutex<RxWriteMode>>,
    rx_buffer_info: Arc<Mutex<Vec<RxBufferInfo>>>,
    ready_waker: Arc<Mutex<Option<Waker>>>,
    rx_avail_notify: mesh::Receiver<()>,
}

impl RxModeQueueHandle {
    fn inject_rx_packet(&self, data: &[u8]) {
        self.inject_rx_packet_with_metadata(
            data,
            &RxMetadata {
                offset: 0,
                len: data.len(),
                ..Default::default()
            },
        );
    }

    fn inject_rx_packet_with_metadata(&self, data: &[u8], metadata: &RxMetadata) {
        let rx_id = self
            .rx_pending
            .lock()
            .pop_front()
            .expect("no pending RX buffer available");
        self.rx_ready
            .lock()
            .push_back((rx_id, data.to_vec(), *metadata));
        if let Some(waker) = self.ready_waker.lock().take() {
            waker.wake();
        }
    }

    async fn wait_for_rx_pending(&mut self) {
        mesh::CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(self.rx_avail_notify.next())
            .await
            .expect("timed out waiting for rx_avail")
            .expect("channel closed");
    }
}

#[derive(InspectMut)]
#[inspect(skip)]
struct RxModeEndpoint {
    queue_tx: mesh::Sender<RxModeQueueHandle>,
}

#[async_trait]
impl Endpoint for RxModeEndpoint {
    fn endpoint_type(&self) -> &'static str {
        "mock-rx-mode"
    }

    async fn get_queues(
        &mut self,
        config: Vec<QueueConfig>,
        _rss: Option<&RssConfig<'_>>,
        queues: &mut Vec<Box<dyn net_backend::Queue>>,
    ) -> anyhow::Result<()> {
        assert_eq!(config.len(), 1);
        let rx_pending = Arc::new(Mutex::new(VecDeque::new()));
        let rx_ready = Arc::new(Mutex::new(VecDeque::new()));
        let rx_write_mode = Arc::new(Mutex::new(RxWriteMode::default()));
        let rx_buffer_info = Arc::new(Mutex::new(Vec::new()));
        let ready_waker = Arc::new(Mutex::new(None));
        let (rx_avail_tx, rx_avail_rx) = mesh::channel();
        let queue = RxModeMockQueue {
            rx_pending: rx_pending.clone(),
            rx_ready: rx_ready.clone(),
            rx_write_mode: rx_write_mode.clone(),
            rx_buffer_info: rx_buffer_info.clone(),
            ready_waker: ready_waker.clone(),
            rx_avail_notify: rx_avail_tx,
        };
        self.queue_tx.send(RxModeQueueHandle {
            rx_pending,
            rx_ready,
            rx_write_mode,
            rx_buffer_info,
            ready_waker,
            rx_avail_notify: rx_avail_rx,
        });
        queues.push(Box::new(queue));
        Ok(())
    }

    async fn stop(&mut self) {}

    fn is_ordered(&self) -> bool {
        true
    }

    fn tx_offload_support(&self) -> TxOffloadSupport {
        TxOffloadSupport::default()
    }

    fn multiqueue_support(&self) -> MultiQueueSupport {
        MultiQueueSupport {
            max_queues: 1,
            indirection_table_size: 0,
        }
    }

    fn tx_fast_completions(&self) -> bool {
        true
    }

    async fn wait_for_endpoint_action(&mut self) -> EndpointAction {
        pending().await
    }
}

struct RxModeHarness {
    device: Device,
    mem: GuestMemory,
    driver: DefaultDriver,
    queue_handle_rx: mesh::Receiver<RxModeQueueHandle>,
    rx_event: Event,
    rx_interrupt_event: Event,
    tx_event: Event,
    tx_interrupt_event: Event,
    rx_avail_idx: u16,
    rx_used_idx: u16,
    next_data_offset: u64,
}

impl RxModeHarness {
    fn new(driver: &DefaultDriver) -> Self {
        let mem = GuestMemory::allocate(TOTAL_MEM_SIZE);
        init_avail_ring(&mem, RX_AVAIL_ADDR);
        init_used_ring(&mem, RX_USED_ADDR);
        init_avail_ring(&mem, TX_AVAIL_ADDR);
        init_used_ring(&mem, TX_USED_ADDR);
        let (queue_tx, queue_handle_rx) = mesh::channel();
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
        let mac = MacAddress::new([0x00, 0x15, 0x5d, 0xaa, 0xbb, 0xcc]);
        let device = Device::builder(Default::default())
            .enable_rx_gso(true)
            .build(&driver_source, Box::new(RxModeEndpoint { queue_tx }), mac)
            .unwrap();
        Self {
            device,
            mem,
            driver: driver.clone(),
            queue_handle_rx,
            rx_event: Event::new(),
            rx_interrupt_event: Event::new(),
            tx_event: Event::new(),
            tx_interrupt_event: Event::new(),
            rx_avail_idx: 0,
            rx_used_idx: 0,
            next_data_offset: DATA_BASE,
        }
    }

    async fn enable(&mut self) -> RxModeQueueHandle {
        let features = VirtioDeviceFeatures::new();
        let rx_res = QueueResources {
            params: QueueParams {
                size: QUEUE_SIZE,
                enable: true,
                desc_addr: RX_DESC_ADDR,
                avail_addr: RX_AVAIL_ADDR,
                used_addr: RX_USED_ADDR,
            },
            notify: Interrupt::from_event(self.rx_interrupt_event.clone()),
            event: self.rx_event.clone(),
            guest_memory: self.mem.clone(),
        };
        let tx_res = QueueResources {
            params: QueueParams {
                size: QUEUE_SIZE,
                enable: true,
                desc_addr: TX_DESC_ADDR,
                avail_addr: TX_AVAIL_ADDR,
                used_addr: TX_USED_ADDR,
            },
            notify: Interrupt::from_event(self.tx_interrupt_event.clone()),
            event: self.tx_event.clone(),
            guest_memory: self.mem.clone(),
        };
        self.device
            .start_queue(0, rx_res, &features, None)
            .await
            .unwrap();
        self.device
            .start_queue(1, tx_res, &features, None)
            .await
            .unwrap();
        mesh::CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(self.queue_handle_rx.next())
            .await
            .expect("timed out waiting for mock queue handle")
            .expect("channel closed")
    }

    fn alloc_data(&mut self, size: u32) -> u64 {
        let gpa = self.next_data_offset;
        self.next_data_offset += size as u64;
        assert!(self.next_data_offset <= TOTAL_MEM_SIZE as u64);
        gpa
    }

    fn post_filled_rx_buffer(&mut self, desc_index: u16, size: u32, fill: u8) -> u64 {
        let gpa = self.alloc_data(size);
        self.mem.write_at(gpa, &vec![fill; size as usize]).unwrap();
        write_descriptor(
            &self.mem,
            RX_DESC_ADDR,
            desc_index,
            gpa,
            size,
            DescriptorFlags::new().with_write(true),
            0,
        );
        make_available(
            &self.mem,
            RX_AVAIL_ADDR,
            QUEUE_SIZE,
            desc_index,
            &mut self.rx_avail_idx,
        );
        self.rx_event.signal();
        gpa
    }

    fn post_rx_chain(&mut self, descriptors: &[(u64, u32)]) {
        for (index, &(gpa, len)) in descriptors.iter().enumerate() {
            let has_next = index + 1 < descriptors.len();
            write_descriptor(
                &self.mem,
                RX_DESC_ADDR,
                index as u16,
                gpa,
                len,
                DescriptorFlags::new().with_write(true).with_next(has_next),
                if has_next { index as u16 + 1 } else { 0 },
            );
        }
        make_available(
            &self.mem,
            RX_AVAIL_ADDR,
            QUEUE_SIZE,
            0,
            &mut self.rx_avail_idx,
        );
        self.rx_event.signal();
    }

    async fn wait_for_rx_used(&mut self) -> (u16, u32) {
        wait_for_used(
            &self.driver,
            &self.rx_interrupt_event,
            &self.mem,
            RX_USED_ADDR,
            QUEUE_SIZE,
            &mut self.rx_used_idx,
        )
        .await
    }

    async fn disable(&mut self) {
        self.device.stop_device().await;
        self.device.stop_queue(1).await;
        self.device.stop_queue(0).await;
        self.device.reset().await;
    }
}

async fn check_segmented_rx_len(
    harness: &mut RxModeHarness,
    backend: &mut RxModeQueueHandle,
    len: usize,
) {
    let data: Vec<u8> = (0..len).map(|index| (index * 37) as u8).collect();
    let total = header_size() + len + 32;
    let address = harness.post_filled_rx_buffer(0, total as u32, 0xcc);
    backend.wait_for_rx_pending().await;
    let info = backend.rx_buffer_info.lock().pop().unwrap();
    assert_eq!(info.id.0, 0);
    assert_eq!(info.capacity, (len + 32) as u32);
    assert_eq!(info.segments, vec![(address, total as u32)]);
    assert_eq!(info.prefix, Some(0xcc));
    backend.inject_rx_packet(&data);
    assert_eq!(
        harness.wait_for_rx_used().await,
        (0, (header_size() + len) as u32)
    );
    let mut bytes = vec![0; total];
    harness.mem.read_at(address, &mut bytes).unwrap();
    assert_eq!(&bytes[header_size()..header_size() + len], data);
    assert_eq!(&bytes[header_size() + len..], &[0xcc; 32]);
    assert_eq!(
        &bytes[..header_size()],
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]
    );
}

async fn check_rx_length_case(
    harness: &mut RxModeHarness,
    backend: &mut RxModeQueueHandle,
    data_len: usize,
    reported_len: usize,
) {
    let total = header_size() + 64;
    let address = harness.post_filled_rx_buffer(0, total as u32, 0xcc);
    backend.wait_for_rx_pending().await;
    backend.inject_rx_packet_with_metadata(
        &vec![0x81; data_len],
        &RxMetadata {
            offset: 0,
            len: reported_len,
            ..Default::default()
        },
    );
    let valid = data_len == 64;
    let expected_used = if valid { total as u32 } else { 0 };
    assert_eq!(harness.wait_for_rx_used().await, (0, expected_used));
    let mut bytes = vec![0; total];
    harness.mem.read_at(address, &mut bytes).unwrap();
    if valid {
        assert_eq!(&bytes[header_size()..], &[0x81; 64]);
    } else {
        assert_eq!(bytes, vec![0xcc; total]);
    }
}

async fn check_rx_memory_fault(
    harness: &mut RxModeHarness,
    backend: &mut RxModeQueueHandle,
    bad_header: bool,
) {
    let valid = harness.alloc_data(256);
    harness.mem.write_at(valid, &[0xcc; 256]).unwrap();
    let invalid = TOTAL_MEM_SIZE as u64;
    let header = if bad_header { invalid } else { valid };
    let payload = if bad_header { valid } else { invalid };
    harness.post_rx_chain(&[(header, header_size() as u32), (payload, 128)]);
    backend.wait_for_rx_pending().await;
    backend.inject_rx_packet(&[0x81; 128]);
    assert_eq!(harness.wait_for_rx_used().await, (0, 0));
    let mut bytes = vec![0; if bad_header { 128 } else { header_size() }];
    harness.mem.read_at(valid, &mut bytes).unwrap();
    let expected = if bad_header { 0x81 } else { 0xcc };
    assert_eq!(bytes, vec![expected; bytes.len()]);
}

async fn check_scattered_rx_mode(
    harness: &mut RxModeHarness,
    backend: &mut RxModeQueueHandle,
    data: &[u8],
    expected: &[u8],
) {
    let regions = [5usize, 20, 128].map(|len| {
        let base = harness.alloc_data((len + 32) as u32);
        harness.mem.write_at(base, &vec![0xcc; len + 32]).unwrap();
        (base, len)
    });
    let chain: Vec<_> = regions
        .iter()
        .map(|&(base, len)| (base + 16, len as u32))
        .collect();
    harness.post_rx_chain(&chain);
    backend.wait_for_rx_pending().await;
    backend.inject_rx_packet(data);
    assert_eq!(harness.wait_for_rx_used().await, (0, expected.len() as u32));
    let mut gathered = Vec::new();
    for (base, len) in regions {
        let mut bytes = vec![0; len + 32];
        harness.mem.read_at(base, &mut bytes).unwrap();
        assert_eq!(&bytes[..16], &[0xcc; 16]);
        assert_eq!(&bytes[16 + len..], &[0xcc; 16]);
        gathered.extend_from_slice(&bytes[16..16 + len]);
    }
    assert_eq!(&gathered[..expected.len()], expected);
    assert!(gathered[expected.len()..].iter().all(|byte| *byte == 0xcc));
}

// Test: Deliver binary RX payloads as multiple backend segments including an
//       empty middle segment into a real virtio receive queue.
// Expected: Exact bytes, header and used length, unchanged trailing capacity,
//       and successful descriptor reuse.
#[async_test]
async fn segmented_rx_preserves_exact_payload_and_used_length(driver: DefaultDriver) {
    let mut harness = RxModeHarness::new(&driver);
    let mut backend = harness.enable().await;
    *backend.rx_write_mode.lock() = RxWriteMode::Segments;
    for len in [14, 15, 127, 1500] {
        check_segmented_rx_len(&mut harness, &mut backend, len).await;
    }
    harness.disable().await;
}

// Test: Receive inconsistent metadata lengths or payloads exceeding guest
//       capacity, followed by a valid packet on the same descriptor.
// Expected: Invalid packets publish zero length without changing guest bytes;
//       a subsequent valid packet succeeds without inheriting the drop state.
#[async_test]
async fn segmented_rx_rejects_bad_lengths_without_writes_and_recovers(driver: DefaultDriver) {
    let mut harness = RxModeHarness::new(&driver);
    let mut backend = harness.enable().await;
    for mode in [RxWriteMode::Packet, RxWriteMode::Segments] {
        *backend.rx_write_mode.lock() = mode;
        for (data_len, reported_len) in [(31, 32), (31, 0), (65, 65), (64, 64)] {
            check_rx_length_case(&mut harness, &mut backend, data_len, reported_len).await;
        }
    }
    harness.disable().await;
}

// Test: Provide RX chains whose header or payload points beyond guest memory,
//       using both contiguous and segmented backend writes.
// Expected: Neither fault publishes success; payload failure leaves the header
//       untouched and header failure preserves safely written payload bytes.
#[async_test]
async fn rx_memory_faults_never_publish_successful_packets(driver: DefaultDriver) {
    let mut harness = RxModeHarness::new(&driver);
    let mut backend = harness.enable().await;
    for mode in [RxWriteMode::Packet, RxWriteMode::Segments] {
        *backend.rx_write_mode.lock() = mode;
        for bad_header in [false, true] {
            check_rx_memory_fault(&mut harness, &mut backend, bad_header).await;
        }
    }
    harness.disable().await;
}

// Test: Report an RX descriptor complete without writing a packet, then reuse.
// Expected: Incomplete work returns zero length and unchanged bytes; the
//       replacement packet receives a normal length and exact payload.
#[async_test]
async fn incomplete_rx_is_dropped_and_descriptor_can_be_reused(driver: DefaultDriver) {
    let mut harness = RxModeHarness::new(&driver);
    let mut backend = harness.enable().await;
    for complete in [false, true] {
        *backend.rx_write_mode.lock() = if complete {
            RxWriteMode::Packet
        } else {
            RxWriteMode::Incomplete
        };
        let total = header_size() + 64;
        let address = harness.post_filled_rx_buffer(0, total as u32, 0xcc);
        backend.wait_for_rx_pending().await;
        backend.inject_rx_packet(&[0x72; 64]);
        let expected_used = if complete { total as u32 } else { 0 };
        assert_eq!(harness.wait_for_rx_used().await, (0, expected_used));
        let mut bytes = vec![0; total];
        harness.mem.read_at(address, &mut bytes).unwrap();
        if complete {
            assert_eq!(&bytes[header_size()..], &[0x72; 64]);
        } else {
            assert_eq!(bytes, vec![0xcc; total]);
        }
    }
    harness.disable().await;
}

// Test: Receive into three guarded, discontiguous guest descriptors with header
//       and payload crossing different descriptor boundaries.
// Expected: Both backend write modes produce exact bytes and used length,
//       unchanged unused capacity and intact guards around every region.
#[async_test]
async fn rx_scattered_descriptors_preserve_split_header_payload_and_guards(driver: DefaultDriver) {
    let mut harness = RxModeHarness::new(&driver);
    let mut backend = harness.enable().await;
    let data: Vec<u8> = (0..64).map(|index| (index * 37) as u8).collect();
    let mut expected = vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    expected.extend_from_slice(&data);
    for mode in [RxWriteMode::Packet, RxWriteMode::Segments] {
        *backend.rx_write_mode.lock() = mode;
        check_scattered_rx_mode(&mut harness, &mut backend, &data, &expected).await;
    }
    harness.disable().await;
}
