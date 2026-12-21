// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Guest-visible storage scenarios and their shared fixtures.
//!
//! Keep test functions within 30 physical lines, including braces.
//! Put Test/Expected comments and attributes outside that limit.

use super::state;
use crate::*;
use futures::StreamExt;
use guestmem::PAGE_SIZE;
use mesh::rpc::RpcSend;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pal_async::task::Spawn;
use pal_async::task::Task;
use storvsp_protocol::NtStatus;
use storvsp_protocol::Operation;
use storvsp_protocol::ProtocolVersion;
use storvsp_protocol::ScsiRequest;
use test_with_tracing::test;
use vmbus_channel::bus::ChannelRequest;
use vmbus_channel::bus::ChannelServerRequest;
use vmbus_channel::bus::GpadlRequest;
use vmbus_channel::bus::OfferInput;
use vmbus_channel::bus::OfferResources;
use vmbus_channel::bus::OpenData;
use vmbus_channel::bus::ParentBus;
use vmbus_channel::bus::RestoreResult;
use vmbus_channel::bus::RestoredGpadl;
use vmbus_channel::channel::ChannelHandle;
use vmbus_channel::channel::offer_channel;
use vmbus_channel::gpadl::GpadlMap;
use vmbus_channel::gpadl_ring::GpadlRingMem;
use vmbus_channel::gpadl_ring::make_rings;
use vmbus_core::protocol::GpadlId;
use vmcore::interrupt::Interrupt;
use vmcore::notify::Notify;
use vmcore::notify::PolledNotify;
use vmcore::slim_event::SlimEvent;
use vmcore::vm_task::SingleDriverBackend;

const GUEST_MEMORY_BYTES: usize = 64 * 1024;
const DISK_BYTES: u64 = 1024 * 1024;
const BLOCK_BYTES: usize = 512;
const TEST_BLOCK: u32 = 3;
const DATA_PAGE: u64 = 8;
const DATA_GPA: u64 = DATA_PAGE * PAGE_SIZE as u64;
const RING_PAGES: u64 = 8;
const RING_HALF_PAGES: u64 = RING_PAGES / 2;
const RING_BYTES: u64 = RING_PAGES * PAGE_SIZE as u64;
const TRANSACTION_STRIDE: u64 = 100;
const MAX_SUBCHANNELS: u16 = 2;
const IO_QUEUE_DEPTH: u32 = 4;
const INQUIRY_BYTES: usize = 96;
const GUARD_BYTES: usize = 32;
const GUARD_BYTE: u8 = 0xa5;
const RETRY_GUARD_BYTE: u8 = 0x5a;
const ABSENT_LUN: u8 = 3;
const ABSENT_DEVICE_TYPE: u8 = 0x7f;
const UNSUPPORTED_VERSION: u16 = u16::MAX;
const MAX_TRANSFER_BYTES: usize = 256 * 1024;
const SENSE_BYTES: usize = storvsp_protocol::MAX_DATA_BUFFER_LENGTH_WITH_PADDING;
const OPERATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const COMPLETION_REQUESTED: u32 = 1;
const RESET_OPERATIONS: [Operation; 3] = [
    Operation::RESET_BUS,
    Operation::RESET_ADAPTER,
    Operation::RESET_LUN,
];

#[derive(Clone, Copy, Debug)]
enum NegotiationStage {
    Begin,
    Version,
    Properties,
    End,
    Ready,
}

const NEGOTIATION_STAGES: [NegotiationStage; 5] = [
    NegotiationStage::Begin,
    NegotiationStage::Version,
    NegotiationStage::Properties,
    NegotiationStage::End,
    NegotiationStage::Ready,
];

#[derive(Clone, Copy, Debug)]
enum SubchannelTiming {
    DuringInitialization,
    AfterInitialization,
}

const SUBCHANNEL_TIMINGS: [SubchannelTiming; 2] = [
    SubchannelTiming::DuringInitialization,
    SubchannelTiming::AfterInitialization,
];

#[derive(Clone, Copy, Debug)]
enum IoDirection {
    Read,
    Write,
}

#[path = "resolver_behavior.rs"]
mod resolver_behavior;

#[path = "backend_behavior.rs"]
mod backend_behavior;

// Test: Request too many subchannels, retry within the limit and request them
//       both during initialization and after the controller is ready.
// Expected: Invalid counts fail, valid counts succeed and initialization
//       rejects a second creation request without preventing normal I/O.
#[async_test]
async fn subchannel_limits_allow_retry_and_ready_reconfiguration(driver: DefaultDriver) {
    for timing in SUBCHANNEL_TIMINGS {
        let fixture = Fixture::disk(&driver).await;
        let mut guest = fixture.open(&driver).await;
        guest.prepare_subchannels(timing).await;

        guest
            .assert_subchannels(MAX_SUBCHANNELS + 1, NtStatus::INVALID_PARAMETER)
            .await;
        guest
            .assert_subchannels(MAX_SUBCHANNELS, NtStatus::SUCCESS)
            .await;
        if matches!(timing, SubchannelTiming::DuringInitialization) {
            guest
                .assert_subchannels(1, NtStatus::INVALID_DEVICE_STATE)
                .await;
        }
        guest.finish_subchannels(timing).await;
        guest.assert_subchannels(1, NtStatus::SUCCESS).await;
        guest
            .assert_status(Operation::RESET_BUS, &[], NtStatus::SUCCESS)
            .await;

        drop(guest);
        fixture.finish().await;
    }
}

async fn bounded<T>(driver: &DefaultDriver, operation: impl Future<Output = T>) -> T {
    let mut timer = pal_async::timer::PolledTimer::new(driver);
    match futures::future::select(
        std::pin::pin!(operation),
        std::pin::pin!(timer.sleep(OPERATION_TIMEOUT)),
    )
    .await
    {
        futures::future::Either::Left((result, _)) => result,
        futures::future::Either::Right(_) => panic!("storage test operation timed out"),
    }
}

struct Offer {
    send: mesh::Sender<ChannelRequest>,
    signal: Interrupt,
    plan: Arc<Mutex<Option<RestoreResult>>>,
    task: Task<()>,
}

#[derive(Clone)]
struct Bus {
    memory: GuestMemory,
    offers: Arc<Mutex<Vec<Offer>>>,
    offered: Arc<event_listener::Event>,
    driver: DefaultDriver,
}

#[async_trait]
impl ParentBus for Bus {
    async fn add_child(&self, request: OfferInput) -> anyhow::Result<OfferResources> {
        let plan = Arc::new(Mutex::new(None::<RestoreResult>));
        let restore_plan = plan.clone();
        let mut receive = request.server_request_recv;
        let task = self.driver.spawn("storvsp-test-bus", async move {
            while let Some(request) = receive.next().await {
                match request {
                    ChannelServerRequest::Restore(rpc) => {
                        rpc.handle_failable(async |open| {
                            let result = if open {
                                restore_plan
                                    .lock()
                                    .take()
                                    .expect("missing open restore plan")
                            } else {
                                RestoreResult {
                                    open_request: None,
                                    gpadls: Vec::new(),
                                }
                            };
                            anyhow::Ok(result)
                        })
                        .await;
                    }
                    ChannelServerRequest::Revoke(rpc) => {
                        rpc.complete(());
                        break;
                    }
                }
            }
        });
        self.offers.lock().push(Offer {
            send: request.request_send,
            signal: request.event,
            plan,
            task,
        });
        self.offered.notify(usize::MAX);
        Ok(OfferResources::new(self.memory.clone(), None))
    }

    fn clone_bus(&self) -> Box<dyn ParentBus> {
        Box::new(self.clone())
    }
    fn use_event(&self) -> bool {
        false
    }
}

struct GuestSignal {
    host: Interrupt,
    receive: PolledNotify,
}
impl vmbus_channel::SignalVmbusChannel for GuestSignal {
    fn signal_remote(&self) {
        self.host.deliver();
    }
    fn poll_for_signal(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), vmbus_channel::ChannelClosed>> {
        self.receive.poll_wait(cx).map(Ok)
    }
}

struct Guest {
    queue: Queue<GpadlRingMem>,
    transaction: u64,
    driver: DefaultDriver,
}

impl Guest {
    async fn completion(&mut self, transaction_id: u64) -> (storvsp_protocol::Packet, Vec<u8>) {
        let (mut reader, _) = self.queue.split();
        let packet = bounded(&self.driver, reader.read()).await.unwrap();
        let IncomingPacket::Completion(packet) = &*packet else {
            panic!("expected completion");
        };
        assert_eq!(packet.transaction_id(), transaction_id);
        let mut reader = packet.reader();
        let header: storvsp_protocol::Packet = reader.read_plain().unwrap();
        assert_eq!(header.operation, Operation::COMPLETE_IO);
        assert_eq!(header.flags, 0);
        let mut payload = vec![0; reader.len()];
        reader.read(&mut payload).unwrap();
        (header, payload)
    }

    async fn scsi(
        &mut self,
        request: &ScsiRequest,
        length: usize,
    ) -> (storvsp_protocol::Packet, ScsiRequest) {
        let transaction_id = self.submit_scsi(request, length).await;
        let (header, payload) = self.completion(transaction_id).await;
        let (response, _) = ScsiRequest::read_from_prefix(&payload).unwrap();
        (header, response)
    }

    async fn submit_scsi(&mut self, request: &ScsiRequest, length: usize) -> u64 {
        self.submit_scsi_bytes(request.as_bytes(), length).await
    }

    async fn submit_scsi_bytes(&mut self, request: &[u8], length: usize) -> u64 {
        let ranges: Vec<_> = (length != 0)
            .then(|| PagedRange::new(0, length, &[DATA_PAGE]).unwrap())
            .into_iter()
            .collect();
        self.submit_scsi_ranges(request, &ranges).await
    }

    async fn submit_scsi_ranges(&mut self, request: &[u8], ranges: &[PagedRange<'_>]) -> u64 {
        let header = storvsp_protocol::Packet {
            operation: Operation::EXECUTE_SRB,
            flags: COMPLETION_REQUESTED,
            status: NtStatus::SUCCESS,
        };
        let packet_type = if ranges.is_empty() {
            OutgoingPacketType::InBandWithCompletion
        } else {
            OutgoingPacketType::GpaDirect(ranges)
        };
        let transaction_id = self.transaction;
        self.transaction += 1;
        self.queue
            .split()
            .1
            .write(OutgoingPacket {
                packet_type,
                transaction_id,
                payload: &[header.as_bytes(), request],
            })
            .await
            .unwrap();
        transaction_id
    }

    async fn exchange(
        &mut self,
        operation: Operation,
        payload: &[u8],
    ) -> (storvsp_protocol::Packet, Vec<u8>) {
        let header = storvsp_protocol::Packet {
            operation,
            flags: COMPLETION_REQUESTED,
            status: NtStatus::SUCCESS,
        };
        let transaction_id = self.transaction;
        self.transaction += 1;
        self.queue
            .split()
            .1
            .write(OutgoingPacket {
                packet_type: OutgoingPacketType::InBandWithCompletion,
                transaction_id,
                payload: &[header.as_bytes(), payload],
            })
            .await
            .unwrap();
        self.completion(transaction_id).await
    }

    async fn negotiate_step(&mut self, phase: NegotiationStage) {
        let version = ProtocolVersion {
            major_minor: storvsp_protocol::VERSION_BLUE,
            reserved: 0,
        };
        let (operation, payload) = match phase {
            NegotiationStage::Begin => (Operation::BEGIN_INITIALIZATION, &[][..]),
            NegotiationStage::Version => (Operation::QUERY_PROTOCOL_VERSION, version.as_bytes()),
            NegotiationStage::Properties => (Operation::QUERY_PROPERTIES, &[][..]),
            NegotiationStage::End => (Operation::END_INITIALIZATION, &[][..]),
            NegotiationStage::Ready => panic!("ready is not a negotiation request"),
        };
        self.assert_status(operation, payload, NtStatus::SUCCESS)
            .await;
    }

    /// Helper: exchange one control request and check its NTSTATUS reply.
    /// Include the operation name in failures to identify the rejected request.
    async fn assert_status(&mut self, operation: Operation, payload: &[u8], expected: NtStatus) {
        let (header, _) = self.exchange(operation, payload).await;
        assert_eq!(header.status, expected, "operation {operation:?}");
    }

    /// Helper: request the specified number of secondary channels.
    /// Check the reply against the status expected for that channel count.
    async fn assert_subchannels(&mut self, count: u16, expected: NtStatus) {
        self.assert_status(Operation::CREATE_SUB_CHANNELS, count.as_bytes(), expected)
            .await;
    }

    /// Helper: send a control request that is invalid at the current stage.
    /// Require `INVALID_DEVICE_STATE` without advancing negotiation.
    async fn assert_invalid_state(&mut self, operation: Operation) {
        self.assert_status(operation, &[], NtStatus::INVALID_DEVICE_STATE)
            .await;
    }

    /// Helper: perform each negotiation step before the requested boundary.
    /// Leave that boundary untouched so tests can inject a request or snapshot.
    async fn negotiate_until(&mut self, stage: NegotiationStage) {
        for &phase in &NEGOTIATION_STAGES[..stage as usize] {
            self.negotiate_step(phase).await;
        }
    }

    /// Helper: finish negotiation starting at a restored protocol boundary.
    /// Send only the remaining steps and require a successful reply to each.
    async fn resume_negotiation(&mut self, stage: NegotiationStage) {
        for &phase in &NEGOTIATION_STAGES[stage as usize..NegotiationStage::Ready as usize] {
            self.negotiate_step(phase).await;
        }
    }

    /// Helper: reach the selected point for creating secondary channels.
    /// Support creation before END INITIALIZATION or after the device is ready.
    async fn prepare_subchannels(&mut self, timing: SubchannelTiming) {
        tracing::info!(?timing, "creating storage subchannels");
        let stage = match timing {
            SubchannelTiming::DuringInitialization => NegotiationStage::End,
            SubchannelTiming::AfterInitialization => NegotiationStage::Ready,
        };
        self.negotiate_until(stage).await;
    }

    /// Helper: finish initialization after early subchannel creation.
    /// Leave negotiation untouched when the selected timing is already ready.
    async fn finish_subchannels(&mut self, timing: SubchannelTiming) {
        if matches!(timing, SubchannelTiming::DuringInitialization) {
            self.negotiate_step(NegotiationStage::End).await;
        }
    }

    /// Helper: consume the guest's disk-enumeration notification.
    /// Verify its operation, flags, status and fully zeroed wire payload.
    async fn assert_enumeration(&mut self) {
        let (mut reader, _) = self.queue.split();
        let packet = bounded(&self.driver, reader.read()).await.unwrap();
        let IncomingPacket::Data(packet) = &*packet else {
            panic!("expected bus enumeration");
        };
        let mut reader = packet.reader();
        let header: storvsp_protocol::Packet = reader.read_plain().unwrap();
        assert_eq!(header.operation, Operation::ENUMERATE_BUS);
        assert_eq!(header.flags, 0);
        assert_eq!(header.status, NtStatus::SUCCESS);
        let mut payload = vec![u8::MAX; reader.len()];
        reader.read(&mut payload).unwrap();
        assert_eq!(payload, [0; storvsp_protocol::SCSI_REQUEST_LEN_V2]);
    }

    /// Helper: check that the guest completion ring has no queued packets.
    /// Catch duplicate or unexpected replies after all expected I/O completes.
    fn assert_no_completions(&mut self) {
        let (mut reader, _) = self.queue.split();
        assert!(matches!(reader.try_read(), Err(queue::TryReadError::Empty)));
    }
}

struct Fixture {
    bus: Bus,
    handle: ChannelHandle<StorageDevice>,
}

impl Fixture {
    /// Helper: build a real-ring fixture for the supplied SCSI controller.
    /// Allocate the standard guest memory used by protocol and snapshot tests.
    async fn with_controller(driver: &DefaultDriver, controller: &ScsiController) -> Self {
        Self::new(
            driver,
            controller,
            GuestMemory::allocate(GUEST_MEMORY_BYTES),
        )
        .await
    }

    /// Helper: build a controller fixture with no attached disks.
    /// Keep normal memory and channel settings for absent-LUN protocol tests.
    async fn empty(driver: &DefaultDriver) -> Self {
        Self::with_controller(driver, &ScsiController::new()).await
    }

    /// Helper: build a controller fixture with one RAM-backed disk.
    /// Attach it at the default SCSI address using the usual memory layout.
    async fn disk(driver: &DefaultDriver) -> Self {
        Self::with_controller(driver, &controller()).await
    }

    /// Helper: open the primary guest channel and finish protocol negotiation.
    /// Return a guest ready for SCSI commands and channel-control requests.
    async fn ready_guest(&self, driver: &DefaultDriver) -> Guest {
        let mut guest = self.open(driver).await;
        guest.negotiate_until(NegotiationStage::Ready).await;
        guest
    }

    /// Helper: stop the storage worker and capture its complete saved state.
    /// Return the snapshot while leaving the fixture available for teardown.
    async fn snapshot(&self) -> SavedStateBlob {
        self.handle.stop().await;
        self.handle.save().await.unwrap().unwrap()
    }

    /// Helper: recreate guest rings and stage an open-channel restore plan.
    /// Return the guest without restoring or starting the device.
    fn prepare_open_restore(&self, driver: &DefaultDriver) -> Guest {
        let (guest, open, request) = self.rings(driver);
        *self.bus.offers.lock()[0].plan.lock() = Some(RestoreResult {
            open_request: Some(open),
            gpadls: vec![RestoredGpadl {
                request,
                accepted: true,
            }],
        });
        guest
    }

    /// Helper: fill the standard guest I/O buffer with a known byte pattern.
    /// Initialize the full requested span, including any trailing guard bytes.
    fn fill_data(&self, length: usize, byte: u8) {
        self.bus
            .memory
            .write_at(DATA_GPA, &vec![byte; length])
            .unwrap();
    }

    /// Helper: copy bytes from the standard guest I/O buffer.
    /// Return the complete requested span for data and guard assertions.
    fn read_data(&self, length: usize) -> Vec<u8> {
        read_memory(&self.bus.memory, DATA_GPA, length)
    }

    async fn new(driver: &DefaultDriver, controller: &ScsiController, memory: GuestMemory) -> Self {
        let bus = Bus {
            memory,
            offers: Default::default(),
            offered: Default::default(),
            driver: driver.clone(),
        };
        let device = StorageDevice::build_scsi(
            &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
            controller,
            Guid::new_random(),
            MAX_SUBCHANNELS,
            IO_QUEUE_DEPTH,
        );
        let handle = offer_channel(driver, &bus, device).await.unwrap();
        Self { bus, handle }
    }

    fn channel_at(&self, index: u16) -> (mesh::Sender<ChannelRequest>, Interrupt) {
        let offers = self.bus.offers.lock();
        (
            offers[usize::from(index)].send.clone(),
            offers[usize::from(index)].signal.clone(),
        )
    }

    fn rings(&self, driver: &DefaultDriver) -> (Guest, OpenRequest, GpadlRequest) {
        self.rings_for_channel(driver, 0)
    }

    fn rings_for_channel(
        &self,
        driver: &DefaultDriver,
        index: u16,
    ) -> (Guest, OpenRequest, GpadlRequest) {
        let id = GpadlId(u32::from(index) + 1);
        let first_page = u64::from(index) * RING_PAGES;
        let notify = Notify::from_slim_event(Arc::new(SlimEvent::new()));
        let open = OpenRequest {
            open_data: OpenData {
                target_vp: Some(0),
                ring_offset: RING_HALF_PAGES as u32,
                ring_gpadl_id: id,
                event_flag: 0,
                connection_id: 0,
                user_data: UserDefinedData::new_zeroed(),
            },
            interrupt: notify.clone().interrupt(),
            use_confidential_ring: false,
            use_confidential_external_memory: false,
            is_external_memory_pinned: false,
        };
        let request = GpadlRequest {
            id,
            count: 1,
            buf: std::iter::once(RING_BYTES)
                .chain(first_page..first_page + RING_PAGES)
                .collect(),
        };
        let guest_map = GpadlMap::new();
        let pages = std::iter::once(RING_BYTES)
            .chain(first_page + RING_HALF_PAGES..first_page + RING_PAGES)
            .chain(first_page..first_page + RING_HALF_PAGES)
            .collect();
        guest_map.add(id, MultiPagedRangeBuf::from_range_buffer(1, pages).unwrap());
        let (in_ring, out_ring) =
            make_rings(&self.bus.memory, &guest_map.view(), &open.open_data).unwrap();
        let guest = Guest {
            queue: Queue::new(RawAsyncChannel {
                in_ring,
                out_ring,
                signal: Box::new(GuestSignal {
                    host: self.channel_at(index).1,
                    receive: notify.pollable(driver).unwrap(),
                }),
            })
            .unwrap(),
            transaction: TRANSACTION_STRIDE + u64::from(index) * TRANSACTION_STRIDE,
            driver: driver.clone(),
        };
        (guest, open, request)
    }

    async fn open(&self, driver: &DefaultDriver) -> Guest {
        self.handle.start();
        self.open_channel(driver, 0).await
    }

    async fn open_channel(&self, driver: &DefaultDriver, index: u16) -> Guest {
        loop {
            let offered = self.bus.offered.listen();
            if self.bus.offers.lock().len() > usize::from(index) {
                break;
            }
            bounded(driver, offered).await;
        }
        let (guest, open, gpadl) = self.rings_for_channel(driver, index);
        let send = self.channel_at(index).0;
        assert!(send.call(ChannelRequest::Gpadl, gpadl).await.unwrap());
        assert!(send.call(ChannelRequest::Open, open).await.unwrap());
        guest
    }

    async fn finish(self) {
        bounded(&self.bus.driver, self.handle.stop()).await;
        let tasks: Vec<_> = std::mem::take(&mut *self.bus.offers.lock())
            .into_iter()
            .map(|offer| offer.task)
            .collect();
        bounded(&self.bus.driver, self.handle.revoke())
            .await
            .unwrap();
        for task in tasks {
            bounded(&self.bus.driver, task).await;
        }
    }
}

fn controller() -> ScsiController {
    let controller = ScsiController::new();
    controller.attach(ScsiPath::default(), ram_disk()).unwrap();
    controller
}

/// Helper: create a RAM-backed SCSI disk of the standard test size.
/// Return an unattached disk so each controller can choose its own address.
fn ram_disk() -> ScsiControllerDisk {
    let disk = scsidisk::SimpleScsiDisk::new(
        disklayer_ram::ram_disk(DISK_BYTES, false).unwrap(),
        Default::default(),
    );
    ScsiControllerDisk::new(Arc::new(disk))
}

/// Helper: copy a physical guest-memory span into a byte vector.
/// Read every requested byte so assertions can inspect surrounding guards too.
fn read_memory(memory: &GuestMemory, gpa: u64, length: usize) -> Vec<u8> {
    let mut data = vec![0; length];
    memory.read_at(gpa, &mut data).unwrap();
    data
}

// Test: Save and restore an open channel at each negotiation boundary.
// Expected: A fresh device resumes the next guest exchange and reaches ready
//       without restarting negotiation or losing its configured disks.
#[async_test]
async fn snapshots_resume_each_negotiation_phase(driver: DefaultDriver) {
    for stage in NEGOTIATION_STAGES {
        tracing::info!(?stage, "restoring negotiation boundary");
        let memory = GuestMemory::allocate(GUEST_MEMORY_BYTES);
        let original = Fixture::new(&driver, &controller(), memory.clone()).await;
        let mut guest = original.open(&driver).await;
        guest.negotiate_until(stage).await;
        let saved = original.snapshot().await;
        drop(guest);
        original.finish().await;

        let restored = Fixture::new(&driver, &controller(), memory).await;
        let mut guest = restored.prepare_open_restore(&driver);
        restored.handle.restore(saved).await.unwrap();
        restored.handle.start();
        guest.resume_negotiation(stage).await;

        guest
            .assert_status(Operation::RESET_BUS, &[], NtStatus::SUCCESS)
            .await;
        assert_attached_identity(&restored, &mut guest).await;
        drop(guest);
        restored.finish().await;
    }
}

// Test: Restore malformed snapshots with invalid channel counts and versions.
// Expected: Restore rejects each invalid input before opening rings.
#[async_test]
async fn malformed_snapshots_reject_channel_counts_and_versions(driver: DefaultDriver) {
    for case in invalid_snapshot_cases() {
        let fixture = Fixture::empty(&driver).await;
        let name = case.name;
        let expected = case.expected_error();

        let err = fixture
            .handle
            .restore(case.into_saved_state())
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains(expected), "snapshot {name}: {msg}");
        fixture.finish().await;
    }
}

fn inquiry(lun: u8) -> ScsiRequest {
    let cdb = scsi::CdbInquiry {
        operation_code: ScsiOp::INQUIRY.0,
        allocation_length: (INQUIRY_BYTES as u16).into(),
        ..FromZeros::new_zeroed()
    };
    let mut request = ScsiRequest::new_zeroed();
    request.length = storvsp_protocol::SCSI_REQUEST_LEN_V2 as u16;
    request.lun = lun;
    request.cdb_length = size_of::<scsi::CdbInquiry>() as u8;
    request.data_in = storvsp_protocol::SCSI_IOCTL_DATA_IN;
    request.data_transfer_length = INQUIRY_BYTES as u32;
    request.payload[..size_of::<scsi::CdbInquiry>()].copy_from_slice(cdb.as_bytes());
    request
}

// Test: Enumerate absent LUNs using guest INQUIRY commands.
// Expected: The complete reply identifies an absent device; only LUN zero
//       includes the vendor, product and revision fields.
#[async_test]
async fn absent_lun_inquiry_reports_identity(driver: DefaultDriver) {
    let fixture = Fixture::empty(&driver).await;
    let mut guest = fixture.ready_guest(&driver).await;

    for lun in [0, ABSENT_LUN] {
        let (header, response) = guest.scsi(&inquiry(lun), INQUIRY_BYTES).await;

        assert_success(&header, &response, INQUIRY_BYTES);
        assert_eq!(
            fixture.read_data(INQUIRY_BYTES),
            absent_identity(lun),
            "LUN {lun}"
        );
    }
    drop(guest);
    fixture.finish().await;
}

// Test: Send INQUIRY with bad direction, allocation, VPD, page or buffer len.
// Expected: Every malformed request returns INVALID REQUEST and autosense.
#[async_test]
async fn absent_lun_inquiry_rejects_malformed_requests(driver: DefaultDriver) {
    let fixture = Fixture::empty(&driver).await;
    let mut guest = fixture.ready_guest(&driver).await;

    for case in InvalidInquiry::CASES {
        let (request, external_bytes) = case.request();
        let (header, response) = guest.scsi(&request, external_bytes).await;

        assert_ne!(header.status, NtStatus::SUCCESS, "{case:?}");
        assert_eq!(response.srb_status.status(), SrbStatus::INVALID_REQUEST);
        assert!(response.srb_status.autosense_valid());
    }
    drop(guest);
    fixture.finish().await;
}

// Test: Retry unsupported negotiation versions and issue messages out of order.
// Expected: Replies identify version and state errors, and a valid retry can
//       complete negotiation without reopening the channel.
#[async_test]
async fn negotiation_retries_recover_from_version_and_order_errors(driver: DefaultDriver) {
    let fixture = Fixture::empty(&driver).await;
    let mut guest = fixture.open(&driver).await;
    let unsupported = ProtocolVersion {
        major_minor: UNSUPPORTED_VERSION,
        reserved: 0,
    };

    guest.negotiate_step(NegotiationStage::Begin).await;
    guest
        .assert_invalid_state(Operation::QUERY_PROPERTIES)
        .await;
    guest
        .assert_status(
            Operation::QUERY_PROTOCOL_VERSION,
            unsupported.as_bytes(),
            NtStatus::REVISION_MISMATCH,
        )
        .await;
    for stage in [NegotiationStage::Version, NegotiationStage::Properties] {
        guest.negotiate_step(stage).await;
        guest.assert_invalid_state(Operation::RESET_BUS).await;
    }
    guest.negotiate_step(NegotiationStage::End).await;
    for operation in RESET_OPERATIONS {
        guest.assert_status(operation, &[], NtStatus::SUCCESS).await;
    }
    drop(guest);
    fixture.finish().await;
}

// Test: Restore closed channels at each supported initialization stage.
// Expected: Restore accepts valid versions and subchannel counts, and the next
//       guest request is handled at the restored protocol boundary.
#[async_test]
async fn closed_snapshots_restore_legacy_and_subchannel_protocol_states(driver: DefaultDriver) {
    for case in valid_snapshot_cases() {
        tracing::info!(case = case.name, "restoring closed channels");
        let fixture = Fixture::empty(&driver).await;
        let next_stage = case.next_stage;
        fixture
            .handle
            .restore(case.into_saved_state())
            .await
            .unwrap();
        let mut guest = fixture.open(&driver).await;

        guest.resume_negotiation(next_stage).await;

        guest
            .assert_status(Operation::RESET_BUS, &[], NtStatus::SUCCESS)
            .await;
        drop(guest);
        fixture.finish().await;
    }
}

// Test: Read via the performance-test guest helper with batched reads.
// Expected: Each queued transaction completes successfully exactly once,
//       without requiring FIFO completion, a VM or a physical disk.
#[cfg(feature = "ioperf")]
#[async_test]
async fn performance_guest_helper_completes_batched_reads(driver: DefaultDriver) {
    const BATCHED_READS: usize = 8;
    let mut tester = ioperf::PerfTester::new(driver).await;
    tester.read(1).await;
    tester.read(BATCHED_READS).await;
}

// Test: Retry an absent-LUN inquiry after a direction error on one channel.
// Expected: The error returns valid fixed sense without transferring data;
//       the retry reports only its own result and preserves buffer guards.
#[async_test]
async fn inquiry_error_sense_does_not_leak_into_successful_retry(driver: DefaultDriver) {
    let fixture = Fixture::empty(&driver).await;
    let mut guest = fixture.ready_guest(&driver).await;
    let guarded_bytes = INQUIRY_BYTES + GUARD_BYTES;
    fixture.fill_data(guarded_bytes, RETRY_GUARD_BYTE);
    let (invalid, _) = InvalidInquiry::WrongDirection.request();

    let (header, response) = guest.scsi(&invalid, INQUIRY_BYTES).await;

    let sense = scsi::SenseData::new(
        scsi::SenseKey::ILLEGAL_REQUEST,
        AdditionalSenseCode::INVALID_CDB,
        0,
    );
    assert_sense_error(&header, &response, SrbStatus::INVALID_REQUEST, &sense);
    assert_eq!(
        fixture.read_data(guarded_bytes),
        vec![RETRY_GUARD_BYTE; guarded_bytes]
    );

    let (header, response) = guest.scsi(&inquiry(ABSENT_LUN), INQUIRY_BYTES).await;

    assert_success(&header, &response, INQUIRY_BYTES);
    let data = fixture.read_data(guarded_bytes);
    assert_eq!(data[0], ABSENT_DEVICE_TYPE);
    assert_eq!(&data[INQUIRY_BYTES..], &[RETRY_GUARD_BYTE; GUARD_BYTES]);
    drop(guest);
    fixture.finish().await;
}

fn successful_completion(transferred: u32) -> ScsiRequest {
    ScsiRequest {
        length: storvsp_protocol::SCSI_REQUEST_LEN_V2 as u16,
        srb_status: SrbStatusAndFlags::new().with_status(SrbStatus::SUCCESS),
        scsi_status: ScsiStatus::GOOD,
        cdb_length: size_of::<scsi::Cdb16>() as u8,
        sense_info_ex_length: SENSE_BYTES as u8,
        data_transfer_length: transferred,
        ..FromZeros::new_zeroed()
    }
}

fn block_request(path: ScsiPath, direction: IoDirection) -> ScsiRequest {
    let write = matches!(direction, IoDirection::Write);
    let cdb = scsi::Cdb10 {
        operation_code: if write { ScsiOp::WRITE } else { ScsiOp::READ },
        logical_block: TEST_BLOCK.into(),
        transfer_blocks: 1.into(),
        ..FromZeros::new_zeroed()
    };
    let mut request = ScsiRequest {
        length: storvsp_protocol::SCSI_REQUEST_LEN_V2 as u16,
        path_id: path.path,
        target_id: path.target,
        lun: path.lun,
        cdb_length: size_of::<scsi::Cdb10>() as u8,
        data_in: u8::from(!write),
        data_transfer_length: BLOCK_BYTES as u32,
        srb_flags: if write {
            scsi::srb::SRB_FLAGS_DATA_OUT
        } else {
            scsi::srb::SRB_FLAGS_DATA_IN
        },
        ..FromZeros::new_zeroed()
    };
    request.payload[..size_of::<scsi::Cdb10>()].copy_from_slice(cdb.as_bytes());
    request
}

async fn assert_report_luns(fixture: &Fixture, guest: &mut Guest, path: ScsiPath, luns: &[u8]) {
    const ALLOCATION_BYTES: usize = 64;
    const LUN_ENTRY_BYTES: usize = 8;
    const LIST_HEADER_BYTES: usize = 8;
    let cdb = scsi::ReportLuns {
        operation_code: ScsiOp::REPORT_LUNS,
        allocation_length: (ALLOCATION_BYTES as u32).into(),
        ..FromZeros::new_zeroed()
    };
    let mut request = block_request(path, IoDirection::Read);
    request.payload = [0; SENSE_BYTES];
    request.cdb_length = size_of::<scsi::ReportLuns>() as u8;
    request.payload[..size_of::<scsi::ReportLuns>()].copy_from_slice(cdb.as_bytes());
    request.data_transfer_length = ALLOCATION_BYTES as u32;
    fixture.fill_data(ALLOCATION_BYTES, GUARD_BYTE);
    let (header, response) = guest.scsi(&request, ALLOCATION_BYTES).await;
    let list_bytes = luns.len() * LUN_ENTRY_BYTES;
    let transferred = LIST_HEADER_BYTES + list_bytes;
    assert_success(&header, &response, transferred);
    let mut expected = vec![0; transferred];
    expected[..size_of::<u32>()].copy_from_slice(&(list_bytes as u32).to_be_bytes());
    for (entry, &lun) in expected[LIST_HEADER_BYTES..]
        .chunks_exact_mut(LUN_ENTRY_BYTES)
        .zip(luns)
    {
        entry[..size_of::<u16>()].copy_from_slice(&u16::from(lun).to_be_bytes());
    }
    expected.resize(ALLOCATION_BYTES, GUARD_BYTE);
    assert_eq!(
        fixture.read_data(ALLOCATION_BYTES),
        expected,
        "path {path:?}"
    );
}

// Test: Negotiate supported versions, falling back from 0x0602 to 0x0600, and
//       send a version-sized SCSI request without reopening the channel.
// Expected: Rejection permits fallback; capabilities, padding and complete
//       SCSI replies match the selected wire format, including legacy sizes.
#[async_test]
async fn negotiated_versions_preserve_capabilities_and_completion_framing(driver: DefaultDriver) {
    for case in VERSION_CASES {
        let fixture = Fixture::disk(&driver).await;
        let mut guest = fixture.open(&driver).await;
        guest.negotiate_step(NegotiationStage::Begin).await;

        if case.version == storvsp_protocol::VERSION_BLUE {
            assert_newer_version_rejected(&mut guest).await;
        }
        assert_version_reply(&mut guest, case.version, case.wire_bytes, NtStatus::SUCCESS).await;
        assert_properties_reply(&mut guest, &case).await;
        guest.negotiate_step(NegotiationStage::End).await;
        let request = tagged_read();
        let transaction = guest
            .submit_scsi_bytes(&request.as_bytes()[..case.wire_bytes], BLOCK_BYTES)
            .await;
        let (header, payload) = guest.completion(transaction).await;

        case.assert_scsi_reply(&header, &payload);
        assert_eq!(
            fixture.read_data(BLOCK_BYTES),
            vec![0; BLOCK_BYTES],
            "version {:#06x}",
            case.version
        );
        drop(guest);
        fixture.finish().await;
    }
}

// Test: Write and read a page-crossing transfer and the advertised maximum
//       transfer using nonzero offsets and noncontiguous guest PFNs.
// Expected: Both directions transfer every byte correctly without touching
//       page prefixes, suffixes or intervening physical-page guards.
#[async_test]
async fn scatter_gather_disk_io_preserves_physical_guards(driver: DefaultDriver) {
    const PAGE_CROSSING_BYTES: usize = 1024;
    let fixture = Fixture::new(
        &driver,
        &controller(),
        GuestMemory::allocate(DISK_BYTES as usize),
    )
    .await;
    let mut guest = fixture.ready_guest(&driver).await;

    for length in [PAGE_CROSSING_BYTES, MAX_TRANSFER_BYTES] {
        let buffer = ScatterBuffer::new(length);
        let range = buffer.range();
        for direction in [IoDirection::Write, IoDirection::Read] {
            buffer.prime(&fixture.bus.memory, direction);
            let request = buffer.request(direction);
            let transaction = guest.submit_scsi_ranges(request.as_bytes(), &[range]).await;
            let (header, payload) = guest.completion(transaction).await;

            assert_payload_success(&header, &payload, length);
            buffer.assert_preserved(&fixture.bus.memory, direction);
        }
    }
    drop(guest);
    fixture.finish().await;
}

// Test: Enumerate sparse LUNs, reject a duplicate and remove one disk.
// Expected: Full sorted LUN lists exclude other paths and targets; rejected
//       replacement and removal leave each peer's stored block intact.
#[async_test]
async fn sparse_luns_and_disk_removal_preserve_addressed_peers(driver: DefaultDriver) {
    let controller = sparse_controller();
    let fixture = Fixture::with_controller(&driver, &controller).await;
    let mut guest = fixture.ready_guest(&driver).await;
    seed_peer_blocks(&fixture, &mut guest).await;

    assert!(matches!(
        controller.attach(HIGH_LUN_PATH, ram_disk()),
        Err(ScsiPathInUse(HIGH_LUN_PATH))
    ));
    for case in SPARSE_LUN_LISTS {
        assert_report_luns(&fixture, &mut guest, case.path, case.luns).await;
    }
    controller.remove(REMOVED_LUN_PATH).unwrap();
    guest.assert_enumeration().await;

    assert!(matches!(
        controller.remove(REMOVED_LUN_PATH),
        Err(ScsiPathNotInUse(REMOVED_LUN_PATH))
    ));
    assert_report_luns(&fixture, &mut guest, HIGH_LUN_PATH, &[HIGH_LUN_PATH.lun]).await;
    assert_removed_lun(&mut guest, REMOVED_LUN_PATH).await;
    assert_peer_blocks(&fixture, &mut guest).await;
    drop(guest);
    fixture.finish().await;
}

/// Helper: verify a complete successful SCSI response.
/// Check NTSTATUS, SCSI/SRB statuses and the entire version-two payload.
fn assert_success(header: &storvsp_protocol::Packet, response: &ScsiRequest, transferred: usize) {
    assert_eq!(header.status, NtStatus::SUCCESS);
    assert_eq!(response.scsi_status, ScsiStatus::GOOD);
    assert_eq!(response.srb_status.status(), SrbStatus::SUCCESS);
    assert_eq!(
        response.as_bytes(),
        successful_completion(transferred as u32).as_bytes()
    );
}

/// Helper: verify an undecoded successful SCSI completion.
/// Compare the entire payload with the expected reply for the transfer length.
fn assert_payload_success(header: &storvsp_protocol::Packet, payload: &[u8], transferred: usize) {
    assert_eq!(header.status, NtStatus::SUCCESS);
    assert_eq!(
        payload,
        successful_completion(transferred as u32).as_bytes()
    );
}

/// Helper: verify a check-condition completion with the expected fixed sense.
/// Check NTSTATUS, declared sense length and the full padded response.
fn assert_sense_error(
    header: &storvsp_protocol::Packet,
    response: &ScsiRequest,
    status: SrbStatus,
    sense: &scsi::SenseData,
) {
    assert_eq!(header.status, NtStatus::IO_DEVICE_ERROR);
    assert_eq!(response.sense_info_ex_length, SENSE_BYTES as u8);
    let mut expected = successful_completion(0);
    expected.scsi_status = ScsiStatus::CHECK_CONDITION;
    expected.srb_status = SrbStatusAndFlags::new()
        .with_status(status)
        .with_autosense_valid(true);
    expected.payload[..size_of::<scsi::SenseData>()].copy_from_slice(sense.as_bytes());
    assert_eq!(response.as_bytes(), expected.as_bytes());
}

/// Helper: send INQUIRY to the disk at the default SCSI address.
/// Verify successful completion, direct-access type and vendor identity.
async fn assert_attached_identity(fixture: &Fixture, guest: &mut Guest) {
    const DEVICE_TYPE_MASK: u8 = 0x1f;
    let (header, response) = guest.scsi(&inquiry(0), INQUIRY_BYTES).await;
    assert_success(&header, &response, INQUIRY_BYTES);
    let data = fixture.read_data(size_of::<scsi::InquiryData>());
    let (identity, _) = scsi::InquiryData::read_from_prefix(&data).unwrap();
    assert_eq!(
        identity.header.device_type & DEVICE_TYPE_MASK,
        scsi::DIRECT_ACCESS_DEVICE
    );
    assert_eq!(&identity.vendor_id, b"Msft    ");
}

/// Helper: build the expected INQUIRY bytes for an absent LUN.
/// Return the guest's allocation, with vendor fields present only for LUN zero.
fn absent_identity(lun: u8) -> Vec<u8> {
    const SPC3_VERSION: u8 = 5;
    const RESPONSE_DATA_FORMAT: u8 = 2;
    let mut identity = scsi::InquiryData::new_zeroed();
    identity.header.device_type = ABSENT_DEVICE_TYPE;
    identity.header.versions = SPC3_VERSION;
    identity.header.flags3 =
        scsi::InquiryDataFlag3::new().with_response_data_format(RESPONSE_DATA_FORMAT);
    identity.header.additional_length =
        (size_of::<scsi::InquiryData>() - size_of::<scsi::InquiryDataHeader>()) as u8;
    if lun == 0 {
        identity.vendor_id = *b"Msft    ";
        identity.product_id = *b"Virtual Disk    ";
        identity.product_revision_level = *b"1.0 ";
    }
    // Allocation truncates the identity; its advertised length stays intact.
    identity.as_bytes()[..INQUIRY_BYTES].to_vec()
}

#[derive(Clone, Copy, Debug)]
enum InvalidInquiry {
    WrongDirection,
    ShortAllocation,
    UnsupportedVpd,
    UnsupportedPage,
    ShortBuffer,
}

impl InvalidInquiry {
    const CASES: [Self; 5] = [
        Self::WrongDirection,
        Self::ShortAllocation,
        Self::UnsupportedVpd,
        Self::UnsupportedPage,
        Self::ShortBuffer,
    ];

    /// Helper: build an INQUIRY request containing this case's specific defect.
    /// Change only the selected direction, CDB field or external-buffer length.
    fn request(self) -> (ScsiRequest, usize) {
        const SHORT_BUFFER_BYTES: usize = 8;
        let mut request = inquiry(ABSENT_LUN);
        let (mut cdb, _) = scsi::CdbInquiry::read_from_prefix(&request.payload).unwrap();
        let mut external_bytes = INQUIRY_BYTES;
        match self {
            Self::WrongDirection => request.data_in = storvsp_protocol::SCSI_IOCTL_DATA_OUT,
            Self::ShortAllocation => cdb.allocation_length = 1.into(),
            Self::UnsupportedVpd => cdb.flags = cdb.flags.with_vpd(true),
            Self::UnsupportedPage => cdb.page_code = 1,
            Self::ShortBuffer => external_bytes = SHORT_BUFFER_BYTES,
        }
        request.data_transfer_length = external_bytes as u32;
        request.payload[..size_of::<scsi::CdbInquiry>()].copy_from_slice(cdb.as_bytes());
        (request, external_bytes)
    }
}

struct SnapshotCase {
    name: &'static str,
    protocol_state: state::ProtocolState,
    channel_count: usize,
    next_stage: NegotiationStage,
}

impl SnapshotCase {
    fn expected_error(&self) -> &'static str {
        if self.name.contains("version") && !self.name.contains("subchannel") {
            "invalid protocol version"
        } else {
            "wrong number of channel states"
        }
    }

    /// Helper: encode this named protocol/channel case as a saved-state blob.
    /// Use closed channels and no drives to isolate protocol-state validation.
    fn into_saved_state(self) -> SavedStateBlob {
        SavedStateBlob::new(state::SavedState {
            protocol_state: self.protocol_state,
            channels: vec![state::ChannelSavedState { channel: None }; self.channel_count],
            drives: Vec::new(),
        })
    }
}

/// Helper: list malformed channel-count and protocol-version snapshots.
/// Name each rejected case so failures identify the offending restore input.
fn invalid_snapshot_cases() -> [SnapshotCase; 5] {
    use state::{InitState, ProtocolState};
    [
        SnapshotCase {
            name: "missing primary channel",
            protocol_state: ProtocolState::Init(InitState::Begin),
            channel_count: 0,
            next_stage: NegotiationStage::Begin,
        },
        SnapshotCase {
            name: "too many channels",
            protocol_state: ProtocolState::Init(InitState::Begin),
            channel_count: usize::from(MAX_SUBCHANNELS) + 2,
            next_stage: NegotiationStage::Begin,
        },
        SnapshotCase {
            name: "subchannel before version negotiation",
            protocol_state: ProtocolState::Init(InitState::QueryVersion),
            channel_count: 2,
            next_stage: NegotiationStage::Version,
        },
        SnapshotCase {
            name: "unsupported ready version",
            protocol_state: ProtocolState::Ready {
                version: UNSUPPORTED_VERSION,
            },
            channel_count: 1,
            next_stage: NegotiationStage::Ready,
        },
        SnapshotCase {
            name: "unsupported initialization version",
            protocol_state: ProtocolState::Init(InitState::QueryProperties {
                version: UNSUPPORTED_VERSION,
            }),
            channel_count: 1,
            next_stage: NegotiationStage::Properties,
        },
    ]
}

/// Helper: list valid closed-channel snapshots across negotiation stages.
/// Cover legacy versions and subchannels with their next protocol step.
fn valid_snapshot_cases() -> [SnapshotCase; 6] {
    use state::{InitState, ProtocolState};
    [
        SnapshotCase {
            name: "before begin",
            protocol_state: ProtocolState::Init(InitState::Begin),
            channel_count: 1,
            next_stage: NegotiationStage::Begin,
        },
        SnapshotCase {
            name: "before version",
            protocol_state: ProtocolState::Init(InitState::QueryVersion),
            channel_count: 1,
            next_stage: NegotiationStage::Version,
        },
        SnapshotCase {
            name: "legacy properties",
            protocol_state: ProtocolState::Init(InitState::QueryProperties {
                version: storvsp_protocol::VERSION_WIN6,
            }),
            channel_count: 1,
            next_stage: NegotiationStage::Properties,
        },
        SnapshotCase {
            name: "legacy end initialization",
            protocol_state: ProtocolState::Init(InitState::EndInitialization {
                version: storvsp_protocol::VERSION_WIN7,
                can_create_subchannels: false,
            }),
            channel_count: 1,
            next_stage: NegotiationStage::End,
        },
        SnapshotCase {
            name: "end initialization with subchannels",
            protocol_state: ProtocolState::Init(InitState::EndInitialization {
                version: storvsp_protocol::VERSION_WIN8,
                can_create_subchannels: false,
            }),
            channel_count: usize::from(MAX_SUBCHANNELS) + 1,
            next_stage: NegotiationStage::End,
        },
        SnapshotCase {
            name: "ready with subchannels",
            protocol_state: ProtocolState::Ready {
                version: storvsp_protocol::VERSION_BLUE,
            },
            channel_count: usize::from(MAX_SUBCHANNELS) + 1,
            next_stage: NegotiationStage::Ready,
        },
    ]
}

struct VersionCase {
    version: u16,
    wire_bytes: usize,
    max_subchannels: u16,
    flags: u32,
}

impl VersionCase {
    /// Helper: check a successful completion using this case's wire length.
    /// Verify every returned byte and log the negotiated version on failure.
    fn assert_scsi_reply(&self, header: &storvsp_protocol::Packet, payload: &[u8]) {
        assert_eq!(
            header.status,
            NtStatus::SUCCESS,
            "version {:#06x}",
            self.version
        );
        let expected = successful_completion(BLOCK_BYTES as u32);
        assert_eq!(
            payload,
            &expected.as_bytes()[..self.wire_bytes],
            "version {:#06x}",
            self.version
        );
    }
}

/// Helper: send a padded request for the unsupported newer protocol version.
/// Require a full version-two `REVISION_MISMATCH` reply before fallback.
async fn assert_newer_version_rejected(guest: &mut Guest) {
    assert_version_reply(
        guest,
        storvsp_protocol::VERSION_THRESHOLD,
        storvsp_protocol::SCSI_REQUEST_LEN_V2,
        NtStatus::REVISION_MISMATCH,
    )
    .await;
}

const VERSION_CASES: [VersionCase; 4] = [
    VersionCase {
        version: storvsp_protocol::VERSION_WIN6,
        wire_bytes: storvsp_protocol::SCSI_REQUEST_LEN_V1,
        max_subchannels: 0,
        flags: 0,
    },
    VersionCase {
        version: storvsp_protocol::VERSION_WIN7,
        wire_bytes: storvsp_protocol::SCSI_REQUEST_LEN_V1,
        max_subchannels: 0,
        flags: 0,
    },
    VersionCase {
        version: storvsp_protocol::VERSION_WIN8,
        wire_bytes: storvsp_protocol::SCSI_REQUEST_LEN_V2,
        max_subchannels: MAX_SUBCHANNELS,
        flags: storvsp_protocol::STORAGE_CHANNEL_SUPPORTS_MULTI_CHANNEL,
    },
    VersionCase {
        version: storvsp_protocol::VERSION_BLUE,
        wire_bytes: storvsp_protocol::SCSI_REQUEST_LEN_V2,
        max_subchannels: MAX_SUBCHANNELS,
        flags: storvsp_protocol::STORAGE_CHANNEL_SUPPORTS_MULTI_CHANNEL,
    },
];

/// Helper: query one protocol version using a padded, version-sized request.
/// Check the expected status, version echo and zero-filled reply padding.
async fn assert_version_reply(
    guest: &mut Guest,
    version: u16,
    wire_bytes: usize,
    status: NtStatus,
) {
    let version = ProtocolVersion {
        major_minor: version,
        reserved: 0,
    };
    let mut request = vec![GUARD_BYTE; wire_bytes];
    version.write_to_prefix(&mut request).unwrap();
    let (header, payload) = guest
        .exchange(Operation::QUERY_PROTOCOL_VERSION, &request)
        .await;
    assert_eq!(
        header.status, status,
        "version {:#06x}",
        version.major_minor
    );
    let mut expected = vec![0; wire_bytes];
    version.write_to_prefix(&mut expected).unwrap();
    assert_eq!(payload, expected, "version {:#06x}", version.major_minor);
}

/// Helper: query channel capabilities for the selected protocol version.
/// Check channel limits, feature flags, transfer limits and reply padding.
async fn assert_properties_reply(guest: &mut Guest, case: &VersionCase) {
    let (header, payload) = guest
        .exchange(
            Operation::QUERY_PROPERTIES,
            &vec![GUARD_BYTE; case.wire_bytes],
        )
        .await;
    assert_eq!(
        header.status,
        NtStatus::SUCCESS,
        "version {:#06x}",
        case.version
    );
    let properties = storvsp_protocol::ChannelProperties {
        maximum_sub_channel_count: case.max_subchannels,
        flags: case.flags,
        max_transfer_bytes: MAX_TRANSFER_BYTES as u32,
        ..FromZeros::new_zeroed()
    };
    let mut expected = vec![0; case.wire_bytes];
    properties.write_to_prefix(&mut expected).unwrap();
    assert_eq!(payload, expected, "version {:#06x}", case.version);
}

/// Helper: create a block read with nonzero guest queue metadata.
/// Exercise reply framing without confusing request and completion fields.
fn tagged_read() -> ScsiRequest {
    const QUEUE_TAG: u8 = 0xa5;
    const QUEUE_SORT_KEY: u32 = 0x12345678;
    let mut request = block_request(ScsiPath::default(), IoDirection::Read);
    request.queue_tag = QUEUE_TAG;
    request.queue_sort_key = QUEUE_SORT_KEY;
    request
}

struct ScatterBuffer {
    gpns: Vec<u64>,
    data: Vec<u8>,
    guards: Vec<u8>,
    expected: Vec<u8>,
}

impl ScatterBuffer {
    const OFFSET: usize = PAGE_SIZE - BLOCK_BYTES;
    const FIRST_PAGE: u64 = 16;
    const PAGE_STRIDE: u64 = 2;

    /// Helper: lay out patterned data across noncontiguous physical pages.
    /// Build an expected arena with prefix, suffix and intervening guards.
    fn new(length: usize) -> Self {
        const PATTERN_MULTIPLIER: usize = 17;
        const PATTERN_MODULUS: usize = 251;
        let gpns: Vec<_> = (0..(Self::OFFSET + length).div_ceil(PAGE_SIZE))
            .map(|index| Self::FIRST_PAGE + Self::PAGE_STRIDE * index as u64)
            .collect();
        let data: Vec<_> = (0..length)
            .map(|index| ((index * PATTERN_MULTIPLIER + index / PAGE_SIZE) % PATTERN_MODULUS) as u8)
            .collect();
        let arena_pages =
            usize::try_from(gpns.last().unwrap() + Self::PAGE_STRIDE - gpns[0]).unwrap();
        let guards = vec![GUARD_BYTE; arena_pages * PAGE_SIZE];
        let mut expected = guards.clone();
        let mut consumed = 0;
        for (index, &gpn) in gpns.iter().enumerate() {
            let start = if index == 0 { Self::OFFSET } else { 0 };
            let count = (PAGE_SIZE - start).min(length - consumed);
            let physical_offset = usize::try_from(gpn - gpns[0]).unwrap() * PAGE_SIZE + start;
            expected[physical_offset..physical_offset + count]
                .copy_from_slice(&data[consumed..consumed + count]);
            consumed += count;
        }
        assert_eq!(consumed, length);
        Self {
            gpns,
            data,
            guards,
            expected,
        }
    }

    /// Helper: describe the scattered guest data span as a paged range.
    /// Retain its nonzero start offset and separated physical pages.
    fn range(&self) -> PagedRange<'_> {
        PagedRange::new(Self::OFFSET, self.data.len(), &self.gpns).unwrap()
    }

    /// Helper: reset the physical arena to its known guard pattern.
    /// For writes, copy source data into the scattered range before I/O.
    fn prime(&self, memory: &GuestMemory, direction: IoDirection) {
        memory
            .write_at(Self::FIRST_PAGE * PAGE_SIZE as u64, &self.guards)
            .unwrap();
        if matches!(direction, IoDirection::Write) {
            RequestBuffers::new(memory, self.range(), true)
                .writer()
                .write(&self.data)
                .unwrap();
        }
    }

    /// Helper: build a block request for this buffer and I/O direction.
    /// Match transfer length and block count to the full scattered span.
    fn request(&self, direction: IoDirection) -> ScsiRequest {
        let mut request = block_request(ScsiPath::default(), direction);
        let (mut cdb, _) = scsi::Cdb10::read_from_prefix(&request.payload).unwrap();
        cdb.transfer_blocks = u16::try_from(self.data.len() / BLOCK_BYTES).unwrap().into();
        request.payload[..size_of::<scsi::Cdb10>()].copy_from_slice(cdb.as_bytes());
        request.data_transfer_length = u32::try_from(self.data.len()).unwrap();
        request
    }

    /// Helper: compare the entire physical arena with its expected contents.
    /// Detect data or guard corruption and log direction and byte count.
    fn assert_preserved(&self, memory: &GuestMemory, direction: IoDirection) {
        let actual = read_memory(
            memory,
            Self::FIRST_PAGE * PAGE_SIZE as u64,
            self.expected.len(),
        );
        assert_eq!(
            actual,
            self.expected,
            "{direction:?}, {} bytes",
            self.data.len()
        );
    }
}

const HIGH_LUN_PATH: ScsiPath = ScsiPath {
    path: 0,
    target: 0,
    lun: 9,
};
const REMOVED_LUN_PATH: ScsiPath = ScsiPath {
    path: 0,
    target: 0,
    lun: 2,
};
const OTHER_TARGET_PATH: ScsiPath = ScsiPath {
    path: 0,
    target: 1,
    lun: 5,
};
const OTHER_PATH: ScsiPath = ScsiPath {
    path: 1,
    target: 0,
    lun: 7,
};
const SPARSE_PATHS: [ScsiPath; 4] = [
    HIGH_LUN_PATH,
    REMOVED_LUN_PATH,
    OTHER_TARGET_PATH,
    OTHER_PATH,
];

struct LunListCase {
    path: ScsiPath,
    luns: &'static [u8],
}

const SPARSE_LUN_LISTS: [LunListCase; 3] = [
    LunListCase {
        path: HIGH_LUN_PATH,
        luns: &[REMOVED_LUN_PATH.lun, HIGH_LUN_PATH.lun],
    },
    LunListCase {
        path: OTHER_TARGET_PATH,
        luns: &[OTHER_TARGET_PATH.lun],
    },
    LunListCase {
        path: OTHER_PATH,
        luns: &[OTHER_PATH.lun],
    },
];

/// Helper: attach disks at sparse LUNs on distinct paths and targets.
/// Keep disks independent so enumeration and removal can test peer isolation.
fn sparse_controller() -> ScsiController {
    let controller = ScsiController::new();
    for path in SPARSE_PATHS {
        controller.attach(path, ram_disk()).unwrap();
    }
    controller
}

/// Helper: choose a distinct data byte for each peer disk.
/// Expose cross-disk reads or accidental replacement in buffer comparisons.
fn peer_marker(index: usize) -> u8 {
    const FIRST_PEER_MARKER: u8 = 0x31;
    FIRST_PEER_MARKER + u8::try_from(index).unwrap()
}

/// Helper: write each peer disk's identifying pattern to its test block.
/// Require successful writes before checking later removal and peer isolation.
async fn seed_peer_blocks(fixture: &Fixture, guest: &mut Guest) {
    for (index, path) in SPARSE_PATHS.into_iter().enumerate() {
        fixture.fill_data(BLOCK_BYTES, peer_marker(index));
        let request = block_request(path, IoDirection::Write);
        let (header, response) = guest.scsi(&request, BLOCK_BYTES).await;
        assert_success(&header, &response, BLOCK_BYTES);
    }
}

/// Helper: read from an address whose disk has been removed.
/// Require `INVALID_LUN` with no transfer, autosense or leftover sense bytes.
async fn assert_removed_lun(guest: &mut Guest, path: ScsiPath) {
    let (header, response) = guest
        .scsi(&block_request(path, IoDirection::Read), BLOCK_BYTES)
        .await;
    assert_eq!(header.status, NtStatus::DEVICE_DOES_NOT_EXIST);
    assert_eq!(response.srb_status.status(), SrbStatus::INVALID_LUN);
    assert_eq!(response.scsi_status, ScsiStatus::CHECK_CONDITION);
    assert_eq!(response.data_transfer_length, 0);
    assert!(!response.srb_status.autosense_valid());
    assert_eq!(response.payload, [0; SENSE_BYTES]);
}

/// Helper: read every surviving peer after disk removal.
/// Check its distinct stored data and keep trailing memory guards intact.
async fn assert_peer_blocks(fixture: &Fixture, guest: &mut Guest) {
    for (index, path) in SPARSE_PATHS.into_iter().enumerate() {
        if path == REMOVED_LUN_PATH {
            continue;
        }
        fixture.fill_data(BLOCK_BYTES + GUARD_BYTES, GUARD_BYTE);
        let request = block_request(path, IoDirection::Read);
        let (header, response) = guest.scsi(&request, BLOCK_BYTES).await;
        assert_success(&header, &response, BLOCK_BYTES);
        let mut expected = vec![peer_marker(index); BLOCK_BYTES];
        expected.extend_from_slice(&[GUARD_BYTE; GUARD_BYTES]);
        assert_eq!(fixture.read_data(expected.len()), expected, "peer {index}");
    }
}
