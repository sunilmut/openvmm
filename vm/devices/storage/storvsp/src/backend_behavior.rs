// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Backend SCSI status, sense, multichannel, and snapshot behavior tests.

use super::*;
use scsi_core::ScsiSaveRestore;
use scsi_core::save_restore::ScsiDiskSavedState;
use scsi_core::save_restore::ScsiSavedState;
use stackfuture::StackFuture;
use std::collections::VecDeque;
use test_with_tracing::test;

const BACKEND_SECTORS: u64 = DISK_BYTES / BLOCK_BYTES as u64;
const MULTICHANNEL_MEMORY_BYTES: usize = 128 * 1024;
const IO_PAGE: u64 = 16;
const IO_PAGE_STRIDE: u64 = 2;
const IO_OFFSET: usize = 64;
const BURST_REQUESTS: usize = 3;
const RELEASE_ORDER: [usize; BURST_REQUESTS] = [2, 0, 1];
const STATUS_SELECTOR_BYTE: usize = 1;

#[derive(Default)]
struct Gate {
    entered: event_listener::Event,
    release: event_listener::Event,
}

impl Gate {
    /// Helper: release every backend request waiting on this gate.
    /// Wake all listeners so teardown or restored I/O can progress.
    fn release_all(&self) {
        self.release.notify(usize::MAX);
    }
}

#[derive(Inspect)]
struct Backend {
    #[inspect(skip)]
    gate: Option<Arc<Gate>>,
    save_supported: bool,
}

impl AsyncScsiDisk for Backend {
    fn execute_scsi<'a>(
        &'a self,
        _: &'a RequestBuffers<'a>,
        request: &'a Request,
    ) -> StackFuture<'a, ScsiResult, { scsi_core::ASYNC_SCSI_DISK_STACK_SIZE }> {
        StackFuture::from(async move {
            if let Some(gate) = &self.gate {
                let release = gate.release.listen();
                gate.entered.notify(1);
                release.await;
            }
            ScsiResult {
                scsi_status: ScsiStatus::GOOD,
                srb_status: SrbStatus(request.cdb[STATUS_SELECTOR_BYTE]),
                tx: 0,
                sense_data: None,
            }
        })
    }
}

impl ScsiSaveRestore for Backend {
    fn save(&self) -> Result<Option<ScsiSavedState>, SaveError> {
        Ok(self
            .save_supported
            .then_some(ScsiSavedState::ScsiDisk(ScsiDiskSavedState {
                sector_count: BACKEND_SECTORS,
                sense_data: None,
            })))
    }

    fn restore(&self, _: &ScsiSavedState) -> Result<(), RestoreError> {
        Ok(())
    }
}

struct Reply {
    result: ScsiResult,
    data: Vec<u8>,
    gate: Option<Arc<Gate>>,
}

impl Reply {
    /// Helper: build a successful scripted backend reply with these bytes.
    /// Match the transfer length to the data and leave sense and gating absent.
    fn success(data: Vec<u8>) -> Self {
        Self {
            result: ScsiResult {
                scsi_status: ScsiStatus::GOOD,
                srb_status: SrbStatus::SUCCESS,
                tx: data.len(),
                sense_data: None,
            },
            data,
            gate: None,
        }
    }

    /// Helper: prepare a check-condition result carrying fixed-format sense.
    /// Transfer no data so the following request can test clean retry behavior.
    fn check_condition(sense: scsi::SenseData) -> Self {
        Self {
            result: ScsiResult {
                scsi_status: ScsiStatus::CHECK_CONDITION,
                srb_status: SrbStatus::ERROR,
                tx: 0,
                sense_data: Some(sense),
            },
            ..Self::success(Vec::new())
        }
    }

    /// Helper: prepare a DATA OVERRUN result carrying the partial data.
    /// Preserve its exact length for residual-byte and buffer-guard assertions.
    fn overrun(data: Vec<u8>) -> Self {
        let mut reply = Self::success(data);
        reply.result.srb_status = SrbStatus::DATA_OVERRUN;
        reply
    }
}

#[derive(Inspect)]
struct ScriptedBackend {
    #[inspect(skip)]
    replies: Mutex<VecDeque<Reply>>,
    #[inspect(skip)]
    requests: Mutex<Vec<Request>>,
}

impl ScriptedBackend {
    fn new(replies: Vec<Reply>) -> Self {
        Self {
            replies: Mutex::new(replies.into()),
            requests: Default::default(),
        }
    }

    /// Helper: compare captured commands and SRB flags with the guest request.
    /// Check the request count and that no scripted replies remain unused.
    fn assert_requests(&self, expected: &ScsiRequest, count: usize) {
        let requests = self.requests.lock();
        assert_eq!(requests.len(), count);
        for request in requests.iter() {
            assert_eq!(
                request.cdb.as_slice(),
                &expected.payload[..size_of::<scsi::Cdb16>()]
            );
            assert_eq!(request.srb_flags, expected.srb_flags);
        }
        assert!(
            self.replies.lock().is_empty(),
            "backend replies were not consumed"
        );
    }
}

impl AsyncScsiDisk for ScriptedBackend {
    fn execute_scsi<'a>(
        &'a self,
        buffers: &'a RequestBuffers<'a>,
        request: &'a Request,
    ) -> StackFuture<'a, ScsiResult, { scsi_core::ASYNC_SCSI_DISK_STACK_SIZE }> {
        StackFuture::from(async move {
            self.requests.lock().push(Request {
                cdb: request.cdb,
                srb_flags: request.srb_flags,
            });
            let reply = self
                .replies
                .lock()
                .pop_front()
                .expect("unexpected SCSI request");
            if let Some(gate) = &reply.gate {
                let release = gate.release.listen();
                gate.entered.notify(1);
                release.await;
            }
            assert_eq!(reply.data.len(), reply.result.tx);
            buffers.writer().write(&reply.data).unwrap();
            reply.result
        })
    }
}

impl ScsiSaveRestore for ScriptedBackend {
    fn save(&self) -> Result<Option<ScsiSavedState>, SaveError> {
        Err(SaveError::NotSupported)
    }

    fn restore(&self, _: &ScsiSavedState) -> Result<(), RestoreError> {
        Err(RestoreError::SavedStateNotSupported)
    }
}

fn backend_controller(backend: Arc<dyn AsyncScsiDisk>) -> ScsiController {
    let controller = ScsiController::new();
    controller
        .attach(ScsiPath::default(), ScsiControllerDisk::new(backend))
        .unwrap();
    controller
}

/// Helper: attach a backend at the default SCSI address in a real-ring fixture.
/// Use standard guest memory for completion and snapshot tests.
async fn backend_fixture(driver: &DefaultDriver, backend: Arc<dyn AsyncScsiDisk>) -> Fixture {
    Fixture::with_controller(driver, &backend_controller(backend)).await
}

/// Helper: build a fixture large enough for the external I/O test pages.
/// Use the shared multi-channel memory size for guarded, offset buffer tests.
async fn io_fixture(driver: &DefaultDriver, controller: &ScsiController) -> Fixture {
    Fixture::new(
        driver,
        controller,
        GuestMemory::allocate(MULTICHANNEL_MEMORY_BYTES),
    )
    .await
}

// Test: Retry TEST UNIT READY after a backend check condition with fixed sense.
// Expected: The declared sense bytes reach the guest, then the same channel
//       returns a clean success and forwards both commands unchanged.
#[async_test]
async fn test_unit_ready_sense_is_consumable_and_retry_is_clean(driver: DefaultDriver) {
    let sense = scsi::SenseData::new(
        scsi::SenseKey::NOT_READY,
        AdditionalSenseCode::NO_MEDIA_IN_DEVICE,
        0,
    );
    let backend = Arc::new(ScriptedBackend::new(vec![
        Reply::check_condition(sense),
        Reply::success(Vec::new()),
    ]));
    let fixture = backend_fixture(&driver, backend.clone()).await;
    let mut guest = fixture.ready_guest(&driver).await;
    let tur = unit_ready_request();

    let (header, response) = guest.scsi(&tur, 0).await;

    assert_sense_error(&header, &response, SrbStatus::ERROR, &sense);

    let (header, response) = guest.scsi(&tur, 0).await;

    assert_success(&header, &response, 0);
    backend.assert_requests(&tur, 2);
    drop(guest);
    fixture.finish().await;
}

// Test: Return a nonzero partial DATA OVERRUN for a guarded guest read buffer.
// Expected: The exact partial length and residual reach the guest; transferred
//       data is correct and the rest of the physical page remains untouched.
#[async_test]
async fn partial_data_overrun_preserves_transfer_length_and_remainder(driver: DefaultDriver) {
    const PARTIAL_BYTES: usize = 137;
    let data: Vec<u8> = (0..PARTIAL_BYTES as u8).collect();
    let backend = Arc::new(ScriptedBackend::new(vec![Reply::overrun(data.clone())]));
    let fixture = io_fixture(&driver, &backend_controller(backend)).await;
    let mut guest = fixture.ready_guest(&driver).await;
    prime_page(&fixture.bus.memory, IO_PAGE);
    let read = block_request(ScsiPath::default(), IoDirection::Read);
    let range = PagedRange::new(IO_OFFSET, BLOCK_BYTES, &[IO_PAGE]).unwrap();

    let transaction = guest.submit_scsi_ranges(read.as_bytes(), &[range]).await;
    let (header, payload) = guest.completion(transaction).await;

    assert_eq!(header.status, NtStatus::BUFFER_OVERFLOW);
    let (response, _) = ScsiRequest::read_from_prefix(&payload).unwrap();
    let mut expected = successful_completion(PARTIAL_BYTES as u32);
    expected.srb_status = SrbStatusAndFlags::new().with_status(SrbStatus::DATA_OVERRUN);
    assert_eq!(response.as_bytes(), expected.as_bytes());
    assert_eq!(
        read.data_transfer_length - response.data_transfer_length,
        (BLOCK_BYTES - PARTIAL_BYTES) as u32
    );
    assert_guarded_page(&fixture.bus.memory, IO_PAGE, &data);
    drop(guest);
    fixture.finish().await;
}

// Test: Forward a full READ16 CDB and nonzero guest SRB flags to the backend.
// Expected: Every command byte and SRB flag arrives unchanged, and the guest
//       receives a complete successful reply and the expected block.
#[async_test]
async fn full_cdb_and_srb_flags_reach_the_backend(driver: DefaultDriver) {
    const READ_BYTE: u8 = 0x3c;
    let backend = Arc::new(ScriptedBackend::new(vec![Reply::success(vec![
        READ_BYTE;
        BLOCK_BYTES
    ])]));
    let fixture = backend_fixture(&driver, backend.clone()).await;
    let mut guest = fixture.ready_guest(&driver).await;
    let read = full_read16();

    let (header, response) = guest.scsi(&read, BLOCK_BYTES).await;

    assert_success(&header, &response, BLOCK_BYTES);
    backend.assert_requests(&read, 1);
    assert_eq!(fixture.read_data(BLOCK_BYTES), vec![READ_BYTE; BLOCK_BYTES]);
    drop(guest);
    fixture.finish().await;
}

// Test: Queue distinguishable reads on primary and secondary rings, creating
//       the secondary channel before and after END INITIALIZATION.
// Expected: Out-of-order releases preserve transaction IDs, commands, data and
//       physical guards, with no duplicate or leftover completions.
#[async_test]
async fn secondary_channel_io_correlates_out_of_order_completions(driver: DefaultDriver) {
    for timing in SUBCHANNEL_TIMINGS {
        let burst = Burst::new();
        let fixture = io_fixture(&driver, &burst.controller()).await;
        let mut channels = ChannelPair::open(&fixture, &driver, timing).await;

        let transactions = burst.submit(&fixture, &mut channels, &driver).await;
        for index in RELEASE_ORDER {
            burst.gates[index].release.notify(1);
            let (header, payload) = channels
                .for_request(index)
                .completion(transactions[index])
                .await;

            assert_payload_success(&header, &payload, BLOCK_BYTES);
            assert_guarded_page(
                &fixture.bus.memory,
                io_page(index),
                &vec![peer_marker(index); BLOCK_BYTES],
            );
        }
        burst.assert_requests();
        channels.primary.assert_no_completions();
        channels.secondary.assert_no_completions();
        drop(channels);
        fixture.finish().await;
    }
}

// Test: Complete SCSI requests with the backend's SRB failure statuses.
// Expected: Each full reply preserves the SRB status and uses its corresponding
//       NTSTATUS, without autosense or transferred data.
#[async_test]
async fn backend_statuses_map_to_guest_error_completions(driver: DefaultDriver) {
    let backend = Arc::new(Backend {
        gate: None,
        save_supported: true,
    });
    let fixture = backend_fixture(&driver, backend).await;
    let mut guest = fixture.ready_guest(&driver).await;

    for case in STATUS_CASES {
        let (header, response) = guest.scsi(&status_request(case.srb), 0).await;

        assert_eq!(header.status, case.nt, "SRB {:?}", case.srb);
        let mut expected = successful_completion(0);
        expected.srb_status = SrbStatusAndFlags::new().with_status(case.srb);
        assert_eq!(
            response.as_bytes(),
            expected.as_bytes(),
            "SRB {:?}",
            case.srb
        );
    }
    drop(guest);
    fixture.finish().await;
}

// Test: Save pending I/O and restore into a fresh device and fresh backend.
// Expected: Releasing the new backend completes the original transaction;
//       an independently gated retry also returns a complete successful reply.
#[async_test]
async fn pending_io_survives_device_snapshot_restore(driver: DefaultDriver) {
    let memory = GuestMemory::allocate(GUEST_MEMORY_BYTES);
    let original = GatedFixture::new(&driver, memory.clone()).await;
    let mut guest = original.fixture.ready_guest(&driver).await;
    let transaction = original.submit_and_wait(&driver, &mut guest).await;
    let saved = original.fixture.snapshot().await;
    original.gate.release_all();
    drop(guest);
    original.fixture.finish().await;

    let restored = GatedFixture::new(&driver, memory).await;
    let mut guest = restored.restore_and_wait(&driver, saved).await;
    restored.gate.release_all();
    let (header, payload) = guest.completion(transaction).await;

    assert_payload_success(&header, &payload, 0);

    let retry = restored.submit_and_wait(&driver, &mut guest).await;
    restored.gate.release_all();
    let (header, payload) = guest.completion(retry).await;

    assert_payload_success(&header, &payload, 0);
    drop(guest);
    restored.fixture.finish().await;
}

// Test: Restore corrupt pending requests or requests saved before negotiation.
// Expected: Oversized commands, malformed ranges, conflicting transfer lengths
//       and premature requests all fail with an explicit restore error.
#[async_test]
async fn pending_request_snapshots_validate_payloads_and_ranges(driver: DefaultDriver) {
    for case in InvalidPendingRequest::CASES {
        let fixture = Fixture::disk(&driver).await;
        drop(fixture.prepare_open_restore(&driver));
        let saved = case.saved_state();

        let err = fixture.handle.restore(saved).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains(case.expected_error()), "{case:?}: {msg}");
        fixture.finish().await;
    }
}

// Test: Save a controller whose backend does not support saving state.
// Expected: Saving returns an error reporting save is not supported.
#[async_test]
async fn unsupported_backend_snapshot_is_reported(driver: DefaultDriver) {
    let backend = Arc::new(Backend {
        gate: None,
        save_supported: false,
    });
    let fixture = backend_fixture(&driver, backend).await;

    let err = fixture.handle.save().await.unwrap_err();
    assert!(
        format!("{err:#}").contains("not supported"),
        "unexpected error: {err:#}"
    );
    fixture.finish().await;
}

/// Helper: build a no-data TEST UNIT READY request for the synthetic backend.
/// Encode the selected SRB result in the reserved byte used by that backend.
fn status_request(status: SrbStatus) -> ScsiRequest {
    let mut request = inquiry(0);
    request.payload = [0; SENSE_BYTES];
    request.payload[0] = ScsiOp::TEST_UNIT_READY.0;
    // This synthetic backend uses the reserved byte to select its status.
    request.payload[STATUS_SELECTOR_BYTE] = status.0;
    request.data_transfer_length = 0;
    request
}

/// Helper: build a standard TEST UNIT READY command for scripted replies.
/// Clear the synthetic selector and add nonzero flags for the forwarding check.
fn unit_ready_request() -> ScsiRequest {
    const GUEST_SRB_FLAGS: u32 = 0x100;
    let mut request = status_request(SrbStatus::SUCCESS);
    request.payload[STATUS_SELECTOR_BYTE] = 0;
    request.srb_flags = GUEST_SRB_FLAGS;
    request
}

/// Helper: build a READ16 request with distinct command and queue fields.
/// Use a large LBA, command flags and SRB metadata to expose truncation.
fn full_read16() -> ScsiRequest {
    const LOGICAL_BLOCK: u64 = 0x0102030405060708;
    const GROUP_NUMBER: u8 = 0x1d;
    const CONTROL_BYTE: u8 = 0x04;
    const EXTRA_SRB_FLAGS: u32 = 0x102;
    const QUEUE_TAG: u8 = 0x35;
    const QUEUE_ACTION: u8 = 0x20;
    const TIMEOUT_SECONDS: u32 = 60;
    let cdb = scsi::Cdb16 {
        operation_code: ScsiOp::READ16,
        flags: scsi::Cdb16Flags::new()
            .with_fua(true)
            .with_disable_page_out(true),
        logical_block: LOGICAL_BLOCK.into(),
        transfer_blocks: 1.into(),
        reserved2: GROUP_NUMBER,
        control: CONTROL_BYTE,
    };
    let mut request = block_request(ScsiPath::default(), IoDirection::Read);
    request.cdb_length = size_of::<scsi::Cdb16>() as u8;
    request.payload[..size_of::<scsi::Cdb16>()].copy_from_slice(cdb.as_bytes());
    request.srb_flags |= EXTRA_SRB_FLAGS;
    request.queue_tag = QUEUE_TAG;
    request.queue_action = QUEUE_ACTION;
    request.time_out_value = TIMEOUT_SECONDS;
    request
}

/// Helper: choose a separate physical guest page for each burst request.
/// Leave gaps between pages so stray writes cannot look like valid I/O data.
fn io_page(index: usize) -> u64 {
    IO_PAGE + IO_PAGE_STRIDE * index as u64
}

/// Helper: initialize a whole physical I/O page with the guard byte.
/// Cover both the future data range and its surrounding untouched memory.
fn prime_page(memory: &GuestMemory, page: u64) {
    memory
        .write_at(page * PAGE_SIZE as u64, &[GUARD_BYTE; PAGE_SIZE])
        .unwrap();
}

/// Helper: verify transferred data inside a guarded physical I/O page.
/// Compare the full page to detect prefix, residual and suffix corruption.
fn assert_guarded_page(memory: &GuestMemory, page: u64, data: &[u8]) {
    let mut expected = [GUARD_BYTE; PAGE_SIZE];
    expected[IO_OFFSET..IO_OFFSET + data.len()].copy_from_slice(data);
    assert_eq!(
        read_memory(memory, page * PAGE_SIZE as u64, PAGE_SIZE),
        expected,
        "page {page}"
    );
}

struct ChannelPair {
    primary: Guest,
    secondary: Guest,
}

impl ChannelPair {
    /// Helper: open primary and secondary guest channels at chosen timing.
    /// Finish init after early creation, or reuse ready state for late I/O.
    async fn open(fixture: &Fixture, driver: &DefaultDriver, timing: SubchannelTiming) -> Self {
        let mut primary = fixture.open(driver).await;
        primary.prepare_subchannels(timing).await;
        primary.assert_subchannels(1, NtStatus::SUCCESS).await;
        let secondary = fixture.open_channel(driver, 1).await;
        primary.finish_subchannels(timing).await;
        Self { primary, secondary }
    }

    /// Helper: select the guest channel assigned to a burst request.
    /// Route the first request to primary and all others to secondary.
    fn for_request(&mut self, index: usize) -> &mut Guest {
        if index == 0 {
            &mut self.primary
        } else {
            &mut self.secondary
        }
    }
}

struct Burst {
    gates: [Arc<Gate>; BURST_REQUESTS],
    backends: [Arc<ScriptedBackend>; BURST_REQUESTS],
}

impl Burst {
    /// Helper: prepare independently gated replies for distinguishable reads.
    /// Give each backend its own data pattern and completion-order gate.
    fn new() -> Self {
        let gates: [Arc<Gate>; BURST_REQUESTS] = std::array::from_fn(|_| Arc::new(Gate::default()));
        let backends = std::array::from_fn(|index| {
            Arc::new(ScriptedBackend::new(vec![Reply {
                gate: Some(gates[index].clone()),
                ..Reply::success(vec![peer_marker(index); BLOCK_BYTES])
            }]))
        });
        Self { gates, backends }
    }

    /// Helper: attach the burst's backends at separate LUN addresses.
    /// Keep each captured command and reply tied to its intended disk.
    fn controller(&self) -> ScsiController {
        let controller = ScsiController::new();
        for (index, backend) in self.backends.iter().enumerate() {
            let path = ScsiPath {
                lun: index as u8,
                ..ScsiPath::default()
            };
            controller
                .attach(path, ScsiControllerDisk::new(backend.clone()))
                .unwrap();
        }
        controller
    }

    /// Helper: queue the complete read burst before waiting for backend entry.
    /// Return unique transaction IDs once every backend sees its request.
    async fn submit(
        &self,
        fixture: &Fixture,
        channels: &mut ChannelPair,
        driver: &DefaultDriver,
    ) -> [u64; BURST_REQUESTS] {
        let entered: Vec<_> = self
            .gates
            .iter()
            .map(|gate| gate.entered.listen())
            .collect();
        let mut transactions = [0; BURST_REQUESTS];
        // Queue the whole burst first: poll mode masks incoming interrupts
        // while a backend request waits for its completion wakeup.
        for (index, transaction) in transactions.iter_mut().enumerate() {
            prime_page(&fixture.bus.memory, io_page(index));
            let pages = [io_page(index)];
            let range = PagedRange::new(IO_OFFSET, BLOCK_BYTES, &pages).unwrap();
            *transaction = channels
                .for_request(index)
                .submit_scsi_ranges(burst_request(index).as_bytes(), &[range])
                .await;
        }
        for listener in entered {
            bounded(driver, listener).await;
        }
        for (index, transaction) in transactions.iter().enumerate() {
            assert!(
                !transactions[..index].contains(transaction),
                "duplicate transaction {transaction}"
            );
        }
        transactions
    }

    /// Helper: verify one unchanged read command reached each burst backend.
    /// Check every CDB byte, SRB flag and consumed scripted reply.
    fn assert_requests(&self) {
        for (index, backend) in self.backends.iter().enumerate() {
            backend.assert_requests(&burst_request(index), 1);
        }
    }
}

/// Helper: build the uniquely addressed block read for one burst entry.
/// Vary its LUN and block number to expose channel or backend mix-ups.
fn burst_request(index: usize) -> ScsiRequest {
    let path = ScsiPath {
        lun: index as u8,
        ..ScsiPath::default()
    };
    let mut request = block_request(path, IoDirection::Read);
    let (mut cdb, _) = scsi::Cdb10::read_from_prefix(&request.payload).unwrap();
    cdb.logical_block = (TEST_BLOCK + index as u32).into();
    request.payload[..size_of::<scsi::Cdb10>()].copy_from_slice(cdb.as_bytes());
    request
}

struct StatusCase {
    srb: SrbStatus,
    nt: NtStatus,
}

const STATUS_CASES: [StatusCase; 14] = [
    StatusCase {
        srb: SrbStatus::BUSY,
        nt: NtStatus::DEVICE_BUSY,
    },
    StatusCase {
        srb: SrbStatus::NO_DEVICE,
        nt: NtStatus::DEVICE_DOES_NOT_EXIST,
    },
    StatusCase {
        srb: SrbStatus::INVALID_LUN,
        nt: NtStatus::DEVICE_DOES_NOT_EXIST,
    },
    StatusCase {
        srb: SrbStatus::INVALID_TARGET_ID,
        nt: NtStatus::DEVICE_DOES_NOT_EXIST,
    },
    StatusCase {
        srb: SrbStatus::NO_HBA,
        nt: NtStatus::DEVICE_DOES_NOT_EXIST,
    },
    StatusCase {
        srb: SrbStatus::TIMEOUT,
        nt: NtStatus::IO_TIMEOUT,
    },
    StatusCase {
        srb: SrbStatus::COMMAND_TIMEOUT,
        nt: NtStatus::IO_TIMEOUT,
    },
    StatusCase {
        srb: SrbStatus::SELECTION_TIMEOUT,
        nt: NtStatus::DEVICE_NOT_CONNECTED,
    },
    StatusCase {
        srb: SrbStatus::BAD_FUNCTION,
        nt: NtStatus::INVALID_DEVICE_REQUEST,
    },
    StatusCase {
        srb: SrbStatus::BAD_SRB_BLOCK_LENGTH,
        nt: NtStatus::INVALID_DEVICE_REQUEST,
    },
    StatusCase {
        srb: SrbStatus::DATA_OVERRUN,
        nt: NtStatus::BUFFER_OVERFLOW,
    },
    StatusCase {
        srb: SrbStatus::REQUEST_FLUSHED,
        nt: NtStatus::UNSUCCESSFUL,
    },
    StatusCase {
        srb: SrbStatus::ABORTED,
        nt: NtStatus::CANCELLED,
    },
    StatusCase {
        srb: SrbStatus::ERROR,
        nt: NtStatus::IO_DEVICE_ERROR,
    },
];

struct GatedFixture {
    fixture: Fixture,
    gate: Arc<Gate>,
}

impl GatedFixture {
    /// Helper: build a save-capable controller that pauses backend requests.
    /// Keep the guest memory but give this fixture a fresh release gate.
    async fn new(driver: &DefaultDriver, memory: GuestMemory) -> Self {
        let gate = Arc::new(Gate::default());
        let controller = backend_controller(Arc::new(Backend {
            gate: Some(gate.clone()),
            save_supported: true,
        }));
        let fixture = Fixture::new(driver, &controller, memory).await;
        Self { fixture, gate }
    }

    /// Helper: submit a successful no-data command and wait for backend entry.
    /// Subscribe before submission so the entry notification cannot be missed.
    async fn submit_and_wait(&self, driver: &DefaultDriver, guest: &mut Guest) -> u64 {
        let entered = self.gate.entered.listen();
        let transaction = guest
            .submit_scsi(&status_request(SrbStatus::SUCCESS), 0)
            .await;
        bounded(driver, entered).await;
        transaction
    }

    /// Helper: restore open rings and wait for saved I/O to reach the backend.
    /// Arm the listener before starting the worker to avoid missing its wakeup.
    async fn restore_and_wait(&self, driver: &DefaultDriver, saved: SavedStateBlob) -> Guest {
        let guest = self.fixture.prepare_open_restore(driver);
        self.fixture.handle.restore(saved).await.unwrap();
        let entered = self.gate.entered.listen();
        self.fixture.handle.start();
        bounded(driver, entered).await;
        guest
    }
}

#[derive(Clone, Copy, Debug)]
enum InvalidPendingRequest {
    OversizedCdb,
    MalformedRange,
    ConflictingLength,
    BeforeNegotiation,
}

impl InvalidPendingRequest {
    const CASES: [Self; 4] = [
        Self::OversizedCdb,
        Self::MalformedRange,
        Self::ConflictingLength,
        Self::BeforeNegotiation,
    ];

    fn expected_error(self) -> &'static str {
        match self {
            Self::OversizedCdb => "scsi request is too large",
            Self::MalformedRange => "failed to parse gpa range",
            Self::ConflictingLength => "range/request conflict",
            Self::BeforeNegotiation => "unexpected scsi request in non-ready channel",
        }
    }

    /// Helper: build a snapshot containing this malformed pending-request case.
    /// Isolate oversized CDBs, bad ranges, length conflicts or early guest I/O.
    fn saved_state(self) -> SavedStateBlob {
        const SAVED_TRANSACTION_ID: u64 = 17;
        let mut request = status_request(SrbStatus::SUCCESS);
        let mut external_data = state::RangeSavedState {
            buf: Vec::new(),
            count: 0,
        };
        let protocol_state = match self {
            Self::BeforeNegotiation => state::ProtocolState::Init(state::InitState::QueryVersion),
            _ => state::ProtocolState::Ready {
                version: storvsp_protocol::VERSION_BLUE,
            },
        };
        if matches!(self, Self::MalformedRange) {
            external_data.count = 1;
        }
        if matches!(self, Self::ConflictingLength) {
            request.data_transfer_length = BLOCK_BYTES as u32;
        }
        let request = match self {
            Self::OversizedCdb => vec![0; PAGE_SIZE],
            _ => request.as_bytes().to_vec(),
        };
        SavedStateBlob::new(state::SavedState {
            protocol_state,
            drives: Vec::new(),
            channels: vec![state::ChannelSavedState {
                channel: Some(state::WorkerSavedState {
                    scsi_requests: vec![state::ScsiRequestSavedState {
                        transaction_id: SAVED_TRANSACTION_ID,
                        external_data,
                        request,
                    }],
                }),
            }],
        })
    }
}
