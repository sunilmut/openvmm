// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use scsi_core::ScsiSaveRestore;
use scsi_core::save_restore::{ScsiDiskSavedState, ScsiSavedState};
use stackfuture::StackFuture;
use std::collections::VecDeque;
use test_with_tracing::test;

#[derive(Default)]
struct Gate {
    entered: event_listener::Event,
    release: event_listener::Event,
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
                srb_status: SrbStatus(request.cdb[1]),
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
                sector_count: 2048,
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

// Test: Retry TEST UNIT READY after a backend check condition with fixed sense.
// Expected: The guest receives the declared sense length and complete sense
//       bytes, then a clean success on the same channel with no stale sense.
#[async_test]
async fn test_unit_ready_sense_is_consumable_and_retry_is_clean(driver: DefaultDriver) {
    let sense = scsi::SenseData::new(
        scsi::SenseKey::NOT_READY,
        AdditionalSenseCode::NO_MEDIA_IN_DEVICE,
        0,
    );
    let backend = Arc::new(ScriptedBackend::new(vec![
        Reply {
            result: ScsiResult {
                scsi_status: ScsiStatus::CHECK_CONDITION,
                srb_status: SrbStatus::ERROR,
                tx: 0,
                sense_data: Some(sense),
            },
            data: Vec::new(),
            gate: None,
        },
        Reply {
            result: ScsiResult {
                scsi_status: ScsiStatus::GOOD,
                srb_status: SrbStatus::SUCCESS,
                tx: 0,
                sense_data: None,
            },
            data: Vec::new(),
            gate: None,
        },
    ]));
    let fixture = Fixture::new(
        &driver,
        &backend_controller(backend.clone()),
        GuestMemory::allocate(65536),
    )
    .await;
    let mut guest = fixture.open(&driver).await;
    for step in 0..4 {
        guest.negotiate_step(step).await;
    }
    let mut tur = request(SrbStatus::SUCCESS);
    tur.payload[1] = 0;
    tur.srb_flags = 0x100;
    let (header, response) = guest.scsi(&tur, 0).await;
    assert_eq!(header.status, storvsp_protocol::NtStatus::IO_DEVICE_ERROR);
    assert_eq!(response.sense_info_ex_length, 20);
    let mut expected = successful_completion(0);
    expected.scsi_status = ScsiStatus::CHECK_CONDITION;
    expected.srb_status = SrbStatusAndFlags::new()
        .with_status(SrbStatus::ERROR)
        .with_autosense_valid(true);
    expected.payload[..size_of_val(&sense)].copy_from_slice(sense.as_bytes());
    assert_eq!(response.as_bytes(), expected.as_bytes());

    let (header, response) = guest.scsi(&tur, 0).await;
    assert_eq!(header.status, storvsp_protocol::NtStatus::SUCCESS);
    assert_eq!(response.as_bytes(), successful_completion(0).as_bytes());
    {
        let requests = backend.requests.lock();
        assert_eq!(requests.len(), 2);
        for request in requests.iter() {
            assert_eq!(&request.cdb[..6], &tur.payload[..6]);
            assert_eq!(request.srb_flags, tur.srb_flags);
        }
    }
    drop(guest);
    fixture.finish().await;
}

// Test: Return a nonzero partial DATA OVERRUN for a guarded guest read buffer.
// Expected: BUFFER OVERFLOW preserves the precise transfer and residual lengths,
//       with correct data and no writes to the remainder or surrounding guards.
#[async_test]
async fn partial_data_overrun_preserves_transfer_length_and_remainder(driver: DefaultDriver) {
    let data: Vec<_> = (0..137).collect();
    let backend = Arc::new(ScriptedBackend::new(vec![Reply {
        result: ScsiResult {
            scsi_status: ScsiStatus::GOOD,
            srb_status: SrbStatus::DATA_OVERRUN,
            tx: data.len(),
            sense_data: None,
        },
        data: data.clone(),
        gate: None,
    }]));
    let fixture = Fixture::new(
        &driver,
        &backend_controller(backend),
        GuestMemory::allocate(128 * 1024),
    )
    .await;
    let mut guest = fixture.open(&driver).await;
    for step in 0..4 {
        guest.negotiate_step(step).await;
    }
    let gpa = 16 * PAGE_SIZE as u64;
    fixture
        .bus
        .memory
        .write_at(gpa, &[0xa5; PAGE_SIZE])
        .unwrap();
    let read = block_request(ScsiPath::default(), false);
    let range = PagedRange::new(64, 512, &[16]).unwrap();
    let transaction = guest.submit_scsi_ranges(read.as_bytes(), &[range]).await;
    let (header, payload) = guest.completion(transaction).await;
    assert_eq!(header.status, storvsp_protocol::NtStatus::BUFFER_OVERFLOW);
    let response = storvsp_protocol::ScsiRequest::read_from_prefix(&payload)
        .unwrap()
        .0;
    let mut expected = successful_completion(137);
    expected.srb_status = SrbStatusAndFlags::new().with_status(SrbStatus::DATA_OVERRUN);
    assert_eq!(response.as_bytes(), expected.as_bytes());
    assert_eq!(
        read.data_transfer_length - response.data_transfer_length,
        375
    );
    let mut actual = [0; PAGE_SIZE];
    fixture.bus.memory.read_at(gpa, &mut actual).unwrap();
    let mut expected = [0xa5; PAGE_SIZE];
    expected[64..64 + data.len()].copy_from_slice(&data);
    assert_eq!(actual, expected);
    drop(guest);
    fixture.finish().await;
}

// Test: Forward a full READ16 CDB and nonzero guest SRB flags to the backend.
// Expected: All 16 command bytes, including group and control fields, and
//       every SRB flag arrive unchanged; the guest receives the matching data.
#[async_test]
async fn full_cdb_and_srb_flags_reach_the_backend(driver: DefaultDriver) {
    let backend = Arc::new(ScriptedBackend::new(vec![Reply {
        result: ScsiResult {
            scsi_status: ScsiStatus::GOOD,
            srb_status: SrbStatus::SUCCESS,
            tx: 512,
            sense_data: None,
        },
        data: vec![0x3c; 512],
        gate: None,
    }]));
    let fixture = Fixture::new(
        &driver,
        &backend_controller(backend.clone()),
        GuestMemory::allocate(65536),
    )
    .await;
    let mut guest = fixture.open(&driver).await;
    for step in 0..4 {
        guest.negotiate_step(step).await;
    }
    let cdb = scsi::Cdb16 {
        operation_code: ScsiOp::READ16,
        flags: scsi::Cdb16Flags::new()
            .with_fua(true)
            .with_disable_page_out(true),
        logical_block: 0x0102030405060708.into(),
        transfer_blocks: 1.into(),
        reserved2: 0x1d,
        control: 0x04,
    };
    let mut read = block_request(ScsiPath::default(), false);
    read.cdb_length = 16;
    read.payload[..16].copy_from_slice(cdb.as_bytes());
    read.srb_flags |= 0x102;
    read.queue_tag = 0x35;
    read.queue_action = 0x20;
    read.time_out_value = 60;
    let (header, response) = guest.scsi(&read, 512).await;
    assert_eq!(header.status, storvsp_protocol::NtStatus::SUCCESS);
    assert_eq!(response.as_bytes(), successful_completion(512).as_bytes());
    {
        let requests = backend.requests.lock();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].cdb.as_slice(), cdb.as_bytes());
        assert_eq!(requests[0].srb_flags, read.srb_flags);
    }
    let mut data = [0; 512];
    fixture.bus.memory.read_at(32768, &mut data).unwrap();
    assert_eq!(data, [0x3c; 512]);
    drop(guest);
    fixture.finish().await;
}

// Test: Open secondary rings before or after END INITIALIZATION and keep three
//       distinguishable reads pending across primary and secondary channels.
// Expected: Out-of-order releases return each transaction and data exactly once,
//       preserve physical guards and leave both completion rings empty.
#[async_test]
async fn secondary_channel_io_correlates_out_of_order_completions(driver: DefaultDriver) {
    use storvsp_protocol::{NtStatus, Operation};
    for during_initialization in [true, false] {
        let gates: [Arc<Gate>; 3] = std::array::from_fn(|_| Arc::new(Gate::default()));
        let backends: Vec<_> = gates
            .iter()
            .enumerate()
            .map(|(index, gate)| {
                Arc::new(ScriptedBackend::new(vec![Reply {
                    result: ScsiResult {
                        scsi_status: ScsiStatus::GOOD,
                        srb_status: SrbStatus::SUCCESS,
                        tx: 512,
                        sense_data: None,
                    },
                    data: vec![0x31 + u8::try_from(index).unwrap(); 512],
                    gate: Some(gate.clone()),
                }]))
            })
            .collect();
        let controller = ScsiController::new();
        for (index, backend) in backends.iter().enumerate() {
            controller
                .attach(
                    ScsiPath {
                        lun: u8::try_from(index).unwrap(),
                        ..ScsiPath::default()
                    },
                    ScsiControllerDisk::new(backend.clone()),
                )
                .unwrap();
        }
        let fixture = Fixture::new(&driver, &controller, GuestMemory::allocate(128 * 1024)).await;
        let mut primary = fixture.open(&driver).await;
        for step in 0..3 {
            primary.negotiate_step(step).await;
        }
        if !during_initialization {
            primary.negotiate_step(3).await;
        }
        assert_eq!(
            primary
                .exchange(Operation::CREATE_SUB_CHANNELS, 1u16.as_bytes())
                .await
                .0
                .status,
            NtStatus::SUCCESS
        );
        let mut secondary = fixture.open_channel(&driver, 1).await;
        if during_initialization {
            primary.negotiate_step(3).await;
        }
        let gpns = [16u64, 18, 20];
        let mut transactions = [0; 3];
        let entered: Vec<_> = gates.iter().map(|gate| gate.entered.listen()).collect();
        // Queue the burst before waiting: poll-mode masks incoming interrupts
        // while a pending backend request waits for its completion wakeup.
        for index in 0..3 {
            fixture
                .bus
                .memory
                .write_at(gpns[index] * PAGE_SIZE as u64, &[0xa5; PAGE_SIZE])
                .unwrap();
            let mut read = block_request(
                ScsiPath {
                    lun: u8::try_from(index).unwrap(),
                    ..ScsiPath::default()
                },
                false,
            );
            read.payload[5] = 3 + u8::try_from(index).unwrap();
            let range = PagedRange::new(64, 512, &gpns[index..index + 1]).unwrap();
            let guest = if index == 0 {
                &mut primary
            } else {
                &mut secondary
            };
            transactions[index] = guest.submit_scsi_ranges(read.as_bytes(), &[range]).await;
        }
        for listener in entered {
            bounded(&driver, listener).await;
        }
        assert_ne!(transactions[0], transactions[1]);
        assert_ne!(transactions[1], transactions[2]);
        for index in [2, 0, 1] {
            gates[index].release.notify(1);
            let guest = if index == 0 {
                &mut primary
            } else {
                &mut secondary
            };
            let (header, payload) = guest.completion(transactions[index]).await;
            assert_eq!(header.status, NtStatus::SUCCESS);
            assert_eq!(payload, successful_completion(512).as_bytes());
            let mut actual = [0; PAGE_SIZE];
            fixture
                .bus
                .memory
                .read_at(gpns[index] * PAGE_SIZE as u64, &mut actual)
                .unwrap();
            let mut expected = [0xa5; PAGE_SIZE];
            expected[64..576].fill(0x31 + u8::try_from(index).unwrap());
            assert_eq!(actual, expected);
        }
        for (index, backend) in backends.iter().enumerate() {
            let requests = backend.requests.lock();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].cdb[5], 3 + u8::try_from(index).unwrap());
            assert_eq!(requests[0].srb_flags, scsi::srb::SRB_FLAGS_DATA_IN);
        }
        for guest in [&mut primary, &mut secondary] {
            assert!(matches!(
                guest.queue.split().0.try_read(),
                Err(queue::TryReadError::Empty)
            ));
        }
        drop(secondary);
        drop(primary);
        fixture.finish().await;
    }
}

fn request(status: SrbStatus) -> storvsp_protocol::ScsiRequest {
    let mut request = inquiry(0);
    request.payload = [0; 20];
    request.payload[0] = ScsiOp::TEST_UNIT_READY.0;
    request.payload[1] = status.0;
    request.data_transfer_length = 0;
    request
}

// Test: Complete SCSI requests with the backend's distinct SRB failure statuses.
// Expected: Transaction IDs and SRB statuses are preserved and each guest reply
//       uses the corresponding NTSTATUS, including the generic error case.
#[async_test]
async fn backend_statuses_map_to_guest_error_completions(driver: DefaultDriver) {
    use storvsp_protocol::NtStatus;
    let controller = backend_controller(Arc::new(Backend {
        gate: None,
        save_supported: true,
    }));
    let fixture = Fixture::new(&driver, &controller, GuestMemory::allocate(65536)).await;
    let mut guest = fixture.open(&driver).await;
    for step in 0..4 {
        guest.negotiate_step(step).await;
    }
    for (status, expected) in [
        (SrbStatus::BUSY, NtStatus::DEVICE_BUSY),
        (SrbStatus::NO_DEVICE, NtStatus::DEVICE_DOES_NOT_EXIST),
        (SrbStatus::INVALID_LUN, NtStatus::DEVICE_DOES_NOT_EXIST),
        (
            SrbStatus::INVALID_TARGET_ID,
            NtStatus::DEVICE_DOES_NOT_EXIST,
        ),
        (SrbStatus::NO_HBA, NtStatus::DEVICE_DOES_NOT_EXIST),
        (SrbStatus::TIMEOUT, NtStatus::IO_TIMEOUT),
        (SrbStatus::COMMAND_TIMEOUT, NtStatus::IO_TIMEOUT),
        (SrbStatus::SELECTION_TIMEOUT, NtStatus::DEVICE_NOT_CONNECTED),
        (SrbStatus::BAD_FUNCTION, NtStatus::INVALID_DEVICE_REQUEST),
        (
            SrbStatus::BAD_SRB_BLOCK_LENGTH,
            NtStatus::INVALID_DEVICE_REQUEST,
        ),
        (SrbStatus::DATA_OVERRUN, NtStatus::BUFFER_OVERFLOW),
        (SrbStatus::REQUEST_FLUSHED, NtStatus::UNSUCCESSFUL),
        (SrbStatus::ABORTED, NtStatus::CANCELLED),
        (SrbStatus::ERROR, NtStatus::IO_DEVICE_ERROR),
    ] {
        let (header, reply) = guest.scsi(&request(status), 0).await;
        assert_eq!(header.status, expected);
        assert_eq!(reply.srb_status.status(), status);
        assert!(!reply.srb_status.autosense_valid());
        assert_eq!(reply.scsi_status, ScsiStatus::GOOD);
        assert_eq!(reply.data_transfer_length, 0);
        assert_eq!(reply.payload, [0; 20]);
    }
    drop(guest);
    fixture.finish().await;
}

// Test: Save an in-flight request, restore it into a fresh device and release I/O.
// Expected: A fresh backend completes the original transaction with the full
//       successful reply, then independently completes another request.
#[async_test]
async fn pending_io_survives_device_snapshot_restore(driver: DefaultDriver) {
    let gate = Arc::new(Gate::default());
    let controller = backend_controller(Arc::new(Backend {
        gate: Some(gate.clone()),
        save_supported: true,
    }));
    let memory = GuestMemory::allocate(65536);
    let original = Fixture::new(&driver, &controller, memory.clone()).await;
    let mut guest = original.open(&driver).await;
    for step in 0..4 {
        guest.negotiate_step(step).await;
    }
    let entered = gate.entered.listen();
    let transaction = guest.submit_scsi(&request(SrbStatus::SUCCESS), 0).await;
    bounded(&driver, entered).await;
    original.handle.stop().await;
    let saved = original.handle.save().await.unwrap().unwrap();
    gate.release.notify(usize::MAX);
    drop(guest);
    original.finish().await;

    let restored_gate = Arc::new(Gate::default());
    let restored_controller = backend_controller(Arc::new(Backend {
        gate: Some(restored_gate.clone()),
        save_supported: true,
    }));
    let restored = Fixture::new(&driver, &restored_controller, memory).await;
    let (mut guest, open, gpadl) = restored.rings(&driver);
    *restored.bus.offers.lock()[0].plan.lock() = Some(RestoreResult {
        open_request: Some(open),
        gpadls: vec![RestoredGpadl {
            request: gpadl,
            accepted: true,
        }],
    });
    restored.handle.restore(saved).await.unwrap();
    let entered = restored_gate.entered.listen();
    restored.handle.start();
    bounded(&driver, entered).await;
    restored_gate.release.notify(usize::MAX);
    let (header, payload) = guest.completion(transaction).await;
    assert_eq!(header.status, storvsp_protocol::NtStatus::SUCCESS);
    assert_eq!(payload, successful_completion(0).as_bytes());
    let reply = storvsp_protocol::ScsiRequest::read_from_prefix(&payload)
        .unwrap()
        .0;
    assert_eq!(reply.srb_status.status(), SrbStatus::SUCCESS);
    assert_eq!(reply.scsi_status, ScsiStatus::GOOD);
    assert_eq!(reply.data_transfer_length, 0);
    assert!(!reply.srb_status.autosense_valid());
    assert_eq!(reply.payload, [0; 20]);
    // A new request must progress independently of the restored request.
    let entered = restored_gate.entered.listen();
    let retry = guest.submit_scsi(&request(SrbStatus::SUCCESS), 0).await;
    bounded(&driver, entered).await;
    restored_gate.release.notify(usize::MAX);
    let (header, payload) = guest.completion(retry).await;
    assert_eq!(header.status, storvsp_protocol::NtStatus::SUCCESS);
    assert_eq!(payload, successful_completion(0).as_bytes());
    drop(guest);
    restored.finish().await;
}

// Test: Restore corrupt pending requests and a pending request before negotiation.
// Expected: Oversized CDB payloads, malformed GPA ranges, range length conflicts
//       and premature requests are rejected as invalid saved state.
#[async_test]
async fn pending_request_snapshots_validate_payloads_and_ranges(driver: DefaultDriver) {
    for case in 0..4 {
        let fixture = Fixture::new(&driver, &controller(), GuestMemory::allocate(65536)).await;
        let (_, open, gpadl) = fixture.rings(&driver);
        *fixture.bus.offers.lock()[0].plan.lock() = Some(RestoreResult {
            open_request: Some(open),
            gpadls: vec![RestoredGpadl {
                request: gpadl,
                accepted: true,
            }],
        });
        let mut request = request(SrbStatus::SUCCESS);
        let mut external_data = state::RangeSavedState {
            buf: Vec::new(),
            count: 0,
        };
        let protocol_state = if case == 3 {
            state::ProtocolState::Init(state::InitState::QueryVersion)
        } else {
            state::ProtocolState::Ready {
                version: storvsp_protocol::VERSION_BLUE,
            }
        };
        if case == 1 {
            external_data.count = 1;
        }
        if case == 2 {
            request.data_transfer_length = 512;
        }
        let request = if case == 0 {
            vec![0; 4096]
        } else {
            request.as_bytes().to_vec()
        };
        let saved = state::SavedState {
            protocol_state,
            drives: Vec::new(),
            channels: vec![state::ChannelSavedState {
                channel: Some(state::WorkerSavedState {
                    scsi_requests: vec![state::ScsiRequestSavedState {
                        transaction_id: 17,
                        external_data,
                        request,
                    }],
                }),
            }],
        };
        assert!(
            fixture
                .handle
                .restore(SavedStateBlob::new(saved))
                .await
                .is_err()
        );
        fixture.finish().await;
    }
}

// Test: Save a controller whose backend does not support saving state.
// Expected: Saving returns an explicit error rather than omitting that drive.
#[async_test]
async fn unsupported_backend_snapshot_is_reported(driver: DefaultDriver) {
    let controller = backend_controller(Arc::new(Backend {
        gate: None,
        save_supported: false,
    }));
    let fixture = Fixture::new(&driver, &controller, GuestMemory::allocate(65536)).await;
    assert!(fixture.handle.save().await.is_err());
    fixture.finish().await;
}
