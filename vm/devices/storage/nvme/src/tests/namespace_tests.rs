// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Namespace I/O, dataset management, reservation, and fault mapping tests.

use crate::error::CommandResult;
use crate::namespace::Namespace;
use crate::spec;
use crate::spec::nvm;
use disk_backend::Disk;
use disk_backend::DiskError;
use disk_backend::DiskIo;
use disk_backend::MediumErrorDetails;
use disk_prwrap::DiskWithReservations;
use disklayer_ram::ram_disk;
use guestmem::GuestMemory;
use pal_async::async_test;
use parking_lot::Mutex;
use scsi_buffers::RequestBuffers;
use std::sync::Arc;
use zerocopy::FromBytes;
use zerocopy::FromZeros;

const DATA: u64 = 0x2000;
const MAX_TRANSFER: usize = 0x10000;

fn command(opcode: nvm::NvmOpcode) -> spec::Command {
    let mut command = spec::Command::new_zeroed();
    command.cdw0.set_opcode(opcode.0);
    command.nsid = 1;
    command.dptr[0] = DATA;
    command
}

async fn execute(ns: &Namespace, command: &spec::Command) -> CommandResult {
    ns.nvm_command(MAX_TRANSFER, command)
        .await
        .unwrap_or_else(CommandResult::from)
}

fn namespace(pr: bool) -> (GuestMemory, Namespace) {
    let mem = GuestMemory::allocate(0x10000);
    let disk = ram_disk(0x10000, false).unwrap();
    let disk = if pr {
        Disk::new(DiskWithReservations::new(disk)).unwrap()
    } else {
        disk
    };
    (mem.clone(), Namespace::new(mem, 1, disk))
}

async fn register_key(
    mem: &GuestMemory,
    ns: &Namespace,
    crkey: u64,
    nrkey: u64,
    action: u8,
    ptpl: u8,
) {
    let mut cmd = command(nvm::NvmOpcode::RESERVATION_REGISTER);
    cmd.cdw10 = nvm::Cdw10ReservationRegister::new()
        .with_rrega(action)
        .with_cptpl(ptpl)
        .into();
    mem.write_plain(DATA, &nvm::ReservationRegister { crkey, nrkey })
        .unwrap();
    assert_eq!(execute(ns, &cmd).await.status, spec::Status::SUCCESS);
}

async fn report(
    mem: &GuestMemory,
    ns: &Namespace,
    extended: bool,
) -> (nvm::ReservationReport, u64) {
    let mut cmd = command(nvm::NvmOpcode::RESERVATION_REPORT);
    cmd.cdw10 = 1023;
    cmd.cdw11 = nvm::Cdw11ReservationReport::new().with_eds(extended).into();
    assert_eq!(execute(ns, &cmd).await.status, spec::Status::SUCCESS);
    let header: nvm::ReservationReport = mem.read_plain(DATA).unwrap();
    let key = if extended {
        let off = DATA + size_of::<nvm::ReservationReportExtended>() as u64;
        mem.read_plain::<nvm::RegisteredControllerExtended>(off)
            .unwrap()
            .rkey
    } else {
        let off = DATA + size_of::<nvm::ReservationReport>() as u64;
        mem.read_plain::<nvm::RegisteredController>(off)
            .unwrap()
            .rkey
    };
    (header, key)
}

async fn assert_oob_and_oversized_rejected(ns: &Namespace, mut cmd: spec::Command) {
    for opcode in [nvm::NvmOpcode::READ, nvm::NvmOpcode::WRITE] {
        cmd.cdw0.set_opcode(opcode.0);
        let err = ns.nvm_command(512, &cmd).await.err().unwrap();
        assert_eq!(
            CommandResult::from(err).status,
            spec::Status::INVALID_FIELD_IN_COMMAND
        );
        for (low, high) in [(127, 0), (u32::MAX, u32::MAX)] {
            cmd.cdw10 = low;
            cmd.cdw11 = high;
            assert_eq!(
                execute(ns, &cmd).await.status,
                spec::Status::LBA_OUT_OF_RANGE
            );
        }
    }
}

// Test: Write and read the last two sectors via split PRPs, plus bad bounds.
// Expected: Split bytes round-trip; oversized and OOB commands fail cleanly.
#[async_test]
async fn split_prp_roundtrip_and_transfer_boundaries() {
    let (mem, ns) = namespace(false);
    let mut cmd = command(nvm::NvmOpcode::WRITE);
    cmd.dptr = [0x2f00, 0x6000];
    cmd.cdw10 = 126;
    cmd.cdw12 = nvm::Cdw12ReadWrite::new()
        .with_nlb_z(1)
        .with_fua(true)
        .into();
    mem.fill_at(0x2f00, 0x71, 256).unwrap();
    mem.fill_at(0x6000, 0xc3, 768).unwrap();
    assert_eq!(execute(&ns, &cmd).await.status, spec::Status::SUCCESS);
    assert_oob_and_oversized_rejected(&ns, cmd).await;
    cmd.cdw0.set_opcode(nvm::NvmOpcode::READ.0);
    mem.fill_at(0x2f00, 0, 256).unwrap();
    mem.fill_at(0x6000, 0, 768).unwrap();
    assert_eq!(execute(&ns, &cmd).await.status, spec::Status::SUCCESS);
    assert_eq!(mem.read_plain::<[u8; 256]>(0x2f00).unwrap(), [0x71; 256]);
    assert_eq!(mem.read_plain::<[u8; 768]>(0x6000).unwrap(), [0xc3; 768]);
}

// Test: Deallocate two nonadjacent sectors of a RAM-backed namespace.
// Expected: Selected sectors zero out while intervening sectors stay intact.
#[async_test]
async fn dataset_management_preserves_unselected_sectors() {
    let (mem, ns) = namespace(false);
    mem.fill_at(DATA, 0xa6, 5 * 512).unwrap();
    let mut rw = command(nvm::NvmOpcode::WRITE);
    rw.cdw12 = nvm::Cdw12ReadWrite::new().with_nlb_z(4).into();
    assert_eq!(execute(&ns, &rw).await.status, spec::Status::SUCCESS);
    for (i, starting_lba) in [1, 3].into_iter().enumerate() {
        let range = nvm::DsmRange {
            context_attributes: 0,
            lba_count: 1,
            starting_lba,
        };
        mem.write_plain(DATA + (i * size_of::<nvm::DsmRange>()) as u64, &range)
            .unwrap();
    }
    let mut dsm = command(nvm::NvmOpcode::DSM);
    dsm.cdw10 = nvm::Cdw10Dsm::new().with_nr_z(1).into();
    dsm.cdw11 = nvm::Cdw11Dsm::new().with_ad(true).into();
    assert_eq!(execute(&ns, &dsm).await.status, spec::Status::SUCCESS);
    rw.cdw0.set_opcode(nvm::NvmOpcode::READ.0);
    assert_eq!(execute(&ns, &rw).await.status, spec::Status::SUCCESS);
    let bytes = mem.read_plain::<[u8; 5 * 512]>(DATA).unwrap();
    for (i, sector) in bytes.chunks_exact(512).enumerate() {
        assert_eq!(sector, &[if i == 1 || i == 3 { 0 } else { 0xa6 }; 512]);
    }
    let flush = command(nvm::NvmOpcode::FLUSH);
    assert_eq!(execute(&ns, &flush).await.status, spec::Status::SUCCESS);
}

async fn acquire_and_release(mem: &GuestMemory, ns: &Namespace, crkey: u64) {
    let mut acq = command(nvm::NvmOpcode::RESERVATION_ACQUIRE);
    acq.cdw10 = nvm::Cdw10ReservationAcquire::new().with_rtype(1).into();
    mem.write_plain(DATA, &nvm::ReservationAcquire { crkey, prkey: 0 })
        .unwrap();
    assert_eq!(execute(ns, &acq).await.status, spec::Status::SUCCESS);
    assert_eq!(report(mem, ns, true).await.0.rtype.0, 1);
    let mut rel = command(nvm::NvmOpcode::RESERVATION_RELEASE);
    rel.cdw10 = nvm::Cdw10ReservationRelease::new().with_rtype(1).into();
    mem.write_plain(DATA, &nvm::ReservationRelease { crkey })
        .unwrap();
    assert_eq!(execute(ns, &rel).await.status, spec::Status::SUCCESS);
    assert_eq!(report(mem, ns, false).await.0.rtype.0, 0);
}

// Test: Register, acquire, release, replace, and unregister a PR key.
// Expected: Both report formats and Get Features reflect each state change.
#[async_test]
async fn reservation_lifecycle_is_visible_in_both_report_formats() {
    let (mem, ns) = namespace(true);
    register_key(&mem, &ns, 0, 0x1234, 0, 3).await;
    let mut get = spec::Command::new_zeroed();
    get.cdw10 = spec::Cdw10GetFeatures::new()
        .with_fid(spec::Feature::NVM_RESERVATION_PERSISTENCE.0)
        .into();
    assert_eq!(ns.get_feature(&get).await.unwrap().dw[0], 1);
    for ext in [false, true] {
        let (hdr, key) = report(&mem, &ns, ext).await;
        assert_eq!((u16::from(hdr.regctl), key, hdr.rtype.0), (1, 0x1234, 0));
    }
    acquire_and_release(&mem, &ns, 0x1234).await;
    register_key(&mem, &ns, 0x1234, 0x5678, 2, 2).await;
    assert_eq!(report(&mem, &ns, true).await.1, 0x5678);
    assert_eq!(ns.get_feature(&get).await.unwrap().dw[0], 0);
    register_key(&mem, &ns, 0x5678, 0, 1, 0).await;
    assert_eq!(u16::from(report(&mem, &ns, false).await.0.regctl), 0);
}

fn invalid_reservation_cases() -> Vec<(nvm::NvmOpcode, u32)> {
    vec![
        (
            nvm::NvmOpcode::RESERVATION_REGISTER,
            nvm::Cdw10ReservationRegister::new().with_rrega(7).into(),
        ),
        (
            nvm::NvmOpcode::RESERVATION_REGISTER,
            nvm::Cdw10ReservationRegister::new().with_cptpl(1).into(),
        ),
        (
            nvm::NvmOpcode::RESERVATION_ACQUIRE,
            nvm::Cdw10ReservationAcquire::new()
                .with_iekey(true)
                .with_rtype(1)
                .into(),
        ),
        (
            nvm::NvmOpcode::RESERVATION_ACQUIRE,
            nvm::Cdw10ReservationAcquire::new().with_rtype(0).into(),
        ),
        (
            nvm::NvmOpcode::RESERVATION_ACQUIRE,
            nvm::Cdw10ReservationAcquire::new()
                .with_racqa(7)
                .with_rtype(1)
                .into(),
        ),
        (
            nvm::NvmOpcode::RESERVATION_RELEASE,
            nvm::Cdw10ReservationRelease::new()
                .with_iekey(true)
                .with_rtype(1)
                .into(),
        ),
        (
            nvm::NvmOpcode::RESERVATION_RELEASE,
            nvm::Cdw10ReservationRelease::new().with_rtype(0).into(),
        ),
        (
            nvm::NvmOpcode::RESERVATION_RELEASE,
            nvm::Cdw10ReservationRelease::new().with_rrela(7).into(),
        ),
    ]
}

// Test: Submit invalid reservation actions, types, and IEKEY flags.
// Expected: All fail with Invalid Field without altering the registered key.
#[async_test]
async fn invalid_reservation_controls_preserve_registration() {
    let (mem, ns) = namespace(true);
    register_key(&mem, &ns, 0, 0x48, 0, 0).await;
    for (opcode, cdw10) in invalid_reservation_cases() {
        let req = nvm::ReservationAcquire {
            crkey: 0x48,
            prkey: 0,
        };
        mem.write_plain(DATA, &req).unwrap();
        let mut cmd = command(opcode);
        cmd.cdw10 = cdw10;
        assert_eq!(
            execute(&ns, &cmd).await.status,
            spec::Status::INVALID_FIELD_IN_COMMAND,
            "{opcode:?} {cdw10:#x}"
        );
        assert_eq!(report(&mem, &ns, false).await.1, 0x48);
    }
}

// Test: Issue preempt and preempt-and-abort, then clear the registration.
// Expected: Preempts bump backend generation; clear drops the controller.
#[async_test]
async fn clear_and_preempt_commands_reach_the_reservation_backend() {
    let (mem, ns) = namespace(true);
    for action in [1, 2] {
        register_key(&mem, &ns, 0, 0x48, 0, 0).await;
        let generation = report(&mem, &ns, false).await.0.generation;
        let mut acq = command(nvm::NvmOpcode::RESERVATION_ACQUIRE);
        acq.cdw10 = nvm::Cdw10ReservationAcquire::new()
            .with_racqa(action)
            .with_rtype(1)
            .into();
        let req = nvm::ReservationAcquire {
            crkey: 0x48,
            prkey: 0x48,
        };
        mem.write_plain(DATA, &req).unwrap();
        assert_eq!(execute(&ns, &acq).await.status, spec::Status::SUCCESS);
        assert!(report(&mem, &ns, true).await.0.generation > generation);
        let mut clear = command(nvm::NvmOpcode::RESERVATION_RELEASE);
        clear.cdw10 = nvm::Cdw10ReservationRelease::new().with_rrela(1).into();
        mem.write_plain(DATA, &nvm::ReservationRelease { crkey: 0x48 })
            .unwrap();
        assert_eq!(execute(&ns, &clear).await.status, spec::Status::SUCCESS);
        assert_eq!(u16::from(report(&mem, &ns, false).await.0.regctl), 0);
    }
}

#[derive(inspect::Inspect)]
struct FaultDisk {
    inner: Disk,
    #[inspect(skip)]
    error: Arc<Mutex<Option<DiskError>>>,
}

impl FaultDisk {
    fn check(&self) -> Result<(), DiskError> {
        self.error.lock().take().map_or(Ok(()), Err)
    }
}

impl DiskIo for FaultDisk {
    fn disk_type(&self) -> &str {
        "nvme-test-fault"
    }
    fn sector_count(&self) -> u64 {
        self.inner.sector_count()
    }
    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }
    fn physical_sector_size(&self) -> u32 {
        self.inner.physical_sector_size()
    }
    fn disk_id(&self) -> Option<[u8; 16]> {
        Some([0x47; 16])
    }
    fn is_fua_respected(&self) -> bool {
        self.inner.is_fua_respected()
    }
    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }
    fn unmap_behavior(&self) -> disk_backend::UnmapBehavior {
        self.inner.unmap_behavior()
    }
    async fn read_vectored(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
    ) -> Result<(), DiskError> {
        self.check()?;
        self.inner.read_vectored(buffers, sector).await
    }
    async fn write_vectored(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
        fua: bool,
    ) -> Result<(), DiskError> {
        self.check()?;
        self.inner.write_vectored(buffers, sector, fua).await
    }
    async fn sync_cache(&self) -> Result<(), DiskError> {
        self.check()?;
        self.inner.sync_cache().await
    }
    async fn unmap(
        &self,
        sector: u64,
        count: u64,
        block_level_only: bool,
    ) -> Result<(), DiskError> {
        self.check()?;
        self.inner.unmap(sector, count, block_level_only).await
    }
}

fn fault_error_cases(mem: &GuestMemory) -> Vec<(DiskError, spec::Status)> {
    use MediumErrorDetails as M;
    let mut cases = vec![
        (
            DiskError::ReservationConflict,
            spec::Status::RESERVATION_CONFLICT,
        ),
        (
            DiskError::AbortDueToPreemptAndAbort,
            spec::Status::COMMAND_ABORTED_DUE_TO_PREEMPT_AND_ABORT,
        ),
        (DiskError::IllegalBlock, spec::Status::LBA_OUT_OF_RANGE),
        (
            DiskError::InvalidInput,
            spec::Status::INVALID_FIELD_IN_COMMAND,
        ),
        (
            DiskError::ReadOnly,
            spec::Status::ATTEMPTED_WRITE_TO_READ_ONLY_RANGE,
        ),
        (
            DiskError::UnsupportedEject,
            spec::Status::INVALID_COMMAND_OPCODE,
        ),
        (
            DiskError::Io(std::io::Error::other("injected I/O error")),
            spec::Status::DATA_TRANSFER_ERROR,
        ),
        (
            DiskError::MemoryAccess(guestmem::AccessError::Memory(
                mem.read_at(0x10000, &mut [0]).unwrap_err(),
            )),
            spec::Status::DATA_TRANSFER_ERROR,
        ),
    ];
    for (detail, status) in [
        (
            M::ApplicationTagCheckFailed,
            spec::Status::MEDIA_END_TO_END_APPLICATION_TAG_CHECK_ERROR,
        ),
        (
            M::GuardCheckFailed,
            spec::Status::MEDIA_END_TO_END_GUARD_CHECK_ERROR,
        ),
        (
            M::ReferenceTagCheckFailed,
            spec::Status::MEDIA_END_TO_END_REFERENCE_TAG_CHECK_ERROR,
        ),
        (
            M::UnrecoveredReadError,
            spec::Status::MEDIA_UNRECOVERED_READ_ERROR,
        ),
        (M::WriteFault, spec::Status::MEDIA_WRITE_FAULT),
    ] {
        cases.push((
            DiskError::MediumError(std::io::Error::other("medium error"), detail),
            status,
        ));
    }
    cases
}

async fn check_fault_case(
    mem: &GuestMemory,
    ns: &Namespace,
    error: &Mutex<Option<DiskError>>,
    failure: DiskError,
    expected: spec::Status,
) {
    mem.fill_at(DATA, 0xa5, 512).unwrap();
    *error.lock() = Some(failure);
    let read = command(nvm::NvmOpcode::READ);
    let err = ns.nvm_command(MAX_TRANSFER, &read).await.err().unwrap();
    assert!(!err.to_string().is_empty());
    let st = CommandResult::from(err).completion_status();
    assert_eq!((st.status(), st.dnr()), (expected.0, false));
    assert_eq!(mem.read_plain::<[u8; 512]>(DATA).unwrap(), [0xa5; 512]);
    assert_eq!(execute(ns, &read).await.status, spec::Status::SUCCESS);
    assert_eq!(mem.read_plain::<[u8; 512]>(DATA).unwrap(), [0x79; 512]);
}

// Test: Inject every DiskError variant into a valid namespace read.
// Expected: Each maps to its NVMe status with DNR=0 and retries succeed.
#[async_test]
async fn backend_errors_are_translated_without_poisoning_later_io() {
    let mem = GuestMemory::allocate(0x10000);
    let error = Arc::new(Mutex::new(None));
    let fault = FaultDisk {
        inner: ram_disk(0x10000, false).unwrap(),
        error: error.clone(),
    };
    let ns = Namespace::new(mem.clone(), 1, Disk::new(fault).unwrap());
    mem.fill_at(DATA, 0x79, 512).unwrap();
    let write = command(nvm::NvmOpcode::WRITE);
    assert_eq!(execute(&ns, &write).await.status, spec::Status::SUCCESS);
    for (failure, expected) in fault_error_cases(&mem) {
        check_fault_case(&mem, &ns, &error, failure, expected).await;
    }
    let mut raw = [0u8; size_of::<nvm::NamespaceIdentificationDescriptor>()];
    ns.namespace_id_descriptor(&mut raw);
    let desc = nvm::NamespaceIdentificationDescriptor::read_from_bytes(&raw).unwrap();
    assert_eq!(desc.nid, [0x47; 16]);
}

// IGNORED: Reservation report writes the full header into a four-byte PRP
// range, panicking in PagedRange::subrange instead of truncating the response.
//
// Test: Read a reservation report with space for only its first dword.
// Expected: The command returns a successful truncated report without touching
//       the bytes following the requested transfer.
#[async_test]
#[ignore = "product regression: short reservation report panics"]
async fn short_reservation_report_respects_requested_transfer_length() {
    let (mem, ns) = namespace(true);
    mem.fill_at(DATA, 0xa5, 64).unwrap();
    let cmd = command(nvm::NvmOpcode::RESERVATION_REPORT);
    assert_eq!(execute(&ns, &cmd).await.status, spec::Status::SUCCESS);
    let mut suffix = [0; 60];
    mem.read_at(DATA + 4, &mut suffix).unwrap();
    assert_eq!(suffix, [0xa5; 60]);
}
