// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Admin queue, identify, log page, BAR0, shared CQ, and reset drain tests.

use super::controller_tests::instantiate_and_build_admin_queue;
use super::controller_tests::wait_for_msi;
use super::test_helpers::TestNvmeMmioRegistration;
use super::test_helpers::read_completion_from_queue;
use super::test_helpers::test_memory;
use super::test_helpers::write_command_to_queue;
use crate::NvmeController;
use crate::NvmeControllerCaps;
use crate::PAGE_SIZE64;
use crate::prp::PrpRange;
use crate::spec;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use disk_backend::Disk;
use disk_backend::DiskError;
use disk_backend::DiskIo;
use disklayer_ram::ram_disk;
use guestmem::GuestMemory;
use guid::Guid;
use pal_async::DefaultDriver;
use pal_async::async_test;
use parking_lot::Mutex;
use pci_core::bus_range::AssignedBusRange;
use pci_core::dma::DmaTarget;
use pci_core::msi::MsiConnection;
use pci_core::test_helpers::TestPciInterruptController;
use scsi_buffers::RequestBuffers;
use user_driver::backoff::Backoff;
use vmcore::device_state::ChangeDeviceState;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

fn instantiate_controller(driver: DefaultDriver, gm: &GuestMemory) -> NvmeController {
    let mut mmio_reg = TestNvmeMmioRegistration {};
    let vm_task_driver = &VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let msi_conn = MsiConnection::new();
    let dma_target = DmaTarget::new(AssignedBusRange::new(), 0, gm.clone(), &msi_conn);
    NvmeController::new(
        vm_task_driver,
        &dma_target,
        &mut mmio_reg,
        NvmeControllerCaps {
            msix_count: 64,
            max_io_queues: 64,
            subsystem_id: Guid::new_random(),
        },
    )
}

struct Controller {
    device: NvmeController,
    mem: GuestMemory,
    asq: PrpRange,
    acq: PrpRange,
    interrupts: TestPciInterruptController,
    driver: DefaultDriver,
    slot: u32,
}

impl Controller {
    async fn new(driver: DefaultDriver) -> Self {
        let acq = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
        let asq = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
        let mem = test_memory();
        let interrupts = TestPciInterruptController::new();
        let device = instantiate_and_build_admin_queue(
            &acq,
            64,
            &asq,
            64,
            true,
            Some(&interrupts),
            driver.clone(),
            &mem,
        )
        .await;
        Self {
            device,
            mem,
            asq,
            acq,
            interrupts,
            driver,
            slot: 0,
        }
    }

    async fn send(
        &mut self,
        mut command: spec::Command,
        expected: spec::Status,
    ) -> spec::Completion {
        assert!(self.slot < 63, "admin submission queue overrun");
        command.cdw0.set_cid(0x700 + self.slot as u16);
        write_command_to_queue(&self.mem, &self.asq, self.slot as usize, &command);
        self.device
            .write_bar0(0x1000, (self.slot + 1).as_bytes())
            .unwrap();
        wait_for_msi(
            self.driver.clone(),
            &self.interrupts,
            1000,
            0xfeed0000,
            0x1111,
        )
        .await;
        let cqe = read_completion_from_queue(&self.mem, &self.acq, self.slot as usize);
        assert_eq!(cqe.cid, command.cdw0.cid());
        assert_eq!(cqe.status.status(), expected.0, "{command:?}");
        assert_eq!((cqe.sqid, cqe.sqhd), (0, self.slot as u16 + 1));
        assert!(cqe.status.phase() && cqe.dw1 == 0);
        self.slot += 1;
        self.device
            .write_bar0(0x1004, self.slot.as_bytes())
            .unwrap();
        cqe
    }

    async fn poll_io_completion(&self, cq_slot: usize) -> spec::Completion {
        let mut backoff = Backoff::new(&self.driver);
        let addr = 0x4000 + (cq_slot * size_of::<spec::Completion>()) as u64;
        for _ in 0..100 {
            let entry: spec::Completion = self.mem.read_plain(addr).unwrap();
            if entry.status.phase() {
                return entry;
            }
            backoff.back_off().await;
        }
        panic!("timed out waiting for I/O completion at slot {cq_slot}");
    }

    async fn wait_rdy(&mut self, expected: bool) {
        let mut backoff = Backoff::new(&self.driver);
        for _ in 0..100 {
            if spec::Csts::from(register(&mut self.device, 0x1c)).rdy() == expected {
                return;
            }
            backoff.back_off().await;
        }
        assert_eq!(
            spec::Csts::from(register(&mut self.device, 0x1c)).rdy(),
            expected
        );
    }
}

fn command(opcode: spec::AdminOpcode) -> spec::Command {
    let mut command = spec::Command::new_zeroed();
    command.cdw0.set_opcode(opcode.0);
    command.dptr[0] = 0x8000;
    command
}

fn create_cq(qid: u16, size: u16, pc: bool, vector: u16) -> spec::Command {
    let mut command = command(spec::AdminOpcode::CREATE_IO_COMPLETION_QUEUE);
    command.cdw10 = spec::Cdw10CreateIoQueue::new()
        .with_qid(qid)
        .with_qsize_z(size)
        .into();
    command.cdw11 = spec::Cdw11CreateIoCompletionQueue::new()
        .with_pc(pc)
        .with_ien(true)
        .with_iv(vector)
        .into();
    command.dptr[0] = 0x4000;
    command
}

fn create_sq(qid: u16, cqid: u16, size: u16, pc: bool) -> spec::Command {
    let mut command = command(spec::AdminOpcode::CREATE_IO_SUBMISSION_QUEUE);
    command.cdw10 = spec::Cdw10CreateIoQueue::new()
        .with_qid(qid)
        .with_qsize_z(size)
        .into();
    command.cdw11 = spec::Cdw11CreateIoSubmissionQueue::new()
        .with_pc(pc)
        .with_cqid(cqid)
        .into();
    command.dptr[0] = 0x5000;
    command
}

fn delete(opcode: spec::AdminOpcode, qid: u16) -> spec::Command {
    let mut command = command(opcode);
    command.cdw10 = spec::Cdw10DeleteIoQueue::new().with_qid(qid).into();
    command
}

fn queue_validation_sequence() -> Vec<(spec::Command, spec::Status)> {
    use spec::AdminOpcode as Op;
    use spec::Status as St;
    vec![
        (create_cq(0, 7, true, 1), St::INVALID_QUEUE_IDENTIFIER),
        (create_cq(65, 7, true, 1), St::INVALID_QUEUE_IDENTIFIER),
        (create_cq(1, 0, true, 1), St::INVALID_QUEUE_SIZE),
        (create_cq(1, u16::MAX, true, 1), St::INVALID_QUEUE_SIZE),
        (create_cq(1, 7, false, 1), St::INVALID_FIELD_IN_COMMAND),
        (create_cq(1, 7, true, 64), St::INVALID_INTERRUPT_VECTOR),
        (create_sq(1, 1, 7, true), St::COMPLETION_QUEUE_INVALID),
        (create_cq(1, 7, true, 1), St::SUCCESS),
        (create_cq(1, 7, true, 1), St::INVALID_QUEUE_IDENTIFIER),
        (create_sq(0, 1, 7, true), St::INVALID_QUEUE_IDENTIFIER),
        (create_sq(65, 1, 7, true), St::INVALID_QUEUE_IDENTIFIER),
        (create_sq(1, 0, 7, true), St::COMPLETION_QUEUE_INVALID),
        (create_sq(1, 2, 7, true), St::COMPLETION_QUEUE_INVALID),
        (create_sq(1, 1, 0, true), St::INVALID_QUEUE_SIZE),
        (create_sq(1, 1, u16::MAX, true), St::INVALID_QUEUE_SIZE),
        (create_sq(1, 1, 7, false), St::INVALID_FIELD_IN_COMMAND),
        (create_sq(1, 1, 7, true), St::SUCCESS),
        (create_sq(1, 1, 7, true), St::INVALID_QUEUE_IDENTIFIER),
        (
            delete(Op::DELETE_IO_COMPLETION_QUEUE, 1),
            St::INVALID_QUEUE_DELETION,
        ),
        (
            delete(Op::DELETE_IO_SUBMISSION_QUEUE, 0),
            St::INVALID_QUEUE_IDENTIFIER,
        ),
        (
            delete(Op::DELETE_IO_SUBMISSION_QUEUE, 2),
            St::INVALID_QUEUE_IDENTIFIER,
        ),
        (delete(Op::DELETE_IO_SUBMISSION_QUEUE, 1), St::SUCCESS),
        (
            delete(Op::DELETE_IO_SUBMISSION_QUEUE, 1),
            St::INVALID_QUEUE_IDENTIFIER,
        ),
        (delete(Op::DELETE_IO_COMPLETION_QUEUE, 1), St::SUCCESS),
        (
            delete(Op::DELETE_IO_COMPLETION_QUEUE, 1),
            St::INVALID_QUEUE_IDENTIFIER,
        ),
        (
            delete(Op::DELETE_IO_COMPLETION_QUEUE, 0),
            St::INVALID_QUEUE_IDENTIFIER,
        ),
        (create_cq(1, 7, true, 1), St::SUCCESS),
        (create_sq(1, 1, 7, true), St::SUCCESS),
    ]
}

// Test: Validate CQ/SQ creation, duplicate, dependency, and deletion errors.
// Expected: Rejected commands return exact statuses and QIDs remain reusable.
#[async_test]
async fn queue_validation_and_identifier_reuse(driver: DefaultDriver) {
    let mut c = Controller::new(driver).await;
    for (cmd, status) in queue_validation_sequence() {
        c.send(cmd, status).await;
    }
}

async fn check_identify_cns(c: &mut Controller, cns: spec::Cns) {
    let mut cmd = command(spec::AdminOpcode::IDENTIFY);
    cmd.cdw10 = spec::Cdw10Identify::new().with_cns(cns.0).into();
    cmd.nsid = 2;
    c.send(cmd, spec::Status::SUCCESS).await;
    if cns == spec::Cns::NAMESPACE {
        let id: spec::nvm::IdentifyNamespace = c.mem.read_plain(0x8000).unwrap();
        assert_eq!((id.nsze, id.lbaf[0].lbads()), (128, 9));
    } else {
        let id: spec::nvm::NamespaceIdentificationDescriptor = c.mem.read_plain(0x8000).unwrap();
        assert_eq!(
            (id.nidt, id.nidl),
            (spec::nvm::NamespaceIdentifierType::NSGUID.0, 16)
        );
    }
    c.mem.fill_at(0x8000, 0xa5, 4096).unwrap();
    cmd.nsid = 3;
    c.send(cmd, spec::Status::SUCCESS).await;
    assert_eq!(c.mem.read_plain::<[u8; 4096]>(0x8000).unwrap(), [0; 4096]);
    for invalid in [0, crate::MAX_NSID + 1] {
        cmd.nsid = invalid;
        c.send(cmd, spec::Status::INVALID_NAMESPACE_OR_FORMAT).await;
    }
}

async fn check_active_ns_cursors(c: &mut Controller) {
    for (cursor, expected) in [(0, [2, 7, 0]), (2, [7, 0, 0]), (7, [0, 0, 0])] {
        let mut cmd = command(spec::AdminOpcode::IDENTIFY);
        cmd.nsid = cursor;
        cmd.cdw10 = spec::Cdw10Identify::new()
            .with_cns(spec::Cns::ACTIVE_NAMESPACES.0)
            .into();
        c.send(cmd, spec::Status::SUCCESS).await;
        assert_eq!(c.mem.read_plain::<[u32; 3]>(0x8000).unwrap(), expected);
    }
}

// Test: Identify sparse active, inactive, and invalid namespaces and CNS codes.
// Expected: Active cursors, descriptors, and zero-filled inactive pages match.
#[async_test]
async fn identify_sparse_namespaces_and_descriptors(driver: DefaultDriver) {
    let mut c = Controller::new(driver).await;
    let disk = ram_disk(0x10000, false).unwrap();
    for nsid in [2, 7] {
        c.device
            .client()
            .add_namespace(nsid, disk.clone())
            .await
            .unwrap();
    }
    check_active_ns_cursors(&mut c).await;
    check_identify_cns(&mut c, spec::Cns::NAMESPACE).await;
    check_identify_cns(&mut c, spec::Cns::DESCRIPTOR_NAMESPACE).await;
    for (cns, nsid, status) in [
        (
            spec::Cns::ACTIVE_NAMESPACES.0,
            0xffff_fffe,
            spec::Status::INVALID_NAMESPACE_OR_FORMAT,
        ),
        (0xff, 0, spec::Status::INVALID_FIELD_IN_COMMAND),
    ] {
        let mut cmd = command(spec::AdminOpcode::IDENTIFY);
        cmd.cdw10 = spec::Cdw10Identify::new().with_cns(cns).into();
        cmd.nsid = nsid;
        c.send(cmd, status).await;
    }
}

async fn check_short_log_page(c: &mut Controller, lid: spec::LogPageIdentifier) {
    c.mem.fill_at(0x8000, 0xa5, 128).unwrap();
    let mut cmd = command(spec::AdminOpcode::GET_LOG_PAGE);
    cmd.cdw10 = spec::Cdw10GetLogPage::new()
        .with_lid(lid.0)
        .with_numdl_z(15)
        .into();
    c.send(cmd, spec::Status::SUCCESS).await;
    let bytes = c.mem.read_plain::<[u8; 128]>(0x8000).unwrap();
    assert_eq!(
        (&bytes[..64], &bytes[64..]),
        (&[0; 64][..], &[0xa5; 64][..])
    );
}

// Test: Read short controller logs, consume changed namespaces, test bad LID.
// Expected: Short reads preserve tail sentinel; list clears once read.
#[async_test]
async fn logs_respect_transfer_size_and_consume_namespace_changes(driver: DefaultDriver) {
    let mut c = Controller::new(driver).await;
    check_short_log_page(&mut c, spec::LogPageIdentifier::ERROR_INFORMATION).await;
    check_short_log_page(&mut c, spec::LogPageIdentifier::FIRMWARE_SLOT_INFORMATION).await;
    for nsid in [2, 7] {
        let disk = ram_disk(0x10000, false).unwrap();
        c.device.client().add_namespace(nsid, disk).await.unwrap();
    }
    let mut changed = command(spec::AdminOpcode::GET_LOG_PAGE);
    changed.cdw10 = spec::Cdw10GetLogPage::new()
        .with_lid(spec::LogPageIdentifier::CHANGED_NAMESPACE_LIST.0)
        .with_numdl_z(1023)
        .into();
    c.send(changed, spec::Status::SUCCESS).await;
    let mut ids: [u32; 3] = c.mem.read_plain(0x8000).unwrap();
    ids[..2].sort();
    assert_eq!(ids, [2, 7, 0]);
    c.send(changed, spec::Status::SUCCESS).await;
    assert_eq!(c.mem.read_plain::<[u8; 4096]>(0x8000).unwrap(), [0; 4096]);
    changed.cdw10 = spec::Cdw10GetLogPage::new().with_lid(0xff).into();
    c.send(changed, spec::Status::INVALID_LOG_PAGE).await;
}

fn feature_cmd(opcode: spec::AdminOpcode, fid: u8, cdw11: u32) -> spec::Command {
    let mut cmd = command(opcode);
    cmd.cdw10 = spec::Cdw10SetFeatures::new().with_fid(fid).into();
    cmd.cdw11 = cdw11;
    cmd
}

// Test: Negotiate queue counts and reject changes after creating an I/O CQ.
// Expected: Counts clamp to limits; post-CQ Set Features returns sequence err.
#[async_test]
async fn number_of_queues_feature_clamps_and_rejects_post_cq_change(driver: DefaultDriver) {
    let mut c = Controller::new(driver).await;
    let noq = spec::Feature::NUMBER_OF_QUEUES.0;
    let bad = spec::Cdw11FeatureNumberOfQueues::new()
        .with_nsq_z(u16::MAX)
        .into();
    let bad_cmd = feature_cmd(spec::AdminOpcode::SET_FEATURES, noq, bad);
    c.send(bad_cmd, spec::Status::INVALID_FIELD_IN_COMMAND)
        .await;
    let max = spec::Cdw11FeatureNumberOfQueues::new()
        .with_nsq_z(127)
        .with_ncq_z(127)
        .into();
    let set = feature_cmd(spec::AdminOpcode::SET_FEATURES, noq, max);
    assert_eq!(
        c.send(set, spec::Status::SUCCESS).await.dw0,
        (63 << 16) | 63
    );
    c.send(create_cq(1, 7, true, 1), spec::Status::SUCCESS)
        .await;
    c.send(set, spec::Status::COMMAND_SEQUENCE_ERROR).await;
    let get = feature_cmd(spec::AdminOpcode::GET_FEATURES, noq, 0);
    assert_eq!(
        c.send(get, spec::Status::SUCCESS).await.dw0,
        (63 << 16) | 63
    );
}

// Test: Exercise VWC feature, unknown features/opcodes, and Abort command.
// Expected: VWC stays 1, unknown IDs fail cleanly, and Abort returns DW0=1.
#[async_test]
async fn vwc_unknown_features_and_abort_return_expected_results(driver: DefaultDriver) {
    let mut c = Controller::new(driver).await;
    let vwc = spec::Feature::VOLATILE_WRITE_CACHE.0;
    let set_vwc = feature_cmd(spec::AdminOpcode::SET_FEATURES, vwc, 0);
    let get_vwc = feature_cmd(spec::AdminOpcode::GET_FEATURES, vwc, 0);
    c.send(set_vwc, spec::Status::SUCCESS).await;
    assert_eq!(c.send(get_vwc, spec::Status::SUCCESS).await.dw0, 1);
    let bad_set = feature_cmd(spec::AdminOpcode::SET_FEATURES, 0xff, 0);
    let bad_get = feature_cmd(spec::AdminOpcode::GET_FEATURES, 0xff, 0);
    c.send(bad_set, spec::Status::INVALID_FIELD_IN_COMMAND)
        .await;
    c.send(bad_get, spec::Status::INVALID_FIELD_IN_COMMAND)
        .await;
    let bad_op = command(spec::AdminOpcode(0xff));
    c.send(bad_op, spec::Status::INVALID_COMMAND_OPCODE).await;
    let abort = command(spec::AdminOpcode::ABORT);
    assert_eq!(c.send(abort, spec::Status::SUCCESS).await.dw0, 1);
}

fn register(device: &mut NvmeController, offset: u64) -> u32 {
    let mut value = 0u32;
    device.read_bar0(offset, value.as_mut_bytes()).unwrap();
    value
}

#[derive(inspect::Inspect)]
struct GatedWriteDisk {
    inner: Disk,
    #[inspect(skip)]
    gate: Mutex<Option<(mesh::OneshotSender<()>, mesh::OneshotReceiver<()>)>>,
}

impl DiskIo for GatedWriteDisk {
    fn disk_type(&self) -> &str {
        "nvme-test-gated-write"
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
        self.inner.disk_id()
    }
    fn unmap_behavior(&self) -> disk_backend::UnmapBehavior {
        self.inner.unmap_behavior()
    }
    fn is_fua_respected(&self) -> bool {
        self.inner.is_fua_respected()
    }
    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }
    async fn read_vectored(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
    ) -> Result<(), DiskError> {
        self.inner.read_vectored(buffers, sector).await
    }
    async fn write_vectored(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
        fua: bool,
    ) -> Result<(), DiskError> {
        let gate = self.gate.lock().take();
        if let Some((entered, release)) = gate {
            entered.send(());
            release.await.unwrap();
        }
        self.inner.write_vectored(buffers, sector, fua).await
    }
    async fn sync_cache(&self) -> Result<(), DiskError> {
        self.inner.sync_cache().await
    }
    async fn unmap(
        &self,
        sector: u64,
        count: u64,
        block_level_only: bool,
    ) -> Result<(), DiskError> {
        self.inner.unmap(sector, count, block_level_only).await
    }
}

fn reg_pair(device: &mut NvmeController, offset: u64) -> (u32, u32) {
    (register(device, offset), register(device, offset + 4))
}

// Test: Exercise split 64-bit queue base registers and interrupt mask aliases.
// Expected: Low bits mask off, upper halves persist, and INTMS/INTMC agree.
#[async_test]
async fn split_address_registers_and_interrupt_mask_aliases(driver: DefaultDriver) {
    let mem = test_memory();
    let mut device = instantiate_controller(driver, &mem);
    for offset in [0x28, 0x30] {
        device
            .write_bar0(offset, 0x1234_5678u64.as_bytes())
            .unwrap();
        assert_eq!(register(&mut device, offset), 0x1234_5000);
        device.write_bar0(offset + 4, 0x87u32.as_bytes()).unwrap();
        assert_eq!(reg_pair(&mut device, offset), (0x1234_5000, 0x87));
        device
            .write_bar0(offset, 0x5555_ffffu32.as_bytes())
            .unwrap();
        assert_eq!(reg_pair(&mut device, offset), (0x5555_f000, 0x87));
    }
    device.write_bar0(0x0c, 5u32.as_bytes()).unwrap();
    device.write_bar0(0x0c, 2u32.as_bytes()).unwrap();
    assert_eq!(register(&mut device, 0x0c), 7);
    device.write_bar0(0x10, 2u32.as_bytes()).unwrap();
    assert_eq!(reg_pair(&mut device, 0x0c), (5, 5));
    for offset in [0x18, 0x20, 0x38, 0x3c, 0x40, 0x44, 0x48] {
        assert_eq!(register(&mut device, offset), 0);
    }
}

fn assert_bar0_err(res: IoResult, expected: IoError) {
    match res {
        IoResult::Err(err) => assert_eq!(
            std::mem::discriminant(&err),
            std::mem::discriminant(&expected)
        ),
        other => panic!("expected {expected:?}, got {other:?}"),
    }
}

// Test: Issue invalid BAR0 widths, alignments, offsets, and doorbell sizes.
// Expected: Each returns its exact IoError while valid writes still succeed.
#[async_test]
async fn invalid_register_accesses_leave_valid_accesses_usable(driver: DefaultDriver) {
    let mem = test_memory();
    let mut dev = instantiate_controller(driver, &mem);
    assert_bar0_err(dev.read_bar0(0, &mut [0; 2]), IoError::InvalidAccessSize);
    assert_bar0_err(dev.write_bar0(0x28, &[0; 2]), IoError::InvalidAccessSize);
    assert_bar0_err(dev.read_bar0(1, &mut [0; 4]), IoError::UnalignedAccess);
    assert_bar0_err(dev.write_bar0(0x29, &[0; 4]), IoError::UnalignedAccess);
    assert_bar0_err(dev.read_bar0(8, &mut [0; 8]), IoError::InvalidAccessSize);
    assert_bar0_err(dev.write_bar0(8, &[0; 8]), IoError::InvalidAccessSize);
    for offset in [0xffc, 0x1001, 0x1000 + (0x10000 << 2)] {
        assert_bar0_err(dev.write_bar0(offset, &[0; 4]), IoError::InvalidRegister);
    }
    assert_bar0_err(dev.read_bar0(0xffc, &mut [0; 4]), IoError::InvalidRegister);
    assert_bar0_err(dev.write_bar0(0x1000, &[0; 8]), IoError::InvalidAccessSize);
    dev.write_bar0(0x24, 0x0007_0007u32.as_bytes()).unwrap();
    assert_eq!(register(&mut dev, 0x24), 0x0007_0007);
}

// Test: Reset controller, trigger invalid CC formats, and request shutdown.
// Expected: Reset zeroes regs, bad CC sets CFS, and shutdown sets SHST=2.
#[async_test]
async fn reset_and_configuration_failures_are_reported_in_registers(driver: DefaultDriver) {
    let mut c = Controller::new(driver.clone()).await;
    c.device.write_bar0(0x0c, u32::MAX.as_bytes()).unwrap();
    c.device.reset().await;
    for offset in [0x14, 0x1c, 0x24, 0x28, 0x2c, 0x30, 0x34, 0x0c] {
        assert_eq!(register(&mut c.device, offset), 0);
    }
    for config in [
        spec::Cc::new().with_css(1),
        spec::Cc::new().with_ams(2),
        spec::Cc::new().with_en(true).with_iocqes(5),
        spec::Cc::new().with_en(true).with_iosqes(7),
    ] {
        let mut device = instantiate_controller(driver.clone(), &c.mem);
        device
            .write_bar0(0x14, u32::from(config).as_bytes())
            .unwrap();
        assert!(spec::Csts::from(register(&mut device, 0x1c)).cfs());
    }
    c.device
        .write_bar0(0x14, u32::from(spec::Cc::new().with_shn(1)).as_bytes())
        .unwrap();
    assert_eq!(spec::Csts::from(register(&mut c.device, 0x1c)).shst(), 2);
}

fn submit_io(
    c: &mut Controller,
    qid: u16,
    sq_addr: u64,
    slot: usize,
    opcode: spec::nvm::NvmOpcode,
    cid: u16,
    buffer: u64,
    lba: u32,
    nlb_z: u16,
) {
    let mut cmd = spec::Command::new_zeroed();
    cmd.cdw0.set_opcode(opcode.0);
    cmd.cdw0.set_cid(cid);
    cmd.nsid = 1;
    cmd.dptr[0] = buffer;
    cmd.cdw10 = lba;
    cmd.cdw12 = spec::nvm::Cdw12ReadWrite::new().with_nlb_z(nlb_z).into();
    c.mem
        .write_plain(sq_addr + (slot * size_of::<spec::Command>()) as u64, &cmd)
        .unwrap();
    c.device
        .write_bar0(0x1000 + u64::from(qid) * 8, (slot as u32 + 1).as_bytes())
        .unwrap();
}

async fn run_shared_cq_round(c: &mut Controller, slot: usize, opcode: spec::nvm::NvmOpcode) {
    let queues = [
        (1u16, 0x5000u64, 0x8000u64, 0x37u8),
        (2, 0x6000, 0x9000, 0xb9),
    ];
    for (qid, addr, buf, val) in queues {
        let fill = if opcode == spec::nvm::NvmOpcode::WRITE {
            val
        } else {
            0xa5
        };
        c.mem.fill_at(buf, fill, 512).unwrap();
        submit_io(c, qid, addr, slot, opcode, 42, buf, u32::from(qid - 1), 0);
    }
    let mut completed = Vec::new();
    for index in slot * 2..slot * 2 + 2 {
        let entry = c.poll_io_completion(index).await;
        assert_eq!(
            (entry.cid, entry.status.status(), entry.sqhd),
            (42, spec::Status::SUCCESS.0, slot as u16 + 1)
        );
        completed.push(entry.sqid);
    }
    completed.sort_unstable();
    assert_eq!(completed, [1, 2]);
    c.device
        .write_bar0(0x100c, (slot as u32 * 2 + 2).as_bytes())
        .unwrap();
}

async fn create_shared_cq_pair(c: &mut Controller) {
    let disk = ram_disk(4096, false).unwrap();
    c.device.client().add_namespace(1, disk).await.unwrap();
    c.send(create_cq(1, 7, true, 1), spec::Status::SUCCESS)
        .await;
    for (qid, addr) in [(1, 0x5000), (2, 0x6000)] {
        let mut cmd = create_sq(qid, 1, 7, true);
        cmd.dptr[0] = addr;
        c.send(cmd, spec::Status::SUCCESS).await;
    }
}

// Test: Share one CQ across two SQs using the same CID, then delete SQ 1.
// Expected: Completions carry each SQID and surviving SQ 2 stays usable.
#[async_test]
async fn shared_completion_queue_preserves_submission_identity(driver: DefaultDriver) {
    let mut c = Controller::new(driver).await;
    create_shared_cq_pair(&mut c).await;
    run_shared_cq_round(&mut c, 0, spec::nvm::NvmOpcode::WRITE).await;
    run_shared_cq_round(&mut c, 1, spec::nvm::NvmOpcode::READ).await;
    assert_eq!(c.mem.read_plain::<[u8; 512]>(0x8000).unwrap(), [0x37; 512]);
    assert_eq!(c.mem.read_plain::<[u8; 512]>(0x9000).unwrap(), [0xb9; 512]);
    let del = delete(spec::AdminOpcode::DELETE_IO_SUBMISSION_QUEUE, 1);
    c.send(del, spec::Status::SUCCESS).await;
    let peer_before = c.mem.read_plain::<[u8; 512]>(0x8000).unwrap();
    c.mem.fill_at(0x9000, 0xa5, 512).unwrap();
    let op = spec::nvm::NvmOpcode::READ;
    submit_io(&mut c, 2, 0x6000, 2, op, 42, 0x9000, 1, 0);
    let e = c.poll_io_completion(4).await;
    assert_eq!((e.cid, e.sqid, e.sqhd), (42, 2, 3));
    assert_eq!(
        (e.status.status(), e.dw0, e.dw1, e.status.dnr()),
        (spec::Status::SUCCESS.0, 0, 0, false)
    );
    assert_eq!(c.mem.read_plain::<[u8; 512]>(0x9000).unwrap(), [0xb9; 512]);
    assert_eq!(c.mem.read_plain::<[u8; 512]>(0x8000).unwrap(), peer_before);
}

async fn reenable_fresh_io_pair(c: &mut Controller) {
    for addr in [0, 0x1000, 0x4000, 0x5000] {
        c.mem.fill_at(addr, 0, 4096).unwrap();
    }
    c.slot = 0;
    c.device.write_bar0(0x14, 1u32.as_bytes()).unwrap();
    c.wait_rdy(true).await;
    c.send(create_cq(1, 7, true, 1), spec::Status::SUCCESS)
        .await;
    c.send(create_sq(1, 1, 7, true), spec::Status::SUCCESS)
        .await;
}

async fn start_gated_write(c: &mut Controller) -> mesh::OneshotSender<()> {
    let ((entered_tx, entered_rx), (release_tx, release_rx)) = (mesh::oneshot(), mesh::oneshot());
    let disk = GatedWriteDisk {
        inner: ram_disk(4096, false).unwrap(),
        gate: Mutex::new(Some((entered_tx, release_rx))),
    };
    c.device
        .client()
        .add_namespace(1, Disk::new(disk).unwrap())
        .await
        .unwrap();
    c.send(create_cq(1, 7, true, 1), spec::Status::SUCCESS)
        .await;
    c.send(create_sq(1, 1, 7, true), spec::Status::SUCCESS)
        .await;
    c.mem.fill_at(0x8000, 0x5a, 512).unwrap();
    let wr = spec::nvm::NvmOpcode::WRITE;
    submit_io(c, 1, 0x5000, 0, wr, 0x5678, 0x8000, 0, 0);
    entered_rx.await.unwrap();
    release_tx
}

// Test: Disable controller while an accepted write is gated, then re-enable.
// Expected: Reset drains the write and fresh queues read back full payload.
#[async_test]
async fn controller_reset_drains_accepted_write_before_fresh_queues(driver: DefaultDriver) {
    let mut c = Controller::new(driver).await;
    let release_tx = start_gated_write(&mut c).await;
    c.device.write_bar0(0x14, 0u32.as_bytes()).unwrap();
    assert!(spec::Csts::from(register(&mut c.device, 0x1c)).rdy());
    release_tx.send(());
    c.wait_rdy(false).await;
    reenable_fresh_io_pair(&mut c).await;
    c.mem.fill_at(0x9000, 0xa5, 1024).unwrap();
    let rd = spec::nvm::NvmOpcode::READ;
    submit_io(&mut c, 1, 0x5000, 0, rd, 0x6789, 0x9000, 0, 1);
    let e = c.poll_io_completion(0).await;
    assert_eq!(
        (e.cid, e.sqid, e.sqhd, e.status.status()),
        (0x6789, 1, 1, spec::Status::SUCCESS.0)
    );
    assert_eq!(c.mem.read_plain::<[u8; 512]>(0x9000).unwrap(), [0x5a; 512]);
    assert_eq!(c.mem.read_plain::<[u8; 512]>(0x9200).unwrap(), [0; 512]);
}
