// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::PAGE_SIZE64;
use crate::prp::PrpRange;
use crate::spec;
use crate::tests::controller_tests::instantiate_and_build_admin_queue;
use crate::tests::controller_tests::wait_for_msi;
use crate::tests::test_helpers::read_completion_from_queue;
use crate::tests::test_helpers::test_memory;
use crate::tests::test_helpers::write_command_to_queue;
use disklayer_ram::ram_disk;
use guestmem::GuestMemory;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pci_core::test_helpers::TestPciInterruptController;
use test_with_tracing::test;
use user_driver::backoff::Backoff;
use vmcore::device_state::ChangeDeviceState;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

const CQ_BASE: u64 = 0x0;
const SQ_BASE: u64 = 0x1000;
const DOORBELL_BUFFER_BASE: u64 = 0x2000;
const EVT_IDX_BUFFER_BASE: u64 = 0x3000;
const DCQ_BASE: u64 = 0x4000;
const DSQ_BASE: u64 = 0x5000;

/// Sets up an admin queue with a single command to configure the shadow doorbells.  Leaves the
/// admin queue tail at 1, if create_dq_pair is false, 3 otherwise.
async fn setup_shadow_doorbells(
    driver: DefaultDriver,
    cq_buf: &PrpRange,
    sq_buf: &PrpRange,
    gm: &GuestMemory,
    int_controller: &TestPciInterruptController,
    dq_bases: Option<(u64, u64)>,
) -> crate::NvmeController {
    // Build a controller with 64 entries in the admin queue (just so that the ASQ fits in one page).
    let mut nvmec = instantiate_and_build_admin_queue(
        cq_buf,
        64,
        sq_buf,
        64,
        true,
        Some(int_controller),
        driver.clone(),
        gm,
    )
    .await;

    let mut slot = 0;
    if let Some((cq_base, sq_base)) = dq_bases {
        let mut command = spec::Command::new_zeroed();
        command
            .cdw0
            .set_opcode(spec::AdminOpcode::CREATE_IO_COMPLETION_QUEUE.0);
        command.cdw10 = spec::Cdw10CreateIoQueue::new()
            .with_qid(1)
            .with_qsize_z(16)
            .into();
        command.cdw11 = spec::Cdw11CreateIoCompletionQueue::new()
            .with_pc(true)
            .with_ien(false)
            .with_iv(0)
            .into();
        command.dptr[0] = cq_base;
        command.cdw0.set_cid(10);

        write_command_to_queue(gm, sq_buf, slot, &command);
        // Ring the admin queue doorbell.  Doorbell base is 0x1000.
        nvmec
            .write_bar0(0x1000, (slot as u32 + 1).as_bytes())
            .unwrap();
        wait_for_msi(driver.clone(), int_controller, 1000, 0xfeed0000, 0x1111).await;
        let cqe = read_completion_from_queue(gm, cq_buf, slot);
        assert_eq!(cqe.cid, 10);
        assert_eq!(
            cqe.status.status(),
            spec::Status::SUCCESS.status_code() as u16
        );

        slot += 1;
        let mut command = spec::Command::new_zeroed();
        command
            .cdw0
            .set_opcode(spec::AdminOpcode::CREATE_IO_SUBMISSION_QUEUE.0);
        command.cdw10 = spec::Cdw10CreateIoQueue::new()
            .with_qid(1)
            .with_qsize_z(16)
            .into();
        command.cdw11 = spec::Cdw11CreateIoSubmissionQueue::new()
            .with_pc(true)
            .with_qprio(0)
            .with_cqid(1)
            .into();
        command.dptr[0] = sq_base;
        command.cdw0.set_cid(11);

        write_command_to_queue(gm, sq_buf, slot, &command);
        nvmec
            .write_bar0(0x1000, (slot as u32 + 1).as_bytes())
            .unwrap();
        wait_for_msi(driver.clone(), int_controller, 1000, 0xfeed0000, 0x1111).await;
        let cqe = read_completion_from_queue(gm, cq_buf, slot);
        assert_eq!(cqe.cid, 11);
        assert_eq!(
            cqe.status.status(),
            spec::Status::SUCCESS.status_code() as u16
        );

        slot += 1;
    }

    let mut command = spec::Command::new_zeroed();
    command
        .cdw0
        .set_opcode(spec::AdminOpcode::DOORBELL_BUFFER_CONFIG.0);
    command.dptr[0] = DOORBELL_BUFFER_BASE;
    command.dptr[1] = EVT_IDX_BUFFER_BASE;

    write_command_to_queue(gm, sq_buf, slot, &command);

    // Update the shadow doorbell, so that uninitialized (or zeroed) memory
    // doesn't get immediately misinterpreted as a doorbell value.
    let new_sq_db = slot as u32 + 1;
    gm.write_plain::<u32>(DOORBELL_BUFFER_BASE, &new_sq_db)
        .unwrap();
    nvmec.write_bar0(0x1000, new_sq_db.as_bytes()).unwrap();

    wait_for_msi(driver.clone(), int_controller, 1000, 0xfeed0000, 0x1111).await;

    let cqe = read_completion_from_queue(gm, cq_buf, slot);
    assert_eq!(
        cqe.status.status(),
        spec::Status::SUCCESS.status_code() as u16
    );

    nvmec
}

// Test: Configure shadow doorbells through an admin command.
// Expected: The successful completion copies the current admin tail to shadow RAM.
#[async_test]
async fn test_setup_shadow_doorbells(driver: DefaultDriver) {
    let cq_buf = PrpRange::new(vec![CQ_BASE], 0, PAGE_SIZE64).unwrap();
    let sq_buf = PrpRange::new(vec![SQ_BASE], 0, PAGE_SIZE64).unwrap();
    let _sdb_buf = PrpRange::new(vec![DOORBELL_BUFFER_BASE], 0, PAGE_SIZE64).unwrap();
    let _evt_idx_buf = PrpRange::new(vec![EVT_IDX_BUFFER_BASE], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();

    setup_shadow_doorbells(driver.clone(), &cq_buf, &sq_buf, &gm, &int_controller, None).await;
    assert_eq!(gm.read_plain::<u32>(DOORBELL_BUFFER_BASE).unwrap(), 1);
}

// Test: Perform a full device reset after configuring shadow doorbells.
// Expected: Later MMIO doorbells do not overwrite the former shadow buffer.
#[async_test]
async fn test_reset_shadow_doorbells(driver: DefaultDriver) {
    let cq_buf = PrpRange::new(vec![CQ_BASE], 0, PAGE_SIZE64).unwrap();
    let sq_buf = PrpRange::new(vec![SQ_BASE], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();

    let mut nvmec =
        setup_shadow_doorbells(driver, &cq_buf, &sq_buf, &gm, &int_controller, None).await;

    ChangeDeviceState::reset(&mut nvmec).await;

    let shadow_value = 0x1234;
    gm.write_plain::<u32>(DOORBELL_BUFFER_BASE, &shadow_value)
        .unwrap();
    nvmec.write_bar0(0x1000, 0x5678_u32.as_bytes()).unwrap();

    assert_eq!(
        gm.read_plain::<u32>(DOORBELL_BUFFER_BASE).unwrap(),
        shadow_value
    );
}

// Test: Disable/re-enable a controller after configuring shadow doorbells.
// Expected: Fresh admin commands complete without touching the old shadow buffers.
#[async_test]
async fn test_controller_reset_shadow_doorbells(driver: DefaultDriver) {
    let cq_buf = PrpRange::new(vec![CQ_BASE], 0, PAGE_SIZE64).unwrap();
    let sq_buf = PrpRange::new(vec![SQ_BASE], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();
    let mut backoff = Backoff::new(&driver);

    let mut nvmec =
        setup_shadow_doorbells(driver.clone(), &cq_buf, &sq_buf, &gm, &int_controller, None).await;

    let mut cc = 0;
    nvmec.read_bar0(0x14, cc.as_mut_bytes()).unwrap();
    cc &= !1;
    nvmec.write_bar0(0x14, cc.as_bytes()).unwrap();
    let mut reset = false;
    for _ in 0..5 {
        let mut csts = 0;
        nvmec.read_bar0(0x1c, csts.as_mut_bytes()).unwrap();
        if !spec::Csts::from(csts).rdy() {
            reset = true;
            break;
        }
        backoff.back_off().await;
    }
    assert!(reset);

    const SENTINEL: u64 = 0x0123_4567_89ab_cdef;
    gm.write_plain::<u64>(DOORBELL_BUFFER_BASE, &SENTINEL)
        .unwrap();
    gm.write_plain::<u64>(EVT_IDX_BUFFER_BASE, &SENTINEL)
        .unwrap();
    gm.fill_at(CQ_BASE, 0, PAGE_SIZE64 as usize).unwrap();

    cc |= 1;
    nvmec.write_bar0(0x14, cc.as_bytes()).unwrap();
    let mut ready = false;
    for _ in 0..5 {
        let mut csts = 0;
        nvmec.read_bar0(0x1c, csts.as_mut_bytes()).unwrap();
        if spec::Csts::from(csts).rdy() {
            ready = true;
            break;
        }
        backoff.back_off().await;
    }
    assert!(ready);

    let mut identify = spec::Command::new_zeroed();
    identify.cdw0.set_opcode(spec::AdminOpcode::IDENTIFY.0);
    identify.cdw0.set_cid(0x3456);
    identify.cdw10 = spec::Cdw10Identify::new()
        .with_cns(spec::Cns::CONTROLLER.0)
        .into();
    identify.dptr[0] = 0x6000;
    write_command_to_queue(&gm, &sq_buf, 0, &identify);
    nvmec.write_bar0(0x1000, 1_u32.as_bytes()).unwrap();
    wait_for_msi(driver, &int_controller, 1000, 0xfeed0000, 0x1111).await;
    let completion = read_completion_from_queue(&gm, &cq_buf, 0);
    assert_eq!(
        (completion.cid, completion.sqid, completion.sqhd),
        (0x3456, 0, 1)
    );
    assert_eq!(completion.status.status(), spec::Status::SUCCESS.0);
    let id: spec::IdentifyController = gm.read_plain(0x6000).unwrap();
    assert_eq!((id.vid, id.ver), (0x1414, 0x0002_0000));

    assert_eq!(
        gm.read_plain::<u64>(DOORBELL_BUFFER_BASE).unwrap(),
        SENTINEL
    );
    assert_eq!(gm.read_plain::<u64>(EVT_IDX_BUFFER_BASE).unwrap(), SENTINEL);
}

// Test: Submit Identify after updating the admin shadow tail.
// Expected: The command completes with its payload and EventIdx catches up.
#[async_test]
async fn test_setup_sq_ring_with_shadow(driver: DefaultDriver) {
    let cq_buf = PrpRange::new(vec![CQ_BASE], 0, PAGE_SIZE64).unwrap();
    let sq_buf = PrpRange::new(vec![SQ_BASE], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();
    let mut backoff = Backoff::new(&driver);

    // Check that the old value was 0, just to be sure.
    let sdb = gm.read_plain::<u32>(DOORBELL_BUFFER_BASE).unwrap();
    assert_eq!(sdb, 0);

    let mut nvmec =
        setup_shadow_doorbells(driver.clone(), &cq_buf, &sq_buf, &gm, &int_controller, None).await;

    let sdb = gm.read_plain::<u32>(DOORBELL_BUFFER_BASE).unwrap();
    // The doorbell value should be current (one admin queue command has been
    // issued).
    assert_eq!(sdb, 1);

    /* From the NVMe Spec (ver. 2.0a):
    B.5 Updating Controller Doorbell Properties using a Shadow Doorbell Buffer

    B.5.1. Shadow Doorbell Buffer Overview
    Controllers that support the Doorbell Buffer Config command are typically emulated controllers where this
    feature is used to enhance the performance of host software running in Virtual Machines. If supported by
    the controller, host software may enable Shadow Doorbell buffers by submitting the Doorbell Buffer Config
    command (refer to section 5.8).

    After the completion of the Doorbell Buffer Config command, host software shall submit commands by
    updating the appropriate entry in the Shadow Doorbell buffer instead of updating the controller's
    corresponding doorbell property. If updating an entry in the Shadow Doorbell buffer changes the value from
    being less than or equal to the value of the corresponding EventIdx buffer entry to being greater than that
    value, then the host shall also update the controller's corresponding doorbell property to match the value
    of that entry in the Shadow Doorbell buffer. Queue wrap conditions shall be taken into account in all
    comparisons in this paragraph.

    The controller may read from the Shadow Doorbell buffer and update the EventIdx buffer at any time (e.g.,
    before the host writes to the controller's doorbell property).

    B.5.2. Example Algorithm for Controller Doorbell Property Updates
    Host software may use modular arithmetic where the modulus is the queue depth to decide if the controller
    doorbell property should be updated, specifically:

    • Compute X as the new doorbell value minus the corresponding EventIdx value, modulo queue
      depth; and
    • Compute Y as the new doorbell value minus the old doorbell value in the shadow doorbell buffer,
      also modulo queue depth.

    If X is less than or equal to Y, the controller doorbell property should be updated with the new doorbell
    value.
    */

    // First, put one command into the SQ and check the EVT_IDX value.

    let mut entry = spec::Command::new_zeroed();
    entry.cdw0.set_opcode(spec::AdminOpcode::IDENTIFY.0);
    entry.cdw0.set_cid(0x4567);
    let cdw10 = spec::Cdw10Identify::new().with_cns(spec::Cns::CONTROLLER.0);
    entry.cdw10 = u32::from(cdw10);
    entry.dptr[0] = 0x6000;
    write_command_to_queue(&gm, &sq_buf, 1, &entry);

    let new_sq_db = 2u32;
    // Update the shadow.
    gm.write_plain::<u32>(DOORBELL_BUFFER_BASE, &new_sq_db)
        .unwrap();

    // Ring the admin queue doorbell.
    nvmec.write_bar0(0x1000, new_sq_db.as_bytes()).unwrap();
    wait_for_msi(driver.clone(), &int_controller, 1000, 0xfeed0000, 0x1111).await;
    let completion = read_completion_from_queue(&gm, &cq_buf, 1);
    assert_eq!(
        (completion.cid, completion.sqid, completion.sqhd),
        (0x4567, 0, 2)
    );
    assert_eq!(completion.status.status(), spec::Status::SUCCESS.0);
    let id: spec::IdentifyController = gm.read_plain(0x6000).unwrap();
    assert_eq!((id.vid, id.ver), (0x1414, 0x0002_0000));

    for _ in 0..100 {
        if gm.read_plain::<u32>(EVT_IDX_BUFFER_BASE).unwrap() == new_sq_db {
            break;
        }
        backoff.back_off().await;
    }
    let sq_evt_idx = gm.read_plain::<u32>(EVT_IDX_BUFFER_BASE).unwrap();
    assert_eq!(sq_evt_idx, new_sq_db);
}

// Test: Write/read a RAM namespace using shadow doorbells on an I/O queue.
// Expected: Both matching completions succeed and the entire sector round-trips.
#[async_test]
async fn test_update_data_queues_with_shadow_doorbells(driver: DefaultDriver) {
    let cq_buf = PrpRange::new(vec![CQ_BASE], 0, PAGE_SIZE64).unwrap();
    let sq_buf = PrpRange::new(vec![SQ_BASE], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();
    let mut backoff = Backoff::new(&driver);

    let mut nvmec = setup_shadow_doorbells(
        driver.clone(),
        &cq_buf,
        &sq_buf,
        &gm,
        &int_controller,
        Some((DCQ_BASE, DSQ_BASE)),
    )
    .await;
    nvmec
        .client()
        .add_namespace(1, ram_disk(4096, false).unwrap())
        .await
        .unwrap();
    let io_sq = PrpRange::new(vec![DSQ_BASE], 0, PAGE_SIZE64).unwrap();
    let io_cq = PrpRange::new(vec![DCQ_BASE], 0, PAGE_SIZE64).unwrap();
    for (slot, opcode) in [spec::nvm::NvmOpcode::WRITE, spec::nvm::NvmOpcode::READ]
        .into_iter()
        .enumerate()
    {
        gm.fill_at(0x6000, if slot == 0 { 0x79 } else { 0xa5 }, 512)
            .unwrap();
        let mut command = spec::Command::new_zeroed();
        command.cdw0.set_opcode(opcode.0);
        command.cdw0.set_cid(0x500 + slot as u16);
        command.nsid = 1;
        command.dptr[0] = 0x6000;
        write_command_to_queue(&gm, &io_sq, slot, &command);
        let tail = slot as u32 + 1;
        gm.write_plain(DOORBELL_BUFFER_BASE + 8, &tail).unwrap();
        nvmec.write_bar0(0x1008, tail.as_bytes()).unwrap();
        let mut completed = None;
        for _ in 0..100 {
            let entry = read_completion_from_queue(&gm, &io_cq, slot);
            if entry.status.phase() {
                completed = Some(entry);
                break;
            }
            backoff.back_off().await;
        }
        let entry = completed.expect("shadow-doorbell I/O did not complete");
        assert_eq!(
            (entry.cid, entry.sqid, entry.sqhd),
            (0x500 + slot as u16, 1, tail as u16)
        );
        assert_eq!(entry.status.status(), spec::Status::SUCCESS.0);
        assert_eq!((entry.dw0, entry.dw1, entry.status.dnr()), (0, 0, false));
        assert_eq!(gm.read_plain::<[u8; 512]>(0x6000).unwrap(), [0x79; 512]);
        gm.write_plain(DOORBELL_BUFFER_BASE + 12, &tail).unwrap();
        nvmec.write_bar0(0x100c, tail.as_bytes()).unwrap();
    }
}
