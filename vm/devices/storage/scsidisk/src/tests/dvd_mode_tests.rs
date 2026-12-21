// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for DVD MODE SENSE(10) and MODE SELECT(10) pages and errors.

use super::extra_helpers::check_response;
use super::test_helpers::new_scsi_dvd;
use crate::scsi;
use crate::scsidvd::SimpleScsiDvd;
use guestmem::GuestMemory;
use pal_async::async_test;
use scsi_buffers::OwnedRequestBuffers;
use scsi_core::AsyncScsiDisk;
use scsi_core::Request;
use test_with_tracing::test;

fn pages() -> Vec<Vec<u8>> {
    let mut recovery = vec![0; 12];
    recovery[..2].copy_from_slice(&[1, 10]);
    let mut power = vec![0; 12];
    power[..2].copy_from_slice(&[0x1a, 10]);
    vec![
        recovery,
        power,
        vec![0x1d, 10, 0, 0, 0, 0, 0, 5, 0, 20, 0, 10],
    ]
}

async fn check_dvd_mode_select_ok(dvd: &SimpleScsiDvd, data: &[u8]) {
    let memory = GuestMemory::allocate(4096);
    let mut expected = [0xa5; 256];
    expected[16..16 + data.len()].copy_from_slice(data);
    memory.write_at(0, &expected).unwrap();
    let offset = if data.is_empty() { 0 } else { 16 };
    let buffers = OwnedRequestBuffers::linear(offset, data.len(), false);
    let mut cdb = [0; 16];
    cdb[0] = 0x55;
    cdb[1] = 0x10;
    cdb[7..9].copy_from_slice(&(data.len() as u16).to_be_bytes());
    let result = dvd
        .execute_scsi(&buffers.buffer(&memory), &Request { cdb, srb_flags: 0 })
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD);
    assert_eq!(result.srb_status, scsi::srb::SrbStatus::SUCCESS);
    assert_eq!(result.tx, 0);
    let mut actual = [0; 256];
    memory.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, expected);
}

async fn check_dvd_mode_select_err(
    dvd: &SimpleScsiDvd,
    length: u8,
    flags: u8,
    page: u8,
    expected_status: scsi::srb::SrbStatus,
) {
    let memory = GuestMemory::allocate(4096);
    let mut expected = [0xa5; 256];
    expected[16..36].fill(0);
    expected[24] = page;
    expected[25] = 10;
    memory.write_at(0, &expected).unwrap();
    let buffers = OwnedRequestBuffers::linear(16, 20, false);
    let mut cdb = [0; 16];
    cdb[0] = 0x55;
    cdb[1] = flags;
    cdb[8] = length;
    let result = dvd
        .execute_scsi(&buffers.buffer(&memory), &Request { cdb, srb_flags: 0 })
        .await;
    assert_eq!(
        result.scsi_status,
        scsi::ScsiStatus::CHECK_CONDITION,
        "{cdb:?}"
    );
    assert_eq!(result.srb_status, expected_status, "{cdb:?}");
    assert_eq!(result.tx, 0);
    let mut actual = [0; 256];
    memory.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, expected);
}

// Test: Request recovery, power, inactivity, and all DVD mode pages.
// Expected: Mode headers, timeouts, order, and truncation match wire format.
#[async_test]
async fn dvd_mode_sense_returns_exact_individual_and_combined_pages() {
    let (dvd, _) = new_scsi_dvd(2048, 2048, 1024, false);
    let mut cases = pages();
    cases.push(pages().into_iter().flatten().collect());
    for (code, body) in [1, 0x1a, 0x1d, 0x3f].into_iter().zip(cases) {
        let mut expected = vec![0; 8];
        expected[1] = (body.len() + 6) as u8;
        expected.extend(body);
        for page_control in [0, 0x80] {
            for allocation in [0, 1, 7, 8, 9, expected.len() - 1, expected.len(), 128] {
                let mut cdb = [0; 16];
                cdb[0] = 0x5a;
                cdb[2] = code | page_control;
                cdb[7..9].copy_from_slice(&(allocation as u16).to_be_bytes());
                check_response(&dvd, cdb, 128, &expected[..allocation.min(expected.len())]).await;
            }
        }
    }
}

// Test: Select each supported DVD mode page, empty, and header-only lists.
// Expected: Accepted input stays intact and default mode pages are unchanged.
#[async_test]
async fn dvd_mode_select_accepts_supported_pages_without_modifying_parameters() {
    let (dvd, _) = new_scsi_dvd(2048, 2048, 1024, false);
    let mut parameters = vec![vec![], vec![0; 8]];
    parameters.extend(pages().into_iter().map(|page| {
        let mut data = vec![0; 8];
        data.extend(page);
        data
    }));
    for data in parameters {
        check_dvd_mode_select_ok(&dvd, &data).await;
    }
    let mut cdb = [0; 16];
    cdb[0] = 0x5a;
    cdb[2] = 0x3f;
    cdb[8] = 128;
    let mut expected = vec![0, 42, 0, 0, 0, 0, 0, 0];
    expected.extend(pages().into_iter().flatten());
    check_response(&dvd, cdb, 128, &expected).await;
}

// Test: Supply truncated, saved, unsupported, and overrun DVD MODE SELECT.
// Expected: Typed errors transfer zero and keep parameter bytes intact.
#[async_test]
async fn invalid_dvd_mode_select_parameters_are_rejected_without_writes() {
    let (dvd, _) = new_scsi_dvd(2048, 2048, 1024, false);
    let cases = [
        (1, 0x10, 1, scsi::srb::SrbStatus::ERROR),
        (7, 0x10, 1, scsi::srb::SrbStatus::ERROR),
        (9, 0x10, 1, scsi::srb::SrbStatus::ERROR),
        (19, 0x10, 1, scsi::srb::SrbStatus::ERROR),
        (20, 0x11, 1, scsi::srb::SrbStatus::ERROR),
        (20, 0x10, 0xff, scsi::srb::SrbStatus::INVALID_REQUEST),
        (21, 0x10, 1, scsi::srb::SrbStatus::DATA_OVERRUN),
    ];
    for (length, flags, page, expected_status) in cases {
        check_dvd_mode_select_err(&dvd, length, flags, page, expected_status).await;
    }
}

// Test: Request saved or unsupported DVD mode pages, or buffer overrun.
// Expected: Invalid/saved-page and overrun failures preserve guest memory.
#[async_test]
async fn invalid_dvd_mode_sense_requests_preserve_guest_memory() {
    let (dvd, _) = new_scsi_dvd(2048, 2048, 1024, false);
    for (page, allocation, expected_status) in [
        (0xc1, 128, scsi::srb::SrbStatus::ERROR),
        (0x2a, 128, scsi::srb::SrbStatus::ERROR),
        (1, 129, scsi::srb::SrbStatus::DATA_OVERRUN),
    ] {
        let memory = GuestMemory::allocate(4096);
        memory.write_at(0, &[0xa5; 256]).unwrap();
        let buffers = OwnedRequestBuffers::linear(16, 128, true);
        let mut cdb = [0; 16];
        cdb[0] = 0x5a;
        cdb[2] = page;
        cdb[8] = allocation;
        let result = dvd
            .execute_scsi(&buffers.buffer(&memory), &Request { cdb, srb_flags: 0 })
            .await;
        assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
        assert_eq!(result.srb_status, expected_status);
        assert_eq!(result.tx, 0);
        let mut actual = [0; 256];
        memory.read_at(0, &mut actual).unwrap();
        assert_eq!(actual, [0xa5; 256]);
    }
}
