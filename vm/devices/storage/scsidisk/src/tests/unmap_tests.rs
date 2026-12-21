// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for SCSI UNMAP dispatch, chunking, bounds, and error handling.

use super::extra_helpers::TrackedDisk;
use super::extra_helpers::TrackedDiskState;
use crate::SimpleScsiDisk;
use crate::scsi;
use disk_backend::Disk;
use disk_backend::UnmapBehavior;
use guestmem::GuestMemory;
use pal_async::async_test;
use parking_lot::Mutex;
use scsi_buffers::OwnedRequestBuffers;
use scsi_core::AsyncScsiDisk;
use scsi_core::Request;
use scsi_core::ScsiResult;
use scsidisk_resources::DiskParameters;
use std::sync::Arc;
use test_with_tracing::test;

fn configured_disk(
    sectors: u64,
    read_only: bool,
    behavior: UnmapBehavior,
    fail: bool,
) -> (SimpleScsiDisk, Arc<Mutex<TrackedDiskState>>) {
    let (mut backing, state) = TrackedDisk::new(512, 4096, sectors, read_only, false);
    backing.unmap_behavior = behavior;
    backing.fail_unmap = fail;
    (
        SimpleScsiDisk::new(
            Disk::new(backing).unwrap(),
            DiskParameters {
                unmap: Some(true),
                ..Default::default()
            },
        ),
        state,
    )
}

fn parameter_list(ranges: &[(u64, u32)]) -> Vec<u8> {
    let mut bytes = vec![0; 8 + ranges.len() * 16];
    let length = bytes.len();
    bytes[..2].copy_from_slice(&((length - 2) as u16).to_be_bytes());
    bytes[2..4].copy_from_slice(&((length - 8) as u16).to_be_bytes());
    for (index, &(start, count)) in ranges.iter().enumerate() {
        let offset = 8 + index * 16;
        bytes[offset..offset + 8].copy_from_slice(&start.to_be_bytes());
        bytes[offset + 8..offset + 12].copy_from_slice(&count.to_be_bytes());
    }
    bytes
}

async fn execute_unmap(
    disk: &SimpleScsiDisk,
    parameters: &[u8],
    allocation: u16,
    flags: u32,
) -> ScsiResult {
    let memory = GuestMemory::allocate(parameters.len().max(4096));
    memory.write_at(0, parameters).unwrap();
    let buffers = OwnedRequestBuffers::linear(0, parameters.len(), false);
    let mut cdb = [0; 16];
    cdb[0] = 0x42;
    cdb[7..9].copy_from_slice(&allocation.to_be_bytes());
    let result = disk
        .execute_scsi(
            &buffers.buffer(&memory),
            &Request {
                cdb,
                srb_flags: flags,
            },
        )
        .await;
    let mut actual = vec![0; parameters.len()];
    memory.read_at(0, &mut actual).unwrap();
    assert_eq!(
        actual, parameters,
        "UNMAP must not overwrite its parameter list"
    );
    result
}

async fn check_high_lba_unmap(sector_size: u32) {
    let start = (1u64 << 40) + 3;
    let chunk = u32::MAX / sector_size;
    let count = chunk + 3;
    let capacity = start + u64::from(count) + 8;
    let (mut backing, state) = TrackedDisk::new(sector_size, 4096, capacity, false, false);
    backing.unmap_behavior = UnmapBehavior::Unspecified;
    let disk = SimpleScsiDisk::new(
        Disk::new(backing).unwrap(),
        DiskParameters {
            unmap: Some(true),
            ..Default::default()
        },
    );
    let parameters = parameter_list(&[(start, count), (capacity - 1, 1)]);
    let result = execute_unmap(
        &disk,
        &parameters,
        parameters.len() as u16,
        scsi::SRB_FLAGS_BLOCK_LEVEL_ONLY,
    )
    .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD);
    assert_eq!(result.srb_status, scsi::srb::SrbStatus::SUCCESS);
    assert!(result.sense_data.is_none());
    assert_eq!(result.tx, 0);
    assert_eq!(
        state.lock().unmap_calls,
        [
            (start, u64::from(chunk), true),
            (start + u64::from(chunk), 3, true),
            (capacity - 1, 1, true),
        ],
        "sector size {sector_size}"
    );
}

// Test: Submit multiple UNMAP descriptors with each block-level flag.
// Expected: Nonempty ranges dispatch in order with original flag and tx=0.
#[async_test]
async fn unmap_dispatches_nonempty_descriptors_in_order_and_forwards_block_level_flag() {
    for (flags, block_level_only) in [(0, false), (scsi::SRB_FLAGS_BLOCK_LEVEL_ONLY, true)] {
        let (disk, state) = configured_disk(64, false, UnmapBehavior::Unspecified, false);
        let parameters = parameter_list(&[(3, 4), (12, 0), (21, 5)]);
        let result = execute_unmap(&disk, &parameters, parameters.len() as u16, flags).await;
        assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD);
        assert_eq!(result.srb_status, scsi::srb::SrbStatus::SUCCESS);
        assert_eq!(result.tx, 0);
        assert_eq!(
            state.lock().unmap_calls,
            [(3, 4, block_level_only), (21, 5, block_level_only)]
        );
    }
}

// Test: Submit empty lists and zero-length descriptors around valid ranges.
// Expected: Empty work succeeds as no-op without blocking nonempty ranges.
#[async_test]
async fn empty_lists_and_zero_length_descriptors_are_noops() {
    for (ranges, expected) in [
        (vec![], vec![]),
        (vec![(0, 0)], vec![]),
        (vec![(10, 0), (3, 4), (20, 0)], vec![(3, 4, false)]),
    ] {
        let (disk, state) = configured_disk(64, false, UnmapBehavior::Unspecified, false);
        let parameters = parameter_list(&ranges);
        let result = execute_unmap(&disk, &parameters, parameters.len() as u16, 0).await;
        assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD);
        assert_eq!(result.tx, 0);
        assert_eq!(state.lock().unmap_calls, expected);
    }
}

// Test: Submit mismatched CDB allocation, list, and descriptor lengths.
// Expected: Malformed lists fail as illegal requests with zero backend calls.
#[async_test]
async fn malformed_parameter_lengths_never_reach_the_backend() {
    let valid = parameter_list(&[(3, 4)]);
    let mut wrong_data_length = valid.clone();
    wrong_data_length[..2].copy_from_slice(&0u16.to_be_bytes());
    let mut wrong_descriptor_length = valid.clone();
    wrong_descriptor_length[2..4].copy_from_slice(&0u16.to_be_bytes());
    for (parameters, allocation) in [
        (vec![0; 7], 7),
        (valid.clone(), 0),
        (valid.clone(), 23),
        (valid, 25),
        (wrong_data_length, 24),
        (wrong_descriptor_length, 24),
    ] {
        let (disk, state) = configured_disk(64, false, UnmapBehavior::Unspecified, false);
        let result = execute_unmap(&disk, &parameters, allocation, 0).await;
        assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
        assert_eq!(result.srb_status, scsi::srb::SrbStatus::INVALID_REQUEST);
        assert_eq!(result.tx, 0);
        assert_eq!(
            result.sense_data.unwrap().header.sense_key,
            scsi::SenseKey::ILLEGAL_REQUEST
        );
        assert!(state.lock().unmap_calls.is_empty());
    }
}

// Test: Submit descriptors starting beyond or crossing the final sector.
// Expected: ILLEGAL BLOCK returns without dispatching any backend UNMAP.
#[async_test]
async fn out_of_range_descriptors_are_rejected_without_backend_calls() {
    for range in [(64, 0), (64, 1), (63, 2), (0, 65), (u64::MAX, 1)] {
        let (disk, state) = configured_disk(64, false, UnmapBehavior::Unspecified, false);
        let parameters = parameter_list(&[range]);
        let result = execute_unmap(&disk, &parameters, parameters.len() as u16, 0).await;
        assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
        assert_eq!(result.tx, 0);
        let sense = result.sense_data.unwrap();
        assert_eq!(sense.header.sense_key, scsi::SenseKey::ILLEGAL_REQUEST);
        assert_eq!(
            sense.additional_sense_code,
            scsi::AdditionalSenseCode::ILLEGAL_BLOCK
        );
        assert!(state.lock().unmap_calls.is_empty());
    }
}

// Test: Put an invalid descriptor between two valid UNMAP descriptors.
// Expected: Only the valid prefix dispatches; bad and later ranges do not.
#[async_test]
async fn invalid_later_descriptor_stops_further_dispatch() {
    let (disk, state) = configured_disk(64, false, UnmapBehavior::Unspecified, false);
    let parameters = parameter_list(&[(3, 4), (63, 2), (21, 5)]);
    let result = execute_unmap(&disk, &parameters, parameters.len() as u16, 0).await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    assert_eq!(
        result.sense_data.unwrap().additional_sense_code,
        scsi::AdditionalSenseCode::ILLEGAL_BLOCK
    );
    assert_eq!(state.lock().unmap_calls, [(3, 4, false)]);
}

// Test: Exceed the backend 32-bit byte-length limit in one UNMAP descriptor.
// Expected: Adjacent subranges cover exact sectors with no gaps or overlap.
#[async_test]
async fn large_unmap_is_split_into_exact_adjacent_subranges() {
    let (disk, state) = configured_disk(20_000_000, false, UnmapBehavior::Unspecified, false);
    let parameters = parameter_list(&[(2, 8_388_610)]);
    let result = execute_unmap(&disk, &parameters, parameters.len() as u16, 0).await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD);
    assert_eq!(result.tx, 0);
    assert_eq!(
        state.lock().unmap_calls,
        [(2, 8_388_607, false), (8_388_609, 3, false)]
    );
}

// Test: Inject backend UNMAP failures across a multi-descriptor request.
// Expected: Best-effort discard dispatches all ranges and returns GOOD.
#[async_test]
async fn best_effort_backend_failures_do_not_stop_later_unmaps() {
    let (disk, state) = configured_disk(64, false, UnmapBehavior::Unspecified, true);
    let parameters = parameter_list(&[(3, 4), (21, 5)]);
    let result = execute_unmap(&disk, &parameters, parameters.len() as u16, 0).await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD);
    assert_eq!(result.srb_status, scsi::srb::SrbStatus::SUCCESS);
    assert_eq!(state.lock().unmap_calls, [(3, 4, false), (21, 5, false)]);
}

// Test: Send UNMAP to read-only media and to an ignored-discard backend.
// Expected: Read-only reports WRITE PROTECT; ignored discard is a GOOD no-op.
#[async_test]
async fn read_only_and_ignored_backends_have_distinct_unmap_results() {
    for (read_only, behavior) in [
        (true, UnmapBehavior::Unspecified),
        (false, UnmapBehavior::Ignored),
    ] {
        let (disk, state) = configured_disk(64, read_only, behavior, false);
        let parameters = parameter_list(&[(3, 4)]);
        let result = execute_unmap(&disk, &parameters, parameters.len() as u16, 0).await;
        if read_only {
            assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
            let sense = result.sense_data.unwrap();
            assert_eq!(sense.header.sense_key, scsi::SenseKey::DATA_PROTECT);
            assert_eq!(
                sense.additional_sense_code,
                scsi::AdditionalSenseCode::WRITE_PROTECT
            );
        } else {
            assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD);
        }
        assert_eq!(result.tx, 0);
        assert!(state.lock().unmap_calls.is_empty());
    }
}

// Test: Place a valid UNMAP parameter list entirely outside guest memory.
// Expected: Typed INVALID_REQUEST returns without dispatching a discard.
#[async_test]
async fn unmap_parameter_memory_fault_does_not_dispatch() {
    let (disk, state) = configured_disk(64, false, UnmapBehavior::Unspecified, false);
    let memory = GuestMemory::allocate(4096);
    let buffers = OwnedRequestBuffers::linear(8192, 24, false);
    let mut cdb = [0; 16];
    cdb[0] = 0x42;
    cdb[7..9].copy_from_slice(&24u16.to_be_bytes());
    let result = disk
        .execute_scsi(&buffers.buffer(&memory), &Request { cdb, srb_flags: 0 })
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    assert_eq!(result.srb_status, scsi::srb::SrbStatus::INVALID_REQUEST);
    assert_eq!(result.tx, 0);
    assert!(state.lock().unmap_calls.is_empty());
}

// Test: Split high-LBA UNMAP requests on 512B and 4KiB disks + final sector.
// Expected: High LBA bits and sector-sized chunk boundaries stay exact.
#[async_test]
async fn high_lba_unmap_chunking_preserves_sector_units_and_capacity_boundary() {
    for sector_size in [512u32, 4096] {
        check_high_lba_unmap(sector_size).await;
    }
}
