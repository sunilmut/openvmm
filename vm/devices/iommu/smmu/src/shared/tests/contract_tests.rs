// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::spec::events::EventId;
use crate::spec::events::EvtEntry;
use iommu_common::IommuTranslator;
use std::cell::Cell;
use test_with_tracing::test;

const GUEST_MEM_SIZE: usize = 0x60_0000;
const THREE_PAGES: usize = 0x3000;
const NONCONTIGUOUS_PAGE_OFFSET: u64 = 0x2000;
const CROSS_PAGE_IOVA: u64 = 0xff0;
const CROSS_PAGE_LEN: usize = 32;
const GUARD_FILL: u8 = 0x5a;

const EVTQ_SENTINEL: u8 = 0xa5;
const EVTQ_WINDOW_LEN: usize = EvtEntry::SIZE * 2;
const EVTQ_FLAGS_RNW: u8 = 1 << 3;

const SID_BASE_OFFSET: u32 = 0x100;
const BUS1_SID: u32 = 0x100;
const BUS2_SID: u32 = 0x200;
const BUS3_SID: u32 = 0x300;
const TRANSLATED_SID: u32 = 0x200;
const BYPASS_SID: u32 = 0x201;
const ABORT_SID: u32 = 0x202;

const DMA_OFFSET: u64 = 0x80;
const TRANSLATED_RID: u16 = 0x100;
const BYPASS_RID: u16 = 0x101;
const VALID_IOVA: u64 = 0x34;
const FAULT_IOVA: u64 = 0x1234;
const BYPASS_IOVA: u64 = 0x400;
const TRANSLATED_BYTE: u8 = 0x73;
const BYPASS_BYTE: u8 = 0xcc;
const TRANSLATED_TAG: u32 = 0xbeef;
const BYPASS_TAG: u32 = 0xcafe;

const MSI_VALID_IOVA: u64 = 0x58;
const MSI_BYPASS_IOVA: u64 = 0x1040;
const MSI_REPAIRED_GPA_OFFSET: u64 = NONCONTIGUOUS_PAGE_OFFSET + (FAULT_IOVA & 0xfff);
const MSI_PRIMARY_RID: u32 = 0xabcd_0100;
const MSI_ABORT_RID: u32 = 0xabcd_0102;
const MSI_PEER_RID: u32 = 0xf00d_0101;
const MSI_DATA_PRIMARY: u32 = 0x1234_5678;
const MSI_DATA_FAULT: u32 = 0x8765_4321;
const MSI_DATA_PEER: u32 = 0xdead_beef;
const MSI_DATA_DROPPED: u32 = 0xffff_ffff;

fn setup_streams_mem(translated_sid: u32, bypass_sid: u32, abort_sid: u32) -> GuestMemory {
    let gm = GuestMemory::allocate(GUEST_MEM_SIZE);
    setup_translation(&gm, translated_sid);
    write_ste(&gm, bypass_sid, &make_bypass_ste());
    write_ste(&gm, abort_sid, &make_abort_ste());
    gm.write_at(EVTQ_BASE, &[EVTQ_SENTINEL; EVTQ_WINDOW_LEN])
        .unwrap();
    gm
}

fn map_l3_entry(gm: &GuestMemory, index: u64, gpa: u64) {
    write_pt_desc(gm, PT_L3_BASE + index * 8, page_desc(gpa));
}

fn read_u8(gm: &GuestMemory, gpa: u64) -> u8 {
    gm.read_plain::<u8>(gpa).unwrap()
}

fn read_bytes4(gm: &GuestMemory, gpa: u64) -> [u8; 4] {
    gm.read_plain::<[u8; 4]>(gpa).unwrap()
}

fn read_evtq_window(gm: &GuestMemory) -> [u8; EVTQ_WINDOW_LEN] {
    gm.read_plain::<[u8; EVTQ_WINDOW_LEN]>(EVTQ_BASE).unwrap()
}

fn expected_evtq_with_fault(sid: u32, iova: u64, write: bool) -> [u8; EVTQ_WINDOW_LEN] {
    let mut expected = [EVTQ_SENTINEL; EVTQ_WINDOW_LEN];
    expected[..EvtEntry::SIZE].fill(0);
    expected[0] = EventId::F_TRANSLATION.0;
    expected[4..8].copy_from_slice(&sid.to_le_bytes());
    expected[12] = if write { 0 } else { EVTQ_FLAGS_RNW };
    expected[16..24].copy_from_slice(&iova.to_le_bytes());
    expected
}

// Test: Write across adjacent IOVAs mapped to noncontiguous physical pages.
// Expected: Only the translated spans change; the physical hole and guards
//           remain intact, and reading through the wrapper returns the payload.
#[test]
fn cross_page_write_preserves_physical_hole_and_guards() {
    let gm = GuestMemory::allocate(GUEST_MEM_SIZE);
    setup_translation(&gm, expected_sid());
    map_l3_entry(&gm, 1, DATA_GPA + NONCONTIGUOUS_PAGE_OFFSET);
    let mut expected = [GUARD_FILL; THREE_PAGES];
    gm.write_at(DATA_GPA, &expected).unwrap();
    let state = make_shared_state(&gm);
    let bus = make_bus_range();
    let (dma, _) = device_context(&state, bus, TEST_STREAM_ID_BASE, &gm, MockSignalMsi::new());
    let payload: [u8; CROSS_PAGE_LEN] = std::array::from_fn(|i| (i as u8) * 7 + 3);

    dma.write_at(CROSS_PAGE_IOVA, &payload).unwrap();

    expected[0xff0..0x1000].copy_from_slice(&payload[..16]);
    expected[0x2000..0x2010].copy_from_slice(&payload[16..]);
    let mut actual = [0; THREE_PAGES];
    gm.read_at(DATA_GPA, &mut actual).unwrap();
    assert_eq!(actual, expected);
    let mut readback = [0; CROSS_PAGE_LEN];
    dma.read_at(CROSS_PAGE_IOVA, &mut readback).unwrap();
    assert_eq!(readback, payload);
}

// Test: Reassign a live DMA wrapper between translating, bypass, and abort
//       streams, then return to its original requester identity.
// Expected: Each access uses the current bus; abort touches neither memory
//           nor the event queue, and both destinations stay isolated.
#[test]
fn dma_tracks_live_bus_assignment_without_recreating_wrapper() {
    let gm = setup_streams_mem(BUS1_SID, BUS2_SID, BUS3_SID);
    gm.write_at(DATA_GPA + DMA_OFFSET, &[0x11; 4]).unwrap();
    gm.write_at(DMA_OFFSET, &[0x22; 4]).unwrap();
    let state = make_shared_state(&gm);
    let bus = make_bus_range();
    let (dma, _) = device_context(&state, bus.clone(), 0, &gm, MockSignalMsi::new());

    assert_eq!(read_bytes4(&dma, DMA_OFFSET), [0x11; 4]);
    dma.write_at(DMA_OFFSET, &[1, 2, 3, 4]).unwrap();

    bus.set_bus_range(2, 2);
    assert_eq!(read_bytes4(&dma, DMA_OFFSET), [0x22; 4]);
    dma.write_at(DMA_OFFSET, &[5, 6, 7, 8]).unwrap();
    assert_eq!(read_bytes4(&gm, DATA_GPA + DMA_OFFSET), [1, 2, 3, 4]);

    bus.set_bus_range(3, 3);
    let mut data = [0x99; 4];
    assert!(dma.read_at(DMA_OFFSET, &mut data).is_err());
    assert_eq!(data, [0x99; 4]);
    assert!(dma.write_at(DMA_OFFSET, &[0xff; 4]).is_err());
    assert_eq!(read_bytes4(&gm, DMA_OFFSET), [5, 6, 7, 8]);
    assert_eq!(read_bytes4(&gm, DATA_GPA + DMA_OFFSET), [1, 2, 3, 4]);

    bus.set_bus_range(1, 1);
    assert_eq!(read_bytes4(&dma, DMA_OFFSET), [1, 2, 3, 4]);
    assert_eq!(read_evtq_window(&gm), [EVTQ_SENTINEL; EVTQ_WINDOW_LEN]);
}

fn record_byte_write(
    gm: &GuestMemory,
    calls: &Cell<usize>,
    gpa: u64,
    byte: u8,
    tag: u32,
) -> (u64, u32) {
    calls.set(calls.get() + 1);
    gm.write_at(gpa, &[byte]).unwrap();
    (gpa, tag)
}

// Test: Fail read and write translations with a nonzero stream-ID base,
//       bracketed by successful translated and bypass operations.
// Expected: Faults never call the DMA operation, report the exact IOVA and
//           one direction-correct wire event, and do not disrupt the peer.
#[test]
fn translation_fault_suppresses_operation_and_preserves_peer() {
    for write in [false, true] {
        let gm = setup_streams_mem(TRANSLATED_SID, BYPASS_SID, ABORT_SID);
        let translator = make_shared_state(&gm).translator(SID_BASE_OFFSET);
        let calls = Cell::new(0);
        let ok = translator.translate(TRANSLATED_RID, VALID_IOVA, true, |g| {
            record_byte_write(&gm, &calls, g, TRANSLATED_BYTE, TRANSLATED_TAG)
        });
        assert_eq!(ok.unwrap(), (DATA_GPA + VALID_IOVA, TRANSLATED_TAG));

        let fault = translator
            .translate(TRANSLATED_RID, FAULT_IOVA, write, |_| calls.set(99))
            .unwrap_err();
        assert_eq!((fault.iova, calls.get()), (FAULT_IOVA, 1));
        let expected_evtq = expected_evtq_with_fault(TRANSLATED_SID, FAULT_IOVA, write);
        assert_eq!(read_evtq_window(&gm), expected_evtq);

        let peer = translator.translate(BYPASS_RID, BYPASS_IOVA, true, |g| {
            record_byte_write(&gm, &calls, g, BYPASS_BYTE, BYPASS_TAG)
        });
        assert_eq!(peer.unwrap(), (BYPASS_IOVA, BYPASS_TAG));
        assert_eq!(calls.get(), 2);
        assert_eq!(read_u8(&gm, BYPASS_IOVA), BYPASS_BYTE);
        assert_eq!(read_u8(&gm, DATA_GPA + VALID_IOVA), TRANSLATED_BYTE);
        assert_eq!(read_evtq_window(&gm), expected_evtq);
    }
}

// Test: Signal tagged MSIs across translated, faulting, abort, and untagged
//       streams with a nonzero stream-ID base.
// Expected: Only translated MSIs reach the sink, only the translation fault
//           writes one wire event, and abort/untagged MSIs drop silently.
#[test]
fn tagged_msi_fault_abort_and_missing_id_suppress_delivery() {
    let gm = setup_streams_mem(TRANSLATED_SID, BYPASS_SID, ABORT_SID);
    let sink = MockSignalMsi::new();
    let msi = SmmuSignalMsi::new(make_shared_state(&gm), SID_BASE_OFFSET, sink.clone());

    msi.signal_msi(Some(MSI_PRIMARY_RID), MSI_VALID_IOVA, MSI_DATA_PRIMARY);
    let ok = (
        Some(MSI_PRIMARY_RID),
        DATA_GPA + MSI_VALID_IOVA,
        MSI_DATA_PRIMARY,
    );
    assert_eq!(sink.take_calls(), [ok]);
    assert_eq!(read_evtq_window(&gm), [EVTQ_SENTINEL; EVTQ_WINDOW_LEN]);

    msi.signal_msi(Some(MSI_PRIMARY_RID), FAULT_IOVA, MSI_DATA_FAULT);
    assert!(sink.take_calls().is_empty());
    let expected_evtq = expected_evtq_with_fault(TRANSLATED_SID, FAULT_IOVA, true);
    assert_eq!(read_evtq_window(&gm), expected_evtq);

    msi.signal_msi(Some(MSI_ABORT_RID), DMA_OFFSET, MSI_DATA_DROPPED);
    msi.signal_msi(None, FAULT_IOVA, MSI_DATA_DROPPED);
    assert!(sink.take_calls().is_empty());
    assert_eq!(read_evtq_window(&gm), expected_evtq);
}

// Test: Deliver peer bypass and repaired translated MSIs after a fault.
// Expected: Peer bypass and newly mapped IOVAs reach the sink in order with
//           their original identities/data without extra event queue records.
#[test]
fn tagged_msi_peer_bypass_and_repaired_translation_preserve_order() {
    let gm = setup_streams_mem(TRANSLATED_SID, BYPASS_SID, ABORT_SID);
    let sink = MockSignalMsi::new();
    let msi = SmmuSignalMsi::new(make_shared_state(&gm), SID_BASE_OFFSET, sink.clone());

    msi.signal_msi(Some(MSI_PRIMARY_RID), FAULT_IOVA, MSI_DATA_FAULT);
    assert!(sink.take_calls().is_empty());
    let expected_evtq = expected_evtq_with_fault(TRANSLATED_SID, FAULT_IOVA, true);
    assert_eq!(read_evtq_window(&gm), expected_evtq);

    msi.signal_msi(Some(MSI_PEER_RID), MSI_BYPASS_IOVA, MSI_DATA_PEER);
    map_l3_entry(&gm, 1, DATA_GPA + NONCONTIGUOUS_PAGE_OFFSET);
    msi.signal_msi(Some(MSI_PRIMARY_RID), FAULT_IOVA, MSI_DATA_FAULT);
    msi.signal_msi(Some(MSI_PRIMARY_RID), MSI_VALID_IOVA, MSI_DATA_PRIMARY);
    let peer = (Some(MSI_PEER_RID), MSI_BYPASS_IOVA, MSI_DATA_PEER);
    let repaired = (
        Some(MSI_PRIMARY_RID),
        DATA_GPA + MSI_REPAIRED_GPA_OFFSET,
        MSI_DATA_FAULT,
    );
    let primary = (
        Some(MSI_PRIMARY_RID),
        DATA_GPA + MSI_VALID_IOVA,
        MSI_DATA_PRIMARY,
    );
    assert_eq!(sink.take_calls(), [peer, repaired, primary]);
    assert_eq!(read_evtq_window(&gm), expected_evtq);
}
