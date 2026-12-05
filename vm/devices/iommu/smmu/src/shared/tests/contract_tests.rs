// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use iommu_common::IommuTranslator;
use test_with_tracing::test;

// Test: Write across adjacent IOVAs mapped to noncontiguous physical pages.
// Expected: Only the translated spans change; the physical hole and guards
//       remain intact, and reading through the wrapper returns the payload.
#[test]
fn cross_page_write_preserves_physical_hole_and_guards() {
    let gm = GuestMemory::allocate(0x60_0000);
    setup_translation(&gm, expected_sid());
    write_pt_desc(&gm, PT_L3_BASE + 8, page_desc(DATA_GPA + 0x2000));
    let mut expected = [0x5a; 0x3000];
    gm.write_at(DATA_GPA, &expected).unwrap();
    let state = make_shared_state(&gm);
    let (dma, _) = device_context(
        &state,
        make_bus_range(),
        TEST_STREAM_ID_BASE,
        &gm,
        MockSignalMsi::new(),
    );
    let payload: [u8; 32] = std::array::from_fn(|i| (i as u8) * 7 + 3);

    dma.write_at(0xff0, &payload).unwrap();

    expected[0xff0..0x1000].copy_from_slice(&payload[..16]);
    expected[0x2000..0x2010].copy_from_slice(&payload[16..]);
    let mut actual = [0; 0x3000];
    gm.read_at(DATA_GPA, &mut actual).unwrap();
    assert_eq!(actual, expected);
    let mut readback = [0; 32];
    dma.read_at(0xff0, &mut readback).unwrap();
    assert_eq!(readback, payload);
}

// Test: Reassign a live DMA wrapper between translating, bypass and abort
//       streams, then return to its original requester identity.
// Expected: Each access uses the current bus; abort touches neither memory
//       nor the event queue, and both successful destinations stay isolated.
#[test]
fn dma_tracks_live_bus_assignment_without_recreating_wrapper() {
    let gm = GuestMemory::allocate(0x60_0000);
    setup_translation(&gm, 0x100);
    write_ste(&gm, 0x200, &make_bypass_ste());
    write_ste(&gm, 0x300, &make_abort_ste());
    gm.write_at(DATA_GPA + 0x80, &[0x11; 4]).unwrap();
    gm.write_at(0x80, &[0x22; 4]).unwrap();
    gm.write_at(EVTQ_BASE, &[0xa5; 64]).unwrap();
    let state = make_shared_state(&gm);
    let bus = make_bus_range();
    let (dma, _) = device_context(&state, bus.clone(), 0, &gm, MockSignalMsi::new());

    let mut data = [0; 4];
    dma.read_at(0x80, &mut data).unwrap();
    assert_eq!(data, [0x11; 4]);
    dma.write_at(0x80, &[1, 2, 3, 4]).unwrap();

    bus.set_bus_range(2, 2);
    dma.read_at(0x80, &mut data).unwrap();
    assert_eq!(data, [0x22; 4]);
    dma.write_at(0x80, &[5, 6, 7, 8]).unwrap();
    assert_eq!(
        gm.read_plain::<[u8; 4]>(DATA_GPA + 0x80).unwrap(),
        [1, 2, 3, 4]
    );

    bus.set_bus_range(3, 3);
    data = [0x99; 4];
    assert!(dma.read_at(0x80, &mut data).is_err());
    assert_eq!(data, [0x99; 4]);
    assert!(dma.write_at(0x80, &[0xff; 4]).is_err());
    assert_eq!(gm.read_plain::<[u8; 4]>(0x80).unwrap(), [5, 6, 7, 8]);
    assert_eq!(
        gm.read_plain::<[u8; 4]>(DATA_GPA + 0x80).unwrap(),
        [1, 2, 3, 4]
    );

    bus.set_bus_range(1, 1);
    dma.read_at(0x80, &mut data).unwrap();
    assert_eq!(data, [1, 2, 3, 4]);
    assert_eq!(gm.read_plain::<[u8; 64]>(EVTQ_BASE).unwrap(), [0xa5; 64]);
}

// Test: Fail read and write translations with a nonzero stream-ID base,
//       bracketed by successful translated and independent bypass operations.
// Expected: Faults never call the DMA operation, report the exact IOVA and
//       one direction-correct wire event, and do not disrupt the peer.
#[test]
fn translation_fault_suppresses_operation_and_preserves_peer() {
    use std::cell::Cell;

    for write in [false, true] {
        let gm = GuestMemory::allocate(0x60_0000);
        setup_translation(&gm, 0x200);
        write_ste(&gm, 0x201, &make_bypass_ste());
        gm.write_at(EVTQ_BASE, &[0xa5; 64]).unwrap();
        let state = make_shared_state(&gm);
        let translator = state.translator(0x100);
        let calls = Cell::new(0);
        let result = translator
            .translate(0x100, 0x34, true, |gpa| {
                calls.set(calls.get() + 1);
                gm.write_at(gpa, &[0x73]).unwrap();
                (gpa, 0xbeef)
            })
            .unwrap();
        assert_eq!(result, (DATA_GPA + 0x34, 0xbeef));
        assert_eq!(calls.get(), 1);

        let fault = translator
            .translate(0x100, 0x1234, write, |_| {
                calls.set(calls.get() + 1);
            })
            .unwrap_err();
        assert_eq!(fault.iova, 0x1234);
        assert_eq!(calls.get(), 1);
        let mut expected = [0xa5; 64];
        expected[..32].fill(0);
        expected[0] = 0x10;
        expected[4..8].copy_from_slice(&0x200u32.to_le_bytes());
        expected[12] = if write { 0 } else { 8 };
        expected[16..24].copy_from_slice(&0x1234u64.to_le_bytes());
        assert_eq!(gm.read_plain::<[u8; 64]>(EVTQ_BASE).unwrap(), expected);

        let result = translator
            .translate(0x101, 0x400, true, |gpa| {
                calls.set(calls.get() + 1);
                gm.write_at(gpa, &[0xcc]).unwrap();
                (gpa, 0xcafe)
            })
            .unwrap();
        assert_eq!(result, (0x400, 0xcafe));
        assert_eq!(calls.get(), 2);
        assert_eq!(gm.read_plain::<u8>(0x400).unwrap(), 0xcc);
        assert_eq!(gm.read_plain::<u8>(DATA_GPA + 0x34).unwrap(), 0x73);
        assert_eq!(gm.read_plain::<[u8; 64]>(EVTQ_BASE).unwrap(), expected);
    }
}

// Test: Interleave tagged MSI identities through translation, a fault,
//       silent abort, missing identity, peer bypass and repaired translation.
// Expected: Only successful requests reach the sink, in order with their
//       original identities/data, and only the fault writes one wire event.
#[test]
fn tagged_msi_fault_and_repair_preserve_identity_and_peer() {
    let gm = GuestMemory::allocate(0x60_0000);
    setup_translation(&gm, 0x200);
    write_ste(&gm, 0x201, &make_bypass_ste());
    write_ste(&gm, 0x202, &make_abort_ste());
    gm.write_at(EVTQ_BASE, &[0xa5; 64]).unwrap();
    let state = make_shared_state(&gm);
    let sink = MockSignalMsi::new();
    let msi = SmmuSignalMsi::new(state, 0x100, sink.clone());

    msi.signal_msi(Some(0xabcd_0100), 0x58, 0x1234_5678);
    assert_eq!(
        sink.take_calls(),
        [(Some(0xabcd_0100), DATA_GPA + 0x58, 0x1234_5678)]
    );
    assert_eq!(gm.read_plain::<[u8; 64]>(EVTQ_BASE).unwrap(), [0xa5; 64]);

    msi.signal_msi(Some(0xabcd_0100), 0x1234, 0x8765_4321);
    assert!(sink.take_calls().is_empty());
    let mut expected = [0xa5; 64];
    expected[..32].fill(0);
    expected[0] = 0x10;
    expected[4..8].copy_from_slice(&0x200u32.to_le_bytes());
    expected[16..24].copy_from_slice(&0x1234u64.to_le_bytes());
    assert_eq!(gm.read_plain::<[u8; 64]>(EVTQ_BASE).unwrap(), expected);

    msi.signal_msi(Some(0xabcd_0102), 0x80, 0xffff_ffff);
    msi.signal_msi(None, 0x1234, 0xffff_ffff);
    assert!(sink.take_calls().is_empty());
    assert_eq!(gm.read_plain::<[u8; 64]>(EVTQ_BASE).unwrap(), expected);

    msi.signal_msi(Some(0xf00d_0101), 0x1040, 0xdead_beef);
    write_pt_desc(&gm, PT_L3_BASE + 8, page_desc(DATA_GPA + 0x2000));
    msi.signal_msi(Some(0xabcd_0100), 0x1234, 0x8765_4321);
    msi.signal_msi(Some(0xabcd_0100), 0x58, 0x1234_5678);
    assert_eq!(
        sink.take_calls(),
        [
            (Some(0xf00d_0101), 0x1040, 0xdead_beef),
            (Some(0xabcd_0100), DATA_GPA + 0x2234, 0x8765_4321),
            (Some(0xabcd_0100), DATA_GPA + 0x58, 0x1234_5678),
        ]
    );
    assert_eq!(gm.read_plain::<[u8; 64]>(EVTQ_BASE).unwrap(), expected);
}
