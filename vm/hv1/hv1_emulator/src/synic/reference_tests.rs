// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Reference-guided SynIC type-only message acknowledgment unit tests.

use super::*;
use crate::test_support::RecordingProtection;
use hvdef::HvSynicSint;

fn read_slot(prot: &RecordingProtection, sint: u64) -> [u8; HV_MESSAGE_SIZE] {
    let mut buf = [0; HV_MESSAGE_SIZE];
    prot.memory
        .read_at(0x3000 + sint * HV_MESSAGE_SIZE as u64, &mut buf)
        .unwrap();
    buf
}

fn with_pending(mut msg: HvMessage) -> HvMessage {
    msg.header.flags.set_message_pending(true);
    msg
}

fn setup_two_occupied_sints(
    processor: &mut ProcessorSynic,
    prot: &mut RecordingProtection,
    interrupts: &mut Vec<(u32, bool)>,
    first: &HvMessage,
    peer: &HvMessage,
) {
    processor.set_simp(0x3001, prot).unwrap();
    for (sint, vec) in [(2, 0x62), (5, 0x65)] {
        processor.set_sint(sint, HvSynicSint::new().with_vector(vec).into());
    }
    let mask = (1 << 2) | (1 << 5);
    let mut irq = |v, eoi| interrupts.push((v, eoi));
    processor.request_sint_readiness(mask);
    assert_eq!(processor.scan(0, &mut irq), (mask, None));
    processor.post_message(2, first, &mut irq).unwrap();
    processor.post_message(5, peer, &mut irq).unwrap();
    processor.request_sint_readiness(mask);
    assert_eq!(processor.scan(0, &mut irq), (0, None));
}

// Test: Acknowledge one of two occupied SINTs by clearing only message type.
// Expected: Stale pending/payload do not block reuse or free the other slot.
#[test]
fn type_only_acknowledgment_releases_only_the_acknowledged_sint() {
    let global = GlobalSynic::new(1);
    let mut proc = global.add_vp(VpIndex::new(0));
    let mut prot = RecordingProtection::new();
    let first = HvMessage::new(HvMessageType::HvMessageTypeTimerExpired, 17, &[0x5a; 24]);
    let second = HvMessage::new(HvMessageType::HvMessageTypeTimerExpired, 29, &[0xa5; 8]);
    let peer = HvMessage::new(HvMessageType::HvMessageTypeTimerExpired, 41, b"peer");
    let mut irqs = Vec::new();
    setup_two_occupied_sints(&mut proc, &mut prot, &mut irqs, &first, &peer);
    assert_eq!(
        read_slot(&prot, 2).as_slice(),
        with_pending(first).as_bytes()
    );
    let other = read_slot(&prot, 5);
    assert_eq!(other.as_slice(), with_pending(peer).as_bytes());
    let slot2 = 0x3000 + 2 * HV_MESSAGE_SIZE as u64;
    prot.memory.write_at(slot2, &0u32.to_le_bytes()).unwrap();
    proc.set_eom(0);
    let mut irq = |v, eoi| irqs.push((v, eoi));
    assert_eq!(proc.scan(0, &mut irq), (1 << 2, None));
    assert_eq!(
        proc.post_message(5, &second, &mut irq),
        Err(HvError::ObjectInUse)
    );
    proc.post_message(2, &second, &mut irq).unwrap();
    assert_eq!(read_slot(&prot, 2).as_slice(), second.as_bytes());
    assert_eq!(read_slot(&prot, 5), other);
    assert_eq!(proc.scan(0, &mut irq), (0, None));
    assert_eq!(irqs, [(0x62, false), (0x65, false), (0x62, false)]);
}
