// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Overlay page mapping, remapping, unmapping, and reset unit tests.

use super::*;
use crate::test_support::RecordingProtection;

fn read_page(prot: &RecordingProtection, gpn: u64) -> [u8; 4096] {
    let mut actual = [0; 4096];
    prot.memory.read_at(gpn * 4096, &mut actual).unwrap();
    actual
}

// Test: Map an overlay, mutate via guest memory, remap, unmap, and remap.
// Expected: Bytes survive moves, RW perms requested, replaced pages unlock.
#[test]
fn overlay_remap_and_unmap_preserve_guest_written_bytes() {
    let mut prot = RecordingProtection::new();
    let mut overlay = OverlayPage::default();
    let mut expected = [0x5a; 4096];
    (expected[0], expected[4095]) = (0x11, 0xee);
    overlay.restore_page(&expected);
    overlay.sync(true, 2, &mut prot).unwrap();
    overlay.sync(true, 2, &mut prot).unwrap();
    assert_eq!(read_page(&prot, 2), expected);
    prot.memory.write_at(2 * 4096 + 37, b"guest-write").unwrap();
    expected[37..48].copy_from_slice(b"guest-write");
    overlay.sync(true, 3, &mut prot).unwrap();
    assert_eq!(read_page(&prot, 3), expected);
    overlay.sync(false, 99, &mut prot).unwrap();
    assert_eq!(overlay.save_page(), expected);
    overlay.sync(true, 4, &mut prot).unwrap();
    assert_eq!(read_page(&prot, 4), expected);
    let rw = HvMapGpaFlags::new().with_readable(true).with_writable(true);
    assert_eq!(
        prot.requested,
        [(2, rw, None), (3, rw, None), (4, rw, None)]
    );
    assert_eq!(prot.unlocked, [2, 3]);
    overlay.reset(&mut prot);
    assert_eq!(overlay.save_page(), [0; 4096]);
    assert_eq!(prot.unlocked, [2, 3, 4]);
}
