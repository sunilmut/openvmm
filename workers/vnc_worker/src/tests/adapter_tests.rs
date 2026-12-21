// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for `SharedView` framebuffer reads and `SharedInput` forwarding.

use super::*;
use vnc::Framebuffer as _;
use vnc::Input as _;

fn setup_shared_views() -> (
    SparseMapping,
    mesh::Sender<FramebufferFormat>,
    SharedView,
    SharedView,
) {
    let memory = alloc_shared_memory(FRAMEBUFFER_SIZE, "vnc-adapter-test").unwrap();
    let mapping = SparseMapping::new(FRAMEBUFFER_SIZE).unwrap();
    mapping
        .map_file(0, FRAMEBUFFER_SIZE, &memory, 0, true)
        .unwrap();
    let (framebuffer, access) = framebuffer::framebuffer(memory, FRAMEBUFFER_SIZE, 0).unwrap();
    let formats = framebuffer.format_send();
    let view = Arc::new(Mutex::new(ViewWrapper(access.view().unwrap())));
    let first = SharedView(view.clone());
    let second = SharedView(view);
    (mapping, formats, first, second)
}

fn fb_fmt(width: usize, height: usize, bytes_per_line: usize, offset: usize) -> FramebufferFormat {
    FramebufferFormat {
        width,
        height,
        bytes_per_line,
        offset,
    }
}

// Test: Read shared scanlines with offset/stride padding and replace format.
// Expected: Both views read exact pixels under the latest format; draining
//       format updates on one view never leaves its peer stale.
#[test]
fn shared_framebuffer_preserves_stride_offset_and_latest_format_for_peers() {
    let (mapping, formats, mut first, mut second) = setup_shared_views();
    let rows = [
        [0x11, 0x22, 0x33, 0, 0x44, 0x55, 0x66, 0],
        [0x77, 0x88, 0x99, 0, 0xaa, 0xbb, 0xcc, 0],
    ];
    mapping.write_at(0, &[0xdd; 48]).unwrap();
    mapping.write_at(8, &rows[0]).unwrap();
    mapping.write_at(24, &rows[1]).unwrap();
    formats.send(fb_fmt(2, 2, 16, 8));
    assert_eq!((first.resolution(), second.resolution()), ((2, 2), (2, 2)));
    for reader in [&mut first, &mut second] {
        for (line, expected) in rows.iter().enumerate() {
            let mut actual = [0xee; 8];
            reader.read_line(line as u16, &mut actual);
            assert_eq!(&actual, expected);
        }
    }
    formats.send(fb_fmt(4, 1, 16, 0));
    formats.send(fb_fmt(1, 1, 4, 28));
    assert_eq!((second.resolution(), first.resolution()), ((1, 1), (1, 1)));
    drop(first);
    let mut actual = [0xee; 4];
    second.read_line(0, &mut actual);
    assert_eq!(actual, [0xaa, 0xbb, 0xcc, 0]);
}

// Test: Forward extended make/break scancodes and boundary pointer coords
//       from two adapters sharing an input channel, then drop one adapter.
// Expected: Order, full scancodes, buttons, and coordinates survive, and the
//       remaining adapter keeps sending cleanly.
#[test]
fn shared_input_preserves_extended_codes_and_peer_channel_ownership() {
    let (send, mut recv) = mesh::channel();
    let mut first = SharedInput(send.clone());
    let mut second = SharedInput(send);
    first.key(0xe01d, true);
    second.key(0xe01d, false);
    first.mouse(0xff, 0, 0x7fff);
    drop(first);
    second.mouse(0, 0x7fff, 0);
    for make in [true, false] {
        assert!(matches!(
            wait_for_input(&mut recv),
            InputData::Keyboard(d) if d.code == 0xe01d && d.make == make
        ));
    }
    for (buttons, x, y) in [(0xff, 0, 0x7fff), (0, 0x7fff, 0)] {
        assert!(matches!(
            wait_for_input(&mut recv),
            InputData::Mouse(d) if (d.button_mask, d.x, d.y) == (buttons, x, y)
        ));
    }
    assert!(matches!(recv.try_recv(), Err(mesh::TryRecvError::Empty)));
}
