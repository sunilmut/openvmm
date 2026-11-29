// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;
use vnc::Framebuffer as _;
use vnc::Input as _;

// Test: Read shared scanlines with offset/stride padding and replace the format.
// Expected: Both views read only the requested pixels using the newest format;
//       one view draining the format channel does not leave its peer stale.
#[test]
fn shared_framebuffer_preserves_stride_offset_and_latest_format_for_peers() {
    let memory = alloc_shared_memory(FRAMEBUFFER_SIZE, "vnc-adapter-test").unwrap();
    let mapping = SparseMapping::new(FRAMEBUFFER_SIZE).unwrap();
    mapping
        .map_file(0, FRAMEBUFFER_SIZE, &memory, 0, true)
        .unwrap();
    let (framebuffer, access) = framebuffer::framebuffer(memory, FRAMEBUFFER_SIZE, 0).unwrap();
    let formats = framebuffer.format_send();
    let view = Arc::new(Mutex::new(ViewWrapper(access.view().unwrap())));
    let mut first = SharedView(view.clone());
    let mut second = SharedView(view);
    let rows = [
        [0x11, 0x22, 0x33, 0, 0x44, 0x55, 0x66, 0],
        [0x77, 0x88, 0x99, 0, 0xaa, 0xbb, 0xcc, 0],
    ];
    mapping.write_at(0, &[0xdd; 48]).unwrap();
    mapping.write_at(8, &rows[0]).unwrap();
    mapping.write_at(24, &rows[1]).unwrap();
    formats.send(FramebufferFormat {
        width: 2,
        height: 2,
        bytes_per_line: 16,
        offset: 8,
    });
    assert_eq!(first.resolution(), (2, 2));
    assert_eq!(second.resolution(), (2, 2));
    for reader in [&mut first, &mut second] {
        for (line, expected) in rows.iter().enumerate() {
            let mut actual = [0xee; 8];
            reader.read_line(line as u16, &mut actual);
            assert_eq!(&actual, expected);
        }
    }
    formats.send(FramebufferFormat {
        width: 4,
        height: 1,
        bytes_per_line: 16,
        offset: 0,
    });
    formats.send(FramebufferFormat {
        width: 1,
        height: 1,
        bytes_per_line: 4,
        offset: 28,
    });
    assert_eq!(second.resolution(), (1, 1));
    assert_eq!(first.resolution(), (1, 1));
    drop(first);
    let mut actual = [0xee; 4];
    second.read_line(0, &mut actual);
    assert_eq!(actual, [0xaa, 0xbb, 0xcc, 0]);
}

// Test: Forward extended make/break scancodes and boundary pointer values from
//       two adapters sharing an input channel, then drop one adapter.
// Expected: Event order, full scancode width, buttons and coordinates survive;
//       the remaining adapter can still send without its peer.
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
        match wait_for_input(&mut recv) {
            InputData::Keyboard(data) => {
                assert_eq!(data.code, 0xe01d);
                assert_eq!(data.make, make);
            }
            other => panic!("expected keyboard event, got {other:?}"),
        }
    }
    for (buttons, x, y) in [(0xff, 0, 0x7fff), (0, 0x7fff, 0)] {
        match wait_for_input(&mut recv) {
            InputData::Mouse(data) => {
                assert_eq!((data.button_mask, data.x, data.y), (buttons, x, y));
            }
            other => panic!("expected pointer event, got {other:?}"),
        }
    }
    assert!(matches!(recv.try_recv(), Err(mesh::TryRecvError::Empty)));
}
