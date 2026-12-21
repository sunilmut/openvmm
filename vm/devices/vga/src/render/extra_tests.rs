// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! End-to-end VGA renderer mode, palette, timing, and worker unit tests.

use crate::tests::Fixture;
use pal_async::timer::PolledTimer;
use std::time::Duration;
use test_with_tracing::test;
use vmcore::device_state::ChangeDeviceState;

fn render(f: &mut Fixture) {
    let state = f.device.renderer.state.lock().clone();
    f.device.renderer.task.task_mut().render(&state);
}

fn graphics(f: &mut Fixture) {
    f.attribute(0x10, 1);
    f.indexed(0x3d4, 0x15, 0xff);
    f.indexed(0x3d4, 1, 1);
    f.indexed(0x3d4, 0x12, 1);
    f.indexed(0x3d4, 0x13, 8);
}

fn palette(f: &mut Fixture, index: u8, rgb: [u8; 3]) {
    f.out(0x3c8, index);
    for component in rgb {
        f.out(0x3c9, component);
    }
}

fn pixels(f: &mut Fixture, row: u16) -> [u32; 4] {
    let mut bytes = [0; 16];
    f.view.read_line(row, &mut bytes);
    std::array::from_fn(|i| u32::from_ne_bytes(bytes[i * 4..][..4].try_into().unwrap()))
}

fn wait_for_resolution(f: &mut Fixture, expected: (u16, u16)) {
    let mut timer = PolledTimer::new(&f.pool.driver());
    f.pool.run_until(async {
        for _ in 0..100 {
            if f.view.resolution() == expected {
                return;
            }
            timer.sleep(Duration::from_millis(5)).await;
        }
        panic!("renderer did not publish resolution {expected:?}");
    });
}

// Test: Render RGB565 rows with a stride wider than the visible image.
// Expected: Color channels expand to 8 bits and source rows stay separate.
#[test]
fn rgb565_rendering_expands_channels_and_respects_source_stride() {
    let mut f = Fixture::new();
    graphics(&mut f);
    f.out(0x4ae8, 1);
    f.indexed(0x3d4, 0x67, 0x50);
    f.vram
        .write_plain(0, &[0xf800u16, 0x07e0, 0x001f, 0xffff])
        .unwrap();
    f.vram
        .write_plain(32, &[0u16, 0xffff, 0x001f, 0x07e0])
        .unwrap();
    render(&mut f);
    assert_eq!(f.view.resolution(), (8, 2));
    assert_eq!(pixels(&mut f, 0), [0xff0000, 0x00ff00, 0x0000ff, 0xffffff]);
    assert_eq!(pixels(&mut f, 1), [0, 0xffffff, 0x0000ff, 0x00ff00]);
}

// Test: Publish a 32-bit direct-color image straight from VRAM.
// Expected: Pixels match original VRAM bytes with the programmed stride.
#[test]
fn direct_color_mode_publishes_the_original_vram() {
    let mut f = Fixture::new();
    graphics(&mut f);
    f.out(0x4ae8, 1);
    f.indexed(0x3d4, 0x67, 0xd0);
    let first = [0x12345678u32, 0x9abcdef0, 0x01020304, 0x50607080];
    let second = [0x11111111u32; 4];
    f.vram.write_plain(0, &first).unwrap();
    f.vram.write_plain(64, &second).unwrap();
    render(&mut f);
    assert_eq!(f.view.resolution(), (16, 2));
    assert_eq!(pixels(&mut f, 0), first);
    assert_eq!(pixels(&mut f, 1), second);
}

// Test: Render planar pixels across palette padding and plane-enable changes.
// Expected: Output colors follow DAC entries selected by attribute controls.
#[test]
fn planar_rendering_tracks_palette_padding_and_plane_enables() {
    let mut f = Fixture::new();
    graphics(&mut f);
    f.attribute(0x12, 0x0f);
    f.attribute(1, 0x21);
    palette(&mut f, 0x21, [63, 0, 0]);
    palette(&mut f, 0x91, [0, 63, 0]);
    f.vram.write_at(0, &[0x80, 0, 0, 0]).unwrap();
    render(&mut f);
    assert_eq!(f.view.resolution(), (16, 2));
    assert_eq!(
        pixels(&mut f, 0),
        [0xffff0000, 0xff000000, 0xff000000, 0xff000000]
    );
    f.attribute(0x10, 0x81);
    f.attribute(0x14, 9);
    render(&mut f);
    assert_eq!(pixels(&mut f, 0)[0], 0xff00ff00);
    f.attribute(0x12, 0);
    render(&mut f);
    assert_eq!(pixels(&mut f, 0)[0], 0xff000000);
}

// Test: Select a graphics depth not yet implemented by the renderer.
// Expected: Published framebuffer fills with the visible 0xcccccccc pattern.
#[test]
fn unsupported_graphics_depth_is_visibly_marked() {
    let mut f = Fixture::new();
    graphics(&mut f);
    f.indexed(0x3ce, 5, 0x40);
    render(&mut f);
    assert_eq!(f.view.resolution(), (16, 2));
    assert_eq!(pixels(&mut f, 0), [0xcccccccc; 4]);
    assert_eq!(pixels(&mut f, 1), [0xcccccccc; 4]);
}

// Test: Program high-resolution text mode with an 8-line font and no cursor.
// Expected: Framebuffer shows the glyph and foreground/background colors.
#[test]
fn text_rendering_uses_programmed_font_and_palette() {
    let mut f = Fixture::new();
    f.indexed(0x3d4, 2, 80);
    f.indexed(0x3d4, 9, 7);
    f.indexed(0x3d4, 0x0a, 0x20);
    f.attribute(0x12, 15);
    f.attribute(1, 1);
    palette(&mut f, 1, [0, 0, 63]);
    f.vram.write_at(0, &[65, 1]).unwrap();
    f.vram.write_at(2 + 65 * 128, &[0x80]).unwrap();
    render(&mut f);
    assert_eq!(f.view.resolution(), (640, 400));
    assert_eq!(
        pixels(&mut f, 0),
        [0xff0000ff, 0xff000000, 0xff000000, 0xff000000]
    );
    assert_eq!(pixels(&mut f, 1), [0xff000000; 4]);
}

// Test: Start, render, stop, and restart the real renderer worker.
// Expected: Each cycle publishes the updated RGB565 pixels and resolution.
#[test]
fn renderer_start_stop_is_restartable() {
    let mut f = Fixture::new();
    graphics(&mut f);
    f.out(0x4ae8, 1);
    f.indexed(0x3d4, 0x67, 0x50);
    for (height, source, expected) in [(2, 0xf800u16, 0xff0000), (3, 0x07e0, 0x00ff00)] {
        f.vram.write_plain(0, &[source; 4]).unwrap();
        f.vram.write_plain(32, &[0x001fu16; 4]).unwrap();
        f.indexed(0x3d4, 0x12, height - 1);
        f.device.start();
        wait_for_resolution(&mut f, (8, u16::from(height)));
        f.pool.run_until(f.device.stop());
        assert_eq!(pixels(&mut f, 0), [expected; 4]);
        assert_eq!(pixels(&mut f, 1), [0x0000ff; 4]);
    }
    assert_eq!(f.view.resolution(), (8, 3));
}

fn apply_crt_regs(f: &mut Fixture, regs: &[(u8, u8)]) {
    for &(reg, value) in regs {
        f.indexed(0x3d4, reg, value);
    }
}

// Test: Combine display overflow, blanking, pixel doubling, and interlace.
// Expected: Resolution tracks valid timing controls and ignores oversizing.
#[test]
fn monitor_timing_combines_overflow_doubling_and_interlace() {
    let mut f = Fixture::new();
    graphics(&mut f);
    f.indexed(0x3d4, 0x72, 0xff);
    f.out(0x4ae8, 1);
    f.indexed(0x3d4, 0x67, 0xd0);
    let stages: &[(&[(u8, u8)], (u16, u16))] = &[
        (&[(0x15, 0xff), (0x12, 0xdf), (7, 0x0a)], (16, 480)),
        (&[(7, 0x4a), (9, 0x20), (0x12, 0x57)], (16, 856)),
        (&[(0x5e, 6)], (16, 1880)),
        (&[(0x5d, 2)], (16, 1880)),
        (
            &[(0x5d, 0), (0x5e, 0), (7, 0), (9, 0), (0x12, 10), (0x15, 5)],
            (16, 5),
        ),
        (&[(0x42, 0x20)], (16, 10)),
    ];
    for &(regs, expected) in stages {
        apply_crt_regs(&mut f, regs);
        render(&mut f);
        assert_eq!(f.view.resolution(), expected);
    }
    f.out(0x4ae8, 0);
    f.indexed(0x3c4, 1, 8);
    render(&mut f);
    assert_eq!(f.view.resolution(), (32, 10));
    f.indexed(0x3ce, 5, 0x20);
    render(&mut f);
    assert_eq!(f.view.resolution(), (32, 10));
}

// Test: Configure zero, legacy-extended, and newer extended source strides.
// Expected: Direct-color row 1 reads from the documented pixel-stride offset.
#[test]
fn extended_stride_registers_select_the_correct_source_rows() {
    let mut f = Fixture::new();
    graphics(&mut f);
    f.out(0x4ae8, 1);
    f.indexed(0x3d4, 0x67, 0xd0);
    for (low, legacy, extended, stride) in [
        (0, 0, 0, 512),
        (3, 4, 0, 518),
        (3, 4, 0x10, 518),
        (3, 4, 0x20, 1030),
    ] {
        apply_crt_regs(&mut f, &[(0x13, low), (0x43, legacy), (0x51, extended)]);
        let color = 0xff000000 | stride;
        f.vram
            .write_plain(u64::from(stride) * 4, &[color; 4])
            .unwrap();
        render(&mut f);
        assert_eq!(f.view.resolution(), (16, 2));
        assert_eq!(pixels(&mut f, 1), [color; 4]);
    }
}

fn setup_two_font_text(f: &mut Fixture) {
    apply_crt_regs(f, &[(2, 40), (9, 7), (0x0a, 0x20)]);
    f.attribute(0x12, 15);
    f.attribute(2, 2);
    f.attribute(9, 9);
    palette(f, 2, [0, 63, 0]);
    palette(f, 9, [63, 0, 0]);
    f.vram.write_at(0, &[65, 0x29]).unwrap();
    f.vram.write_at(2 + 65 * 128, &[0x80]).unwrap();
    f.vram.write_at(0x8000 + 2 + 65 * 128, &[0x40]).unwrap();
}

// Test: Switch between 40/80-column text, font banks, and character heights.
// Expected: Glyph width, selected font bits, and output height track mode.
#[test]
fn text_mode_changes_update_glyph_width_font_bank_and_row_height() {
    let mut f = Fixture::new();
    setup_two_font_text(&mut f);
    render(&mut f);
    assert_eq!(f.view.resolution(), (640, 400));
    assert_eq!(
        pixels(&mut f, 0),
        [0xffff0000, 0xffff0000, 0xff00ff00, 0xff00ff00]
    );
    f.indexed(0x3d4, 2, 80);
    render(&mut f);
    assert_eq!(
        pixels(&mut f, 0),
        [0xffff0000, 0xff00ff00, 0xff00ff00, 0xff00ff00]
    );
    f.indexed(0x3c4, 3, 0x20);
    f.attribute(0x10, 0x0a);
    render(&mut f);
    assert_eq!(
        pixels(&mut f, 0),
        [0xff00ff00, 0xffff0000, 0xff00ff00, 0xff00ff00]
    );
    f.indexed(0x3d4, 9, 31);
    render(&mut f);
    assert_eq!(f.view.resolution(), (640, 384));
}

// Test: Scroll text to a new page and place then hide its cursor.
// Expected: Cursor offset is page-relative and fills only its scanline.
#[test]
fn text_cursor_tracks_page_relative_location_and_visibility() {
    let mut f = Fixture::new();
    apply_crt_regs(&mut f, &[(2, 80), (9, 7), (0x0d, 1), (0x0f, 2)]);
    f.attribute(0x12, 15);
    f.attribute(1, 1);
    f.attribute(2, 2);
    palette(&mut f, 1, [63, 0, 0]);
    palette(&mut f, 2, [0, 63, 0]);
    f.vram.write_at(8, &[0, 0x21]).unwrap();
    f.vram.write_at(16, &[0, 0x21]).unwrap();
    render(&mut f);
    assert_eq!(f.view.resolution(), (640, 400));
    let (mut row, green, red) = (
        [0; 64],
        0xff00ff00u32.to_ne_bytes(),
        0xffff0000u32.to_ne_bytes(),
    );
    f.view.read_line(0, &mut row);
    assert!(row.chunks_exact(4).all(|px| px == green));
    f.view.read_line(1, &mut row);
    assert!(row[..32].chunks_exact(4).all(|px| px == green));
    assert!(row[32..].chunks_exact(4).all(|px| px == red));
    f.indexed(0x3d4, 0x0a, 0x20);
    render(&mut f);
    f.view.read_line(1, &mut row);
    assert!(row.chunks_exact(4).all(|px| px == green));
}
