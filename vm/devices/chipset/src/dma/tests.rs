// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ISA DMA controller register, transfer mode, status, and checkpoint tests.

use super::*;
use futures::executor::block_on;
use test_with_tracing::test;
use vmcore::save_restore::SaveRestore;

fn write(device: &mut DmaController, port: u16, value: u8) {
    device
        .supports_pio()
        .unwrap()
        .io_write(port, &[value])
        .unwrap();
}

fn read(device: &mut DmaController, port: u16) -> u8 {
    let mut value = [0];
    device.io_read(port, &mut value).unwrap();
    value[0]
}

fn bank(channel: usize) -> (u16, u16) {
    if channel < 4 { (0, 1) } else { (0xc0, 2) }
}

fn write_word(device: &mut DmaController, channel: usize, count: bool, value: u16) {
    let (base, stride) = bank(channel);
    let port = base + (channel as u16 % 4 * 2 + u16::from(count)) * stride;
    write(device, base + 12 * stride, 0);
    write(device, port, value as u8);
    write(device, port, (value >> 8) as u8);
}

fn read_word(device: &mut DmaController, channel: usize, count: bool) -> u16 {
    let (base, stride) = bank(channel);
    let port = base + (channel as u16 % 4 * 2 + u16::from(count)) * stride;
    write(device, base + 12 * stride, 0);
    u16::from(read(device, port)) | u16::from(read(device, port)) << 8
}

// Test: Program all channel address/count registers and all page registers.
// Expected: Every register reads back independently with exact transfer counts.
#[test]
fn channel_and_page_registers_round_trip_without_aliasing() {
    let mut device = DmaController::new();
    for ch in 0..8 {
        write_word(&mut device, ch, false, 0x1234 + ch as u16 * 0x101);
        write_word(&mut device, ch, true, 0x5678 + ch as u16 * 0x101);
    }
    for ch in 0..8 {
        assert_eq!(
            read_word(&mut device, ch, false),
            0x1234 + ch as u16 * 0x101
        );
        assert_eq!(read_word(&mut device, ch, true), 0x5678 + ch as u16 * 0x101);
        assert_eq!(device.check_transfer_size(ch), 0x5678 + ch as u16 * 0x101);
    }
    for port in 0x81..=0x8f {
        write(&mut device, port, port as u8 ^ 0x5a);
    }
    for port in 0x81..=0x8f {
        assert_eq!(read(&mut device, port), port as u8 ^ 0x5a);
    }
}

// Test: Interleave low/high address bytes between the two DMA register banks.
// Expected: Each bank advances its own flip-flop without affecting the other.
#[test]
fn controller_banks_have_independent_byte_flip_flops() {
    let mut device = DmaController::new();
    for (port, byte) in [(2, 0x34), (0xc4, 0x78), (2, 0x12), (0xc4, 0x56)] {
        write(&mut device, port, byte);
    }
    assert_eq!(read(&mut device, 2), 0x34);
    assert_eq!(read(&mut device, 0xc4), 0x78);
    assert_eq!(read(&mut device, 2), 0x12);
    assert_eq!(read(&mut device, 0xc4), 0x56);
}

fn assert_invalid_read(dev: &mut DmaController, port: u16) {
    assert!(matches!(
        dev.io_read(port, &mut [0]),
        IoResult::Err(IoError::InvalidRegister)
    ));
}

fn assert_invalid_write(dev: &mut DmaController, port: u16) {
    assert!(matches!(
        dev.io_write(port, &[0]),
        IoResult::Err(IoError::InvalidRegister)
    ));
}

// Test: Request a channel under direction, mode, mask, and disable toggles.
// Expected: Only compatible enabled transfers succeed with composed address.
#[test]
fn mode_direction_and_masks_control_transfer_availability() {
    use IsaDmaTransferDirection::Read as R;
    use IsaDmaTransferDirection::Write as W;
    let mut dev = DmaController::new();
    write_word(&mut dev, 2, false, 0x1234);
    write_word(&mut dev, 2, true, 0x2345);
    write(&mut dev, 0x81, 0x56);
    write(&mut dev, 0x0b, 0x0a);
    assert!(dev.request(2, R).is_none());
    write(&mut dev, 0x0a, 2);
    assert!(dev.request(2, W).is_none());
    assert_eq!(dev.request(2, R).unwrap().address, 0x561234);
    for (port, val, dir, ok) in [
        (8, 4, R, false),
        (8, 0, R, true),
        (0x0a, 6, R, false),
        (0x0e, 0, R, true),
        (0x0b, 2, R, false),
        (0x0b, 0x0e, R, false),
        (0x0b, 6, W, true),
        (0x0f, 4, W, false),
        (0x0f, 0, W, true),
    ] {
        write(&mut dev, port, val);
        assert_eq!(dev.request(2, dir).is_some(), ok);
    }
}

// Test: Complete and re-request channels, issue software requests, read status.
// Expected: Terminal-count bits clear on read/request and remain bank-local.
#[test]
fn completion_and_software_requests_update_clear_on_read_status() {
    let mut device = DmaController::new();
    device.complete(2);
    device.complete(2);
    device.complete(6);
    assert_eq!((read(&mut device, 8), read(&mut device, 8)), (4, 0));
    assert_eq!(read(&mut device, 0xd0), 4);
    write(&mut device, 9, 1);
    assert_eq!(read(&mut device, 8), 2);
    write(&mut device, 0xd2, 3);
    assert_eq!(read(&mut device, 0xd0), 8);
    write(&mut device, 0x0b, 8);
    write(&mut device, 0x0a, 0);
    device.complete(0);
    assert!(device.request(0, IsaDmaTransferDirection::Read).is_some());
    assert_eq!(read(&mut device, 8), 0);
}

// Test: Reset one DMA bank via its command port, then reset the whole device.
// Expected: Bank reset keeps peer/page regs; device reset clears everything.
#[test]
fn bank_reset_and_device_reset_have_distinct_scopes() {
    let mut device = DmaController::new();
    write_word(&mut device, 0, false, 0x1234);
    write_word(&mut device, 4, false, 0x5678);
    write(&mut device, 0x87, 0x9a);
    write(&mut device, 0x0d, 0);
    assert_eq!(
        (
            read_word(&mut device, 0, false),
            read_word(&mut device, 4, false)
        ),
        (0, 0x5678)
    );
    assert_eq!(read(&mut device, 0x87), 0x9a);
    write(&mut device, 0xda, 0);
    assert_eq!(read_word(&mut device, 4, false), 0);
    block_on(device.reset());
    assert_eq!(
        (
            read(&mut device, 0x87),
            device.check_transfer_size(0),
            device.check_transfer_size(4)
        ),
        (0, 0, 0)
    );
    assert!(device.request(0, IsaDmaTransferDirection::Read).is_none());
}

// Test: Snapshot mid-read and mid-write byte phases across both DMA banks.
// Expected: Restore completes the original words with page/mode/masks intact.
#[test]
fn checkpoint_restores_latched_reads_partial_writes_and_transfer_configuration() {
    let mut device = DmaController::new();
    write_word(&mut device, 0, false, 0x1234);
    write_word(&mut device, 0, true, 0x5678);
    write(&mut device, 0x87, 0x9a);
    write(&mut device, 0x0b, 8);
    write(&mut device, 0x0a, 0);
    let mask = read(&mut device, 0x0f);
    assert_eq!(read(&mut device, 0), 0x34);
    write(&mut device, 0xc0, 0xbc);
    let saved = device.save().unwrap();
    block_on(device.reset());
    device.restore(saved).unwrap();
    assert_eq!(read(&mut device, 0), 0x12);
    write(&mut device, 0xc0, 0xde);
    assert_eq!(read_word(&mut device, 4, false), 0xdebc);
    assert_eq!(read_word(&mut device, 0, true), 0x5678);
    assert_eq!(read(&mut device, 0x0f), mask);
    assert_eq!(
        device
            .request(0, IsaDmaTransferDirection::Read)
            .unwrap()
            .address,
        0x9a1234
    );
}

// Test: Access invalid DMA channels, unmapped ports, and write-only ports.
// Expected: Bad channels return none/zero; bad ports return InvalidRegister.
#[test]
fn invalid_channels_and_ports_are_rejected_without_panics() {
    let mut dev = DmaController::new();
    for ch in [8, usize::MAX] {
        assert_eq!(dev.check_transfer_size(ch), 0);
        assert!(dev.request(ch, IsaDmaTransferDirection::Read).is_none());
        dev.complete(ch);
    }
    for port in [0x10, 0x80, 0xe0, u16::MAX] {
        assert_invalid_read(&mut dev, port);
        assert_invalid_write(&mut dev, port);
    }
    for port in [9, 0x0a, 0x0b, 0x0c, 0x0e, 0xd2] {
        assert_invalid_read(&mut dev, port);
    }
    assert_eq!(read(&mut dev, 0x0d), 0);
    let expected = [
        ("page", 0x81..=0x8f),
        ("controller0", 0..=0xf),
        ("controller1", 0xc0..=0xdf),
    ];
    assert_eq!(dev.get_static_regions(), &expected);
}
