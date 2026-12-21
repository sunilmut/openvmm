// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Additional dual-PIC paired command, initialization, ELCR, and error tests.

use super::*;
use chipset_device::pio::ExternallyManagedPortIoIntercepts;
use chipset_device::pio::PortIoIntercept;
use futures::executor::block_on;
use test_with_tracing::test;
use vmcore::line_interrupt::test_helpers::TestLineInterruptTarget;
use vmcore::save_restore::SaveRestore;

const IV_BASE: u8 = 0x30;

pub(super) fn create_pic() -> (impl Fn() -> bool, DualPic) {
    let ready = TestLineInterruptTarget::new_arc();
    let mut pic = DualPic::new(
        LineInterrupt::new_with_target("ready", ready.clone(), 0),
        &mut ExternallyManagedPortIoIntercepts,
    );
    for (port, value) in [
        (0x20, 0x11),
        (0x21, IV_BASE),
        (0x21, 0x04),
        (0x21, 0x01),
        (0xa0, 0x11),
        (0xa1, IV_BASE + 8),
        (0xa1, 0x02),
        (0xa1, 0x01),
    ] {
        pic.io_write(port, &[value]).unwrap();
    }
    (move || ready.is_high(0), pic)
}

pub(super) fn read_port(pic: &mut DualPic, port: u16) -> u8 {
    let mut value = [0];
    pic.supports_pio()
        .unwrap()
        .io_read(port, &mut value)
        .unwrap();
    value[0]
}

// Test: Apply the Hyper-V paired command write at either PIC's command port.
// Expected: Each byte selects its own IRR/ISR regardless of port ordering.
#[test]
fn paired_command_writes_preserve_primary_and_secondary_ordering() {
    for port in [0x20, 0xa0] {
        let (_, mut pic) = create_pic();
        pic.set_irq(1, true);
        pic.set_irq(9, true);
        let cmd = if port == 0x20 {
            [0x0a, 0x0b]
        } else {
            [0x0b, 0x0a]
        };
        pic.io_write(port, &cmd).unwrap();
        assert_eq!(
            (read_port(&mut pic, 0x20), read_port(&mut pic, 0xa0)),
            (0x06, 0)
        );
        assert_eq!(pic.acknowledge_interrupt(), Some(0x31));
        let cmd = if port == 0x20 {
            [0x0b, 0x0a]
        } else {
            [0x0a, 0x0b]
        };
        pic.io_write(port, &cmd).unwrap();
        assert_eq!(
            (read_port(&mut pic, 0x20), read_port(&mut pic, 0xa0)),
            (0x02, 0x02)
        );
    }
}

// Test: Checkpoint before init and after each primary-PIC init command word.
// Expected: Restore resumes the next word and delivers the configured vector.
#[test]
fn checkpoint_resumes_every_initialization_phase() {
    let init = [(0x20, 0x11), (0x21, 0x50), (0x21, 0x04), (0x21, 0x01)];
    for completed in 0..=init.len() {
        let (ready, mut pic) = create_pic();
        block_on(pic.reset());
        for &(port, value) in &init[..completed] {
            pic.io_write(port, &[value]).unwrap();
        }
        let saved = pic.save().unwrap();
        block_on(pic.reset());
        pic.restore(saved).unwrap();
        for &(port, value) in &init[completed..] {
            pic.io_write(port, &[value]).unwrap();
        }
        pic.supports_line_interrupt_target()
            .unwrap()
            .set_irq(1, true);
        assert!(ready(), "initialization phase {completed}");
        let ack = pic.supports_acknowledge_pic_interrupt().unwrap();
        assert_eq!(ack.acknowledge_interrupt(), Some(0x51));
        assert!(!ready());
    }
}

// Test: Write distinct masks and ELCR values to both banks before checkpoint.
// Expected: Registers restore independently; masked IRQs fire when unmasked.
#[test]
fn mask_and_elcr_registers_restore_independently_for_both_banks() {
    let (ready, mut pic) = create_pic();
    let registers = [(0x21, 0x02), (0xa1, 0x40), (0x4d0, 0x80), (0x4d1, 0x08)];
    for (port, value) in registers {
        pic.io_write(port, &[value]).unwrap();
        assert_eq!(read_port(&mut pic, port), value);
    }
    let saved = pic.save().unwrap();
    block_on(pic.reset());
    pic.restore(saved).unwrap();
    for (port, value) in registers {
        assert_eq!(read_port(&mut pic, port), value);
    }
    pic.set_irq(1, true);
    assert!(!ready());
    pic.io_write(0x21, &[0]).unwrap();
    assert!(ready());
    assert_eq!(pic.acknowledge_interrupt(), Some(0x31));
    assert_eq!(pic.valid_lines(), &[0..=1, 3..=15]);
}

fn assert_bad_size(pic: &mut DualPic, size: usize) {
    let mut bytes = vec![0xa5; size];
    assert!(matches!(
        pic.io_read(0x20, &mut bytes),
        IoResult::Err(IoError::InvalidAccessSize)
    ));
    assert_eq!(bytes, vec![0xa5; size]);
    assert!(matches!(
        pic.io_write(0x21, &vec![0xff; size]),
        IoResult::Err(IoError::InvalidAccessSize)
    ));
    assert_eq!(read_port(pic, 0x21), 0);
}

fn assert_bad_port(pic: &mut DualPic, port: u16) {
    let mut value = [0xa5];
    assert!(matches!(
        pic.io_read(port, &mut value),
        IoResult::Err(IoError::InvalidRegister)
    ));
    assert_eq!(value, [0xa5]);
    assert!(matches!(
        pic.io_write(port, &[0xff]),
        IoResult::Err(IoError::InvalidRegister)
    ));
}

// Test: Issue invalid PIC reads and writes while a valid interrupt waits.
// Expected: Errors preserve buffers, masks, and the pending interrupt.
#[test]
fn invalid_accesses_do_not_consume_pending_interrupts_or_change_masks() {
    let (ready, mut pic) = create_pic();
    pic.set_irq(1, true);
    for size in [0, 2, 4, 8] {
        assert_bad_size(&mut pic, size);
    }
    for port in [0, 0x22, 0xa2, 0x4d2, u16::MAX] {
        assert_bad_port(&mut pic, port);
    }
    assert!(ready());
    assert_eq!(pic.acknowledge_interrupt(), Some(0x31));
}

// Test: Read unselected command ports, then poll both banks with no request.
// Expected: Unselected reads return 0; empty polls return line 7 quietly.
#[test]
fn unselected_and_spurious_poll_reads_leave_ready_deasserted() {
    let (ready, mut pic) = create_pic();
    for port in [0x20, 0xa0] {
        assert_eq!(read_port(&mut pic, port), 0);
        pic.io_write(port, &[0x0c]).unwrap();
        assert_eq!(read_port(&mut pic, port), 7);
        assert!(!ready());
    }
    assert_eq!(pic.acknowledge_interrupt(), None);
}

mod reference_tests;
