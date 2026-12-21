// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Nested cascade specific-EOI priority reference tests for the dual PIC.

use super::create_pic;
use super::read_port;
use chipset_device::interrupt::AcknowledgePicInterrupt;
use chipset_device::pio::PortIoIntercept;
use test_with_tracing::test;

fn isr_pair(pic: &mut super::DualPic) -> (u8, u8) {
    (read_port(pic, 0x20), read_port(pic, 0xa0))
}

// Test: Nest a primary IRQ over a slave IRQ with a second slave IRQ pending.
// Expected: Specific EOIs cannot bypass cascade priority; both finish cleanly.
#[test]
fn specific_eois_preserve_nested_cascade_priority() {
    let (ready, mut pic) = create_pic();
    pic.set_irq(9, true);
    assert!(ready() && pic.acknowledge_interrupt() == Some(0x39));
    pic.set_irq(10, true);
    assert!(!ready());
    pic.set_irq(1, true);
    assert!(ready() && pic.acknowledge_interrupt() == Some(0x31));
    pic.io_write(0x20, &[0x0b]).unwrap();
    pic.io_write(0xa0, &[0x0b]).unwrap();
    assert_eq!(isr_pair(&mut pic), (0x06, 0x02));
    pic.io_write(0x20, &[0x61]).unwrap();
    assert!(!ready() && pic.acknowledge_interrupt().is_none());
    assert_eq!(isr_pair(&mut pic), (0x04, 0x02));
    pic.io_write(0xa0, &[0x61]).unwrap();
    assert!(!ready() && read_port(&mut pic, 0xa0) == 0);
    pic.io_write(0x20, &[0x62]).unwrap();
    assert!(ready() && pic.acknowledge_interrupt() == Some(0x3a));
    assert!(!ready() && isr_pair(&mut pic) == (0x04, 0x04));
    pic.io_write(0xa0, &[0x62]).unwrap();
    pic.io_write(0x20, &[0x62]).unwrap();
    assert_eq!(isr_pair(&mut pic), (0, 0));
    assert!(!ready() && pic.acknowledge_interrupt().is_none());
}
