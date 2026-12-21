// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral tests for PL011 FIFOs, interrupts, MMIO, reset, and snapshots.

use super::*;
use test_with_tracing::test;
use vmcore::save_restore::SaveRestore;

const UARTINT_TX: u16 = 0x20;

#[derive(InspectMut)]
struct TestSerialIo {
    data: Vec<u8>,
    #[inspect(skip)]
    write_error: Option<ErrorKind>,
    #[inspect(skip)]
    pending_read_when_empty: bool,
    #[inspect(skip)]
    connected: bool,
}

impl TestSerialIo {
    fn pending_loopback() -> Self {
        Self {
            data: Vec::new(),
            write_error: None,
            pending_read_when_empty: true,
            connected: true,
        }
    }

    fn connected(connected: bool) -> Self {
        Self {
            data: Vec::new(),
            write_error: None,
            pending_read_when_empty: false,
            connected,
        }
    }

    fn with_write_error(error: ErrorKind) -> Self {
        Self {
            data: Vec::new(),
            write_error: Some(error),
            pending_read_when_empty: true,
            connected: true,
        }
    }
}

impl SerialIo for TestSerialIo {
    fn is_connected(&self) -> bool {
        self.connected
    }

    fn poll_connect(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.connected = true;
        Poll::Ready(Ok(()))
    }

    fn poll_disconnect(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.connected = false;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for TestSerialIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if self.data.is_empty() {
            if self.pending_read_when_empty {
                return Poll::Pending;
            }
            return Poll::Ready(Err(ErrorKind::ConnectionAborted.into()));
        }
        let n = self.data.as_slice().read(buf)?;
        self.data.drain(..n);
        Poll::Ready(Ok(n))
    }
}

impl AsyncWrite for TestSerialIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(error) = self.write_error.take() {
            return Poll::Ready(Err(error.into()));
        }
        let buf = &buf[..buf.len().min(FIFO_SIZE)];
        self.data.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn make_serial(io: TestSerialIo, irq: LineInterrupt) -> SerialPl011 {
    SerialPl011::new("probe".into(), PL011_SERIAL0_BASE, irq, Box::new(io), None).unwrap()
}

fn serial() -> SerialPl011 {
    make_serial(TestSerialIo::connected(true), LineInterrupt::detached())
}

fn poll_once(serial: &mut SerialPl011) {
    serial.poll_device(&mut Context::from_waker(Waker::noop()));
}

fn configure_snapshot_uart(serial: &mut SerialPl011) {
    write(serial, Register::UARTCR, 0x300);
    for (register, value) in [
        (Register::UARTILPR, 0x7d),
        (Register::UARTIBRD, 0x1234),
        (Register::UARTFBRD, 0x2a),
        (Register::UARTLCR_H, 0x70),
        (Register::UARTIFLS, 0x13),
        (Register::UARTIMSC, 0x7ff),
        (Register::UARTDMACR, 3),
        (Register::UARTCR, 0x381),
    ] {
        write(serial, register, value);
    }
    for byte in [0, 0x81, 0xff] {
        write(serial, Register::UARTDR, byte);
    }
    write(serial, Register::UARTCR, 0x301);
    for byte in [10, 20, 30, 40] {
        write(serial, Register::UARTDR, byte);
    }
    write(serial, Register::UARTIBRD, 0x4321);
    write(serial, Register::UARTFBRD, 0x15);
}

const SNAPSHOT_REGS: &[(Register, u16)] = &[
    (Register::UARTILPR, 0x7d),
    (Register::UARTIBRD, 0x1234),
    (Register::UARTFBRD, 0x2a),
    (Register::UARTLCR_H, 0x70),
    (Register::UARTCR, 0x301),
    (Register::UARTIFLS, 0x13),
    (Register::UARTIMSC, 0x7ff),
    (Register::UARTDMACR, 3),
];

const RESET_REGS: &[(Register, u16)] = &[
    (Register::UARTCR, 0x301),
    (Register::UARTLCR_H, 0x10),
    (Register::UARTIMSC, 0),
    (Register::UARTMIS, 0),
    (Register::UARTIBRD, 0),
    (Register::UARTFBRD, 0),
    (Register::UARTFR, 0x97),
];

fn assert_regs(serial: &mut SerialPl011, expected: &[(Register, u16)]) {
    for &(reg, val) in expected {
        assert_eq!(read(serial, reg), val, "{reg:?}");
    }
}

fn assert_mmio_widths(serial: &mut SerialPl011, reg: Register, input: u16, expected: u16) {
    let addr = PL011_SERIAL0_BASE + u64::from(reg.0);
    serial
        .mmio_write(addr, &[input as u8, (input >> 8) as u8, 0xcc, 0xdd])
        .unwrap();
    write(serial, Register::UARTLCR_H, 0x70);
    for width in [1, 2, 4, 8] {
        let mut actual = vec![0xa5; width];
        serial.mmio_read(addr, &mut actual).unwrap();
        let mut expected_bytes = vec![0; width];
        expected_bytes[0] = expected as u8;
        if width > 1 {
            expected_bytes[1] = (expected >> 8) as u8;
        }
        assert_eq!(actual, expected_bytes, "{reg:?} width {width}");
    }
}

fn assert_invalid_mmio_rejected(serial: &mut SerialPl011, reg: Register, expected: u16) {
    let addr = PL011_SERIAL0_BASE + u64::from(reg.0);
    assert!(matches!(
        serial.mmio_write(addr + 1, &[0, 0]),
        IoResult::Err(IoError::UnalignedAccess)
    ));
    assert!(matches!(
        serial.mmio_write(u64::from(reg.0), &[0]),
        IoResult::Err(IoError::InvalidAccessSize)
    ));
    assert_eq!(read(serial, reg), expected, "{reg:?}");
}

fn assert_unmapped_offsets_rejected(serial: &mut SerialPl011, offsets: &[u64]) {
    for &off in offsets {
        let addr = PL011_SERIAL0_BASE + off;
        assert!(matches!(
            serial.mmio_read(addr, &mut [0xa5; 4]),
            IoResult::Err(IoError::InvalidRegister)
        ));
        assert!(matches!(
            serial.mmio_write(addr, &[0, 0]),
            IoResult::Err(IoError::InvalidRegister)
        ));
    }
}

fn configure_busy_uart(serial: &mut SerialPl011) {
    for (reg, val) in [
        (Register::UARTCR, 0),
        (Register::UARTIBRD, 0x1234),
        (Register::UARTFBRD, 0x2a),
        (Register::UARTLCR_H, 0x70),
        (Register::UARTIMSC, 0x50),
        (Register::UARTCR, 0x381),
        (Register::UARTDR, 0x81),
        (Register::UARTCR, 0x301),
        (Register::UARTDR, 0xff),
        (Register::UARTIBRD, 0x4321),
    ] {
        write(serial, reg, val);
    }
}

// Test: Transfer one byte with FIFOs disabled and RX/TX interrupts unmasked,
//       then consume it and read the empty data register.
// Expected: Queuing clears TX status; delivery asserts RX/TX; consuming clears
//       RX only, and reading empty data returns 0 with empty flags set.
#[test]
fn fifo_disabled_single_byte_transfer_acknowledges_receive_interrupt() {
    let mut serial = make_serial(TestSerialIo::pending_loopback(), LineInterrupt::detached());
    write(&mut serial, Register::UARTCR, 0x300);
    write(&mut serial, Register::UARTLCR_H, 0x60);
    write(&mut serial, Register::UARTIMSC, 0x30);
    write(&mut serial, Register::UARTCR, 0x301);
    write(&mut serial, Register::UARTDR, 0xa5);
    assert_eq!(read(&mut serial, Register::UARTMIS), 0);
    poll_once(&mut serial);
    assert_eq!(read(&mut serial, Register::UARTMIS), 0x30);
    assert_eq!(read(&mut serial, Register::UARTDR), 0xa5);
    assert_eq!(read(&mut serial, Register::UARTMIS), 0x20);
    assert_eq!(read(&mut serial, Register::UARTDR), 0);
    assert_eq!(read(&mut serial, Register::UARTFR) & 0x90, 0x90);
}

// Test: Restore snapshots against backends with opposite connection states.
// Expected: CTS/DSR/DCD match the current backend, not the snapshot, and all
//       three modem-change interrupt bits assert until cleared.
#[test]
fn restore_reconciles_modem_flags_and_change_interrupts_with_current_backend() {
    for (saved_connected, current_connected) in [(true, false), (false, true)] {
        let mut orig = make_serial(
            TestSerialIo::connected(saved_connected),
            LineInterrupt::detached(),
        );
        write(&mut orig, Register::UARTIMSC, 0x0e);
        write(&mut orig, Register::UARTICR, 0x7ff);
        assert_eq!(read(&mut orig, Register::UARTMIS), 0);
        assert_eq!(
            read(&mut orig, Register::UARTFR) & 7,
            if saved_connected { 7 } else { 0 }
        );
        let snapshot = orig.save().unwrap();
        let mut restored = make_serial(
            TestSerialIo::connected(current_connected),
            LineInterrupt::detached(),
        );
        restored.restore(snapshot).unwrap();
        assert_eq!(
            read(&mut restored, Register::UARTFR) & 7,
            if current_connected { 7 } else { 0 }
        );
        assert_eq!(read(&mut restored, Register::UARTMIS), 0x0e);
        write(&mut restored, Register::UARTICR, 0x0e);
        assert_eq!(read(&mut restored, Register::UARTMIS), 0);
    }
}

// Test: Prime TX status, queue bytes across each TX FIFO threshold, and drain
//       through the host backend.
// Expected: TX stays asserted through the threshold, clears one byte above it,
//       reasserts on drain, and returns every queued byte in order.
#[test]
fn transmit_fifo_interrupts_follow_selected_occupancy_boundaries() {
    for (sel, threshold) in [4, 8, 16, 24, 28, 16, 16, 16].into_iter().enumerate() {
        let mut serial = make_serial(TestSerialIo::pending_loopback(), LineInterrupt::detached());
        write(&mut serial, Register::UARTCR, 0x300);
        write(&mut serial, Register::UARTLCR_H, 0x70);
        write(&mut serial, Register::UARTIFLS, sel as u16);
        write(&mut serial, Register::UARTIMSC, UARTINT_TX);
        write(&mut serial, Register::UARTCR, 0x301);
        write(&mut serial, Register::UARTDR, 0xa5);
        poll_once(&mut serial);
        assert_eq!(read(&mut serial, Register::UARTDR), 0xa5);
        for value in 0..threshold {
            assert_ne!(read(&mut serial, Register::UARTMIS) & UARTINT_TX, 0);
            write(&mut serial, Register::UARTDR, value);
        }
        assert_ne!(read(&mut serial, Register::UARTMIS) & UARTINT_TX, 0);
        write(&mut serial, Register::UARTDR, threshold);
        assert_eq!(read(&mut serial, Register::UARTMIS) & UARTINT_TX, 0);
        poll_once(&mut serial);
        assert_ne!(read(&mut serial, Register::UARTMIS) & UARTINT_TX, 0);
        for expected in 0..=threshold {
            assert_eq!(read(&mut serial, Register::UARTFR) & 0x10, 0);
            assert_eq!(read(&mut serial, Register::UARTDR), expected);
        }
        assert_ne!(read(&mut serial, Register::UARTFR) & 0x10, 0);
    }
}

// Test: Disable FIFO mode while enabled, then repeat with the UART stopped and
//       both RX and TX queues populated.
// Expected: The first write is ignored; stopping first clears both queues and
//       leaves empty flags set without replaying stale bytes.
#[test]
fn fifo_disable_requires_a_stopped_uart_and_discards_both_queues() {
    let mut serial = serial();
    write(&mut serial, Register::UARTCR, 0x300);
    write(&mut serial, Register::UARTLCR_H, 0x70);
    write(&mut serial, Register::UARTCR, 0x381);
    write(&mut serial, Register::UARTDR, 0x81);
    write(&mut serial, Register::UARTCR, 0x301);
    write(&mut serial, Register::UARTDR, 0xa5);
    write(&mut serial, Register::UARTLCR_H, 0x60);
    assert_eq!(read(&mut serial, Register::UARTLCR_H), 0x70);
    assert_eq!(read(&mut serial, Register::UARTFR) & 0x90, 0);
    write(&mut serial, Register::UARTCR, 0x300);
    write(&mut serial, Register::UARTLCR_H, 0x60);
    assert_eq!(read(&mut serial, Register::UARTLCR_H), 0x60);
    assert_eq!(read(&mut serial, Register::UARTFR) & 0x90, 0x90);
    write(&mut serial, Register::UARTCR, 0x301);
    poll_once(&mut serial);
    assert_eq!(read(&mut serial, Register::UARTFR) & 0x90, 0x90);
}

// Test: Fail one host write, then send a new batch after recovery.
// Expected: Failed output drops with TX-empty notification and never loops
//       back; the later successful batch returns in exact order.
#[test]
fn host_write_error_drops_only_the_failed_batch_and_allows_later_output() {
    let io = TestSerialIo::with_write_error(ErrorKind::PermissionDenied);
    let mut serial = make_serial(io, LineInterrupt::detached());
    write(&mut serial, Register::UARTIMSC, UARTINT_TX);
    write(&mut serial, Register::UARTICR, 0x7ff);
    for byte in b"failed" {
        write(&mut serial, Register::UARTDR, u16::from(*byte));
    }
    poll_once(&mut serial);
    assert_ne!(read(&mut serial, Register::UARTMIS) & UARTINT_TX, 0);
    assert_eq!(read(&mut serial, Register::UARTFR) & 0x90, 0x90);
    for byte in b"ok" {
        write(&mut serial, Register::UARTDR, u16::from(*byte));
    }
    poll_once(&mut serial);
    for expected in b"ok" {
        assert_eq!(read(&mut serial, Register::UARTFR) & 0x10, 0);
        assert_eq!(read(&mut serial, Register::UARTDR), u16::from(*expected));
    }
    assert_eq!(read(&mut serial, Register::UARTFR) & 0x90, 0x90);
}

// Test: Select each RX FIFO interrupt threshold and fill loopback data up to
//       and across the boundary.
// Expected: RX asserts at the threshold and clears when one read drops
//       occupancy below it, preserving the first byte.
#[test]
fn receive_fifo_interrupts_follow_selected_occupancy_boundaries() {
    for (sel, threshold) in [4, 8, 16, 24, 28, 16, 16, 16].into_iter().enumerate() {
        let mut serial = serial();
        write(&mut serial, Register::UARTCR, 0x300);
        write(&mut serial, Register::UARTLCR_H, 0x70);
        write(&mut serial, Register::UARTIFLS, (sel as u16) << 3);
        write(&mut serial, Register::UARTIMSC, 0x10);
        write(&mut serial, Register::UARTICR, 0x7ff);
        write(&mut serial, Register::UARTCR, 0x381);
        for value in 0..threshold - 1 {
            write(&mut serial, Register::UARTDR, value);
            assert_eq!(read(&mut serial, Register::UARTMIS) & 0x10, 0);
        }
        write(&mut serial, Register::UARTDR, threshold - 1);
        assert_eq!(read(&mut serial, Register::UARTMIS) & 0x10, 0x10);
        assert_eq!(read(&mut serial, Register::UARTDR), 0);
        assert_eq!(read(&mut serial, Register::UARTMIS) & 0x10, 0);
    }
}

// Test: Save nondefault registers, pending baud changes, loopback bytes, and
//       unsent output, then restore into a fresh UART.
// Expected: Pending baud stays distinct until LCR commits it, registers
//       survive, and both FIFOs retain exact byte order.
#[test]
fn snapshot_preserves_registers_pending_baud_and_both_fifo_contents() {
    let mut original = serial();
    configure_snapshot_uart(&mut original);
    let snapshot = original.save().unwrap();
    drop(original);
    let mut restored = serial();
    restored.restore(snapshot).unwrap();
    assert_regs(&mut restored, SNAPSHOT_REGS);
    write(&mut restored, Register::UARTCR, 0x300);
    write(&mut restored, Register::UARTLCR_H, 0x70);
    write(&mut restored, Register::UARTCR, 0x301);
    assert_regs(
        &mut restored,
        &[(Register::UARTIBRD, 0x4321), (Register::UARTFBRD, 0x15)],
    );
    for expected in [0, 0x81, 0xff] {
        assert_eq!(read(&mut restored, Register::UARTDR), expected);
    }
    poll_once(&mut restored);
    for expected in [10, 20, 30, 40] {
        assert_eq!(read(&mut restored, Register::UARTDR), expected);
    }
    assert_ne!(read(&mut restored, Register::UARTFR) & 0x10, 0);
}

// Test: Mask/unmask pending RX sources, selectively clear RX, then drain.
// Expected: Masking preserves raw status/data, timeout holds IRQ high after RX
//       clear, and draining data lowers IRQ.
#[test]
fn interrupt_masking_and_selective_acknowledgment_preserve_pending_receive_data() {
    let target = vmcore::line_interrupt::test_helpers::TestLineInterruptTarget::new_arc();
    let irq = LineInterrupt::new_with_target("uart", target.clone(), 42);
    let mut s = make_serial(TestSerialIo::connected(true), irq);
    for (r, v) in [
        (Register::UARTCR, 0x300),
        (Register::UARTLCR_H, 0x60),
        (Register::UARTIMSC, 0),
        (Register::UARTICR, 0x7ff),
        (Register::UARTCR, 0x381),
        (Register::UARTDR, 0x81),
    ] {
        write(&mut s, r, v);
    }
    assert_eq!(read(&mut s, Register::UARTRIS) & 0x50, 0x50);
    assert!(!target.is_high(42) && read(&mut s, Register::UARTMIS) == 0);
    write(&mut s, Register::UARTIMSC, 0x50);
    assert!(target.is_high(42) && read(&mut s, Register::UARTMIS) == 0x50);
    write(&mut s, Register::UARTICR, 0x10);
    assert!(target.is_high(42) && read(&mut s, Register::UARTMIS) == 0x40);
    write(&mut s, Register::UARTIMSC, 0);
    assert!(!target.is_high(42) && read(&mut s, Register::UARTRIS) & 0x50 == 0x40);
    write(&mut s, Register::UARTIMSC, 0x40);
    assert!(target.is_high(42) && read(&mut s, Register::UARTDR) == 0x81);
    assert!(!target.is_high(42) && read(&mut s, Register::UARTMIS) == 0);
    assert_eq!(read(&mut s, Register::UARTRIS) & 0x50, 0);
    assert_ne!(read(&mut s, Register::UARTFR) & 0x10, 0);
}

// Test: Write and read registers across 1/2/4/8-byte little-endian widths.
// Expected: Reserved bits mask cleanly, wider reads zero-pad upper bytes, and
//       byte writes to UARTILPR and UARTCR masking preserve exact bits.
#[test]
fn mmio_widths_mask_reserved_bits_and_zero_pad_reads() {
    let mut serial = serial();
    assert_eq!(
        serial.get_static_regions(),
        &[("registers", PL011_SERIAL0_BASE..=PL011_SERIAL0_BASE + 0xfff)]
    );
    write(&mut serial, Register::UARTCR, 0);
    for (reg, input, expected) in [
        (Register::UARTILPR, 0xa55au16, 0x5au16),
        (Register::UARTIBRD, 0xa55a, 0xa55a),
        (Register::UARTFBRD, 0xffff, 0x3f),
        (Register::UARTIFLS, 0xffd5, 0x15),
        (Register::UARTIMSC, 0xffff, 0x7ff),
        (Register::UARTDMACR, 0xffff, 7),
    ] {
        assert_mmio_widths(&mut serial, reg, input, expected);
    }
    serial
        .mmio_write(u64::from(Register::UARTILPR.0), &[0x81])
        .unwrap();
    assert_eq!(read(&mut serial, Register::UARTILPR), 0x81);
    write(&mut serial, Register::UARTCR, 0xffff);
    assert_eq!(read(&mut serial, Register::UARTCR), 0xff87);
}

// Test: Reject unaligned base addresses, unaligned/1-byte MMIO writes, and
//       unmapped offsets.
// Expected: Specific errors are returned and existing register values remain
//       unchanged after every rejected access.
#[test]
fn unaligned_and_invalid_mmio_accesses_preserve_registers() {
    let bad = SerialPl011::new(
        "unaligned".into(),
        PL011_SERIAL0_BASE + 4,
        LineInterrupt::detached(),
        Box::new(TestSerialIo::connected(true)),
        None,
    );
    assert!(matches!(
        bad,
        Err(ConfigurationError::UnalignedBaseAddress(a)) if a == PL011_SERIAL0_BASE + 4
    ));
    let mut serial = serial();
    write(&mut serial, Register::UARTCR, 0);
    let regs = [
        (Register::UARTIBRD, 0xa55a),
        (Register::UARTIFLS, 0x15),
        (Register::UARTIMSC, 0x7ff),
        (Register::UARTDMACR, 7),
    ];
    for (r, v) in regs {
        write(&mut serial, r, v);
    }
    write(&mut serial, Register::UARTLCR_H, 0x70);
    for (r, expected) in regs {
        assert_invalid_mmio_rejected(&mut serial, r, expected);
    }
    assert_unmapped_offsets_rejected(&mut serial, &[0x04c, 0xfdc]);
}

// Test: Reset a configured UART with queued RX/TX bytes and an asserted IRQ
//       while a peer UART's interrupt stays asserted.
// Expected: Reset clears only this UART's state and pending baud while keeping
//       the peer IRQ high and allowing later transfers.
#[async_test]
async fn reset_discards_queued_data_and_configuration_without_lowering_peer_irq() {
    let target = vmcore::line_interrupt::test_helpers::TestLineInterruptTarget::new_arc();
    let peer = LineInterrupt::new_with_target("peer", target.clone(), 43);
    peer.set_level(true);
    let irq = LineInterrupt::new_with_target("uart", target.clone(), 42);
    let mut serial = make_serial(TestSerialIo::pending_loopback(), irq);
    configure_busy_uart(&mut serial);
    assert!(target.is_high(42) && target.is_high(43));
    serial.reset().await;
    assert_regs(&mut serial, RESET_REGS);
    assert!(!target.is_high(42) && target.is_high(43));
    write(&mut serial, Register::UARTCR, 0);
    write(&mut serial, Register::UARTLCR_H, 0x70);
    assert_eq!(read(&mut serial, Register::UARTIBRD), 0);
    write(&mut serial, Register::UARTCR, 0x301);
    write(&mut serial, Register::UARTDR, 0xa5);
    poll_once(&mut serial);
    assert_eq!(read(&mut serial, Register::UARTDR), 0xa5);
    assert_eq!(read(&mut serial, Register::UARTFR) & 0x90, 0x90);
    assert!(target.is_high(43));
}

// Test: Defer an empty data-register read, issue an unrelated read, then
//       deliver two bytes across 1/2/4/8-byte completion widths.
// Expected: The deferred token gets only the first byte zero-padded, the
//       second byte stays readable, and progress resets the throttle.
#[async_test]
async fn deferred_data_reads_preserve_token_width_and_remaining_input(driver: DefaultDriver) {
    for width in [1, 2, 4, 8] {
        let (backend, handle) = DebuggerBackend::new();
        let mut serial = new_throttle_serial(driver.clone(), backend);
        for _ in 0..DEBUGGER_EMPTY_POLL_THRESHOLD {
            assert_eq!(read(&mut serial, Register::UARTDR), 0);
        }
        let mut bytes = vec![0xa5; width];
        let token = match serial.mmio_read(u64::from(Register::UARTDR.0), &mut bytes) {
            IoResult::Defer(token) => token,
            other => panic!("expected deferred data read, got {other:?}"),
        };
        assert_eq!(read(&mut serial, Register::UARTCR), 0x301);
        handle.inject_rx(&[0x81, 0xff]);
        let actual = complete_deferred(&mut serial, token, width).await;
        let mut expected = vec![0; width];
        expected[0] = 0x81;
        assert_eq!(actual, expected);
        assert_eq!(read(&mut serial, Register::UARTDR), 0xff);
        assert_eq!(read(&mut serial, Register::UARTDR), 0);
    }
}
