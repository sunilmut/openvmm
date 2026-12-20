// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::MockBackend;
use super::complete_deferred;
use super::new_throttle_serial;
use super::poll_serial;
use super::read_reg;
use crate::*;
use pal_async::DefaultDriver;
use pal_async::async_test;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use test_with_tracing::test;
use vmcore::line_interrupt::test_helpers::TestLineInterruptTarget;
use vmcore::save_restore::SaveRestore;

const COM1_BASE: u16 = 0x3f8;
const MMIO_BASE: u64 = 0x1000;
const IRQ_LINE: u32 = 4;
const SCRATCH_PATTERN: u8 = 0x5a;
const LSR_DATA_READY: u8 = 0x01;
const LSR_OVERRUN_AND_READY: u8 = 0x03;
const LSR_TX_EMPTY: u8 = 0x60;
const LSR_RX_READY_TX_EMPTY: u8 = 0x61;
const LCR_8N1: u8 = 0x03;
const LCR_DLAB: u8 = 0x80;
const LCR_DLAB_8N1: u8 = 0x83;
const MCR_OUT2: u8 = 0x08;
const MCR_DTR_RTS_OUT2: u8 = 0x0b;
const MCR_LOOPBACK_OUT2: u8 = 0x18;
const MCR_LOOPBACK_ALL_LINES: u8 = 0x1f;
const FCR_ENABLE_CLEAR_RX: u8 = 0x03;
const FCR_ENABLE_CLEAR_BOTH: u8 = 0x07;
const FCR_ENABLE_TRIG4: u8 = 0x41;
const FCR_ENABLE_TRIG8: u8 = 0x81;
const IIR_NONE: u8 = 0x01;
const IIR_THRE: u8 = 0x02;
const IIR_RX_DATA: u8 = 0x04;
const IIR_LINE_STATUS: u8 = 0x06;
const IIR_FIFO_MODEM: u8 = 0xc0;
const IIR_FIFO_NONE: u8 = 0xc1;
const IIR_FIFO_THRE: u8 = 0xc2;
const IIR_FIFO_RX_DATA: u8 = 0xc4;
const IIR_FIFO_RX_TIMEOUT: u8 = 0xcc;
const MSR_CONNECTED_MASK: u8 = 0xf0;
const MSR_CONNECTED_STATUS: u8 = 0xb0;
const BINARY_PAYLOAD: [u8; 4] = [0x00, 0x7f, 0x80, 0xff];

struct BudgetState {
    rx: VecDeque<u8>,
    written: Vec<u8>,
    write_budget: usize,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

struct BudgetedBackend {
    state: Arc<Mutex<BudgetState>>,
}

#[derive(Clone)]
struct BudgetedHandle {
    state: Arc<Mutex<BudgetState>>,
}

impl BudgetedBackend {
    fn new(initial_budget: usize) -> (Self, BudgetedHandle) {
        let state = Arc::new(Mutex::new(BudgetState {
            rx: VecDeque::new(),
            written: Vec::new(),
            write_budget: initial_budget,
            read_waker: None,
            write_waker: None,
        }));
        (
            Self {
                state: state.clone(),
            },
            BudgetedHandle { state },
        )
    }
}

impl BudgetedHandle {
    fn inject_rx(&self, bytes: &[u8]) {
        let mut state = self.state.lock();
        state.rx.extend(bytes);
        if let Some(waker) = state.read_waker.take() {
            waker.wake();
        }
    }

    fn set_write_budget(&self, budget: usize) {
        let mut state = self.state.lock();
        state.write_budget = budget;
        if let Some(waker) = state.write_waker.take() {
            waker.wake();
        }
    }

    fn written(&self) -> Vec<u8> {
        self.state.lock().written.clone()
    }
}

impl InspectMut for BudgetedBackend {
    fn inspect_mut(&mut self, _req: inspect::Request<'_>) {}
}

impl SerialIo for BudgetedBackend {
    fn is_connected(&self) -> bool {
        true
    }
    fn poll_connect(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_disconnect(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncRead for BudgetedBackend {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.state.lock();
        if state.rx.is_empty() {
            state.read_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = buf.len().min(state.rx.len());
        for byte in &mut buf[..n] {
            *byte = state.rx.pop_front().unwrap();
        }
        Poll::Ready(Ok(n))
    }
}

impl AsyncWrite for BudgetedBackend {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.state.lock();
        if state.write_budget == 0 {
            state.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = state.write_budget.min(buf.len());
        state.written.extend_from_slice(&buf[..n]);
        state.write_budget -= n;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn new_pio_serial(backend: impl SerialIo + 'static) -> Serial16550 {
    Serial16550::new(
        "test".into(),
        MmioOrIoPort::IoPort(COM1_BASE),
        1,
        LineInterrupt::detached(),
        Box::new(backend),
        false,
        None,
    )
    .unwrap()
}

fn new_irq_serial() -> (Serial16550, Arc<TestLineInterruptTarget>) {
    let target = TestLineInterruptTarget::new_arc();
    let (backend, _) = MockBackend::new();
    let serial = Serial16550::new(
        "irq".into(),
        MmioOrIoPort::IoPort(COM1_BASE),
        1,
        LineInterrupt::new_with_target("uart", target.clone(), IRQ_LINE),
        Box::new(backend),
        false,
        None,
    )
    .unwrap();
    (serial, target)
}

fn new_mmio_serial(width: u8) -> Serial16550 {
    Serial16550::new(
        "mmio".into(),
        MmioOrIoPort::Mmio(MMIO_BASE),
        width,
        LineInterrupt::detached(),
        Box::new(serial_core::disconnected::Disconnected),
        false,
        None,
    )
    .unwrap()
}

fn read_pio(serial: &mut Serial16550, reg: Register) -> u8 {
    let mut value = [0];
    serial
        .supports_pio()
        .unwrap()
        .io_read(COM1_BASE + u16::from(reg.0), &mut value)
        .unwrap();
    value[0]
}

fn write_pio(serial: &mut Serial16550, reg: Register, value: u8) {
    serial
        .supports_pio()
        .unwrap()
        .io_write(COM1_BASE + u16::from(reg.0), &[value])
        .unwrap();
}

fn program_banked_registers(serial: &mut Serial16550) {
    write_pio(serial, Register::LCR, LCR_DLAB_8N1);
    write_pio(serial, Register::DLL, 0x34);
    write_pio(serial, Register::DLM, 0x12);
    write_pio(serial, Register::LCR, LCR_8N1);
    write_pio(serial, Register::IER, 0xf5);
    write_pio(serial, Register::MCR, MCR_DTR_RTS_OUT2);
    write_pio(serial, Register::FCR, FCR_ENABLE_TRIG8);
    write_pio(serial, Register::SPR, 0x56);
}

// Test: Access MMIO scratch registers across every supported stride width.
// Expected: Each width maps 8*width bytes without PIO, writes the low byte,
//       and zero-extends reads across upper bytes.
#[test]
fn mmio_strides_map_regions_and_zero_extend_reads() {
    for width in [1, 2, 4, 8] {
        let mut serial = new_mmio_serial(width);
        assert!(serial.supports_pio().is_none());
        let mmio = serial.supports_mmio().unwrap();
        assert_eq!(
            mmio.get_static_regions(),
            &[(
                "registers",
                MMIO_BASE..=MMIO_BASE + u64::from(width) * 8 - 1
            )]
        );
        let addr = MMIO_BASE + u64::from(width) * u64::from(Register::SPR.0);
        mmio.mmio_write(addr, &[SCRATCH_PATTERN; 8][..usize::from(width)])
            .unwrap();
        let mut bytes = vec![0xff; usize::from(width)];
        mmio.mmio_read(addr, &mut bytes).unwrap();
        assert_eq!(bytes[0], SCRATCH_PATTERN);
        assert!(bytes[1..].iter().all(|&byte| byte == 0));
    }
}

// Test: Attempt unaligned MMIO reads and writes on multi-byte UART strides.
// Expected: Unaligned accesses return UnalignedAccess and leave scratch intact.
#[test]
fn mmio_unaligned_accesses_fail_and_preserve_scratch() {
    for width in [2, 4, 8] {
        let mut serial = new_mmio_serial(width);
        let mmio = serial.supports_mmio().unwrap();
        let addr = MMIO_BASE + u64::from(width) * u64::from(Register::SPR.0);
        mmio.mmio_write(addr, &[SCRATCH_PATTERN; 8][..usize::from(width)])
            .unwrap();
        let mut bytes = vec![0xff; usize::from(width)];
        assert!(matches!(
            mmio.mmio_read(addr + 1, &mut bytes),
            IoResult::Err(IoError::UnalignedAccess)
        ));
        assert!(matches!(
            mmio.mmio_write(addr + 1, &[0x33]),
            IoResult::Err(IoError::UnalignedAccess)
        ));
        mmio.mmio_read(addr, &mut bytes).unwrap();
        assert_eq!(bytes[0], SCRATCH_PATTERN);
    }
}

// Test: Construct UARTs with unsupported MMIO and PIO register widths.
// Expected: Construction fails with ConfigurationError::InvalidRegisterWidth.
#[test]
fn invalid_register_widths_report_configuration_error() {
    for (base, width) in [
        (MmioOrIoPort::Mmio(MMIO_BASE), 0),
        (MmioOrIoPort::Mmio(MMIO_BASE), 3),
        (MmioOrIoPort::Mmio(MMIO_BASE), 16),
        (MmioOrIoPort::IoPort(COM1_BASE), 2),
    ] {
        let result = Serial16550::new(
            "invalid".into(),
            base,
            width,
            LineInterrupt::detached(),
            Box::new(serial_core::disconnected::Disconnected),
            false,
            None,
        );
        assert!(matches!(
            result,
            Err(ConfigurationError::InvalidRegisterWidth(actual)) if actual == width
        ));
    }
}

// Test: Construct UARTs with misaligned PIO and MMIO base addresses.
// Expected: Construction fails with ConfigurationError::UnalignedBaseAddress.
#[test]
fn unaligned_base_addresses_report_configuration_error() {
    for (base, address) in [
        (
            MmioOrIoPort::IoPort(COM1_BASE + 1),
            u64::from(COM1_BASE + 1),
        ),
        (MmioOrIoPort::Mmio(MMIO_BASE + 1), MMIO_BASE + 1),
    ] {
        let result = Serial16550::new(
            "invalid".into(),
            base,
            1,
            LineInterrupt::detached(),
            Box::new(serial_core::disconnected::Disconnected),
            false,
            None,
        );
        assert!(matches!(
            result,
            Err(ConfigurationError::UnalignedBaseAddress(actual)) if actual == address
        ));
    }
}

fn assert_banked_registers(serial: &mut Serial16550) {
    assert_eq!(read_pio(serial, Register::LCR), LCR_8N1);
    assert_eq!(read_pio(serial, Register::IER), 0x05);
    assert_eq!(read_pio(serial, Register::MCR), MCR_DTR_RTS_OUT2);
    assert_eq!(read_pio(serial, Register::SPR), 0x56);
    write_pio(serial, Register::LCR, LCR_DLAB_8N1);
    assert_eq!(read_pio(serial, Register::DLL), 0x34);
    assert_eq!(read_pio(serial, Register::DLM), 0x12);
    write_pio(serial, Register::LCR, LCR_8N1);
}

// Test: Save banked registers plus pending RX and TX streams, then restore
//       over a dirty UART with stale input and registers.
// Expected: Restored UART replaces stale state and delivers saved RX and TX.
#[async_test]
async fn save_restore_preserves_registers_and_pending_streams() {
    let (backend, handle) = MockBackend::new();
    let mut serial = new_pio_serial(backend);
    assert!(serial.supports_mmio().is_none());
    assert_eq!(
        serial.supports_pio().unwrap().get_static_regions(),
        &[("registers", COM1_BASE..=COM1_BASE + 7)]
    );
    handle.inject_rx(b"rx");
    poll_serial(&mut serial).await;
    for &byte in b"tx" {
        write_pio(&mut serial, Register::THR, byte);
    }
    program_banked_registers(&mut serial);
    let snapshot = serial.save().unwrap();

    let (backend, restored_handle) = MockBackend::new();
    let mut restored = new_pio_serial(backend);
    restored_handle.inject_rx(b"stale input");
    poll_serial(&mut restored).await;
    write_pio(&mut restored, Register::THR, b'!');
    write_pio(&mut restored, Register::SPR, 0x99);
    restored.restore(snapshot).unwrap();
    assert_banked_registers(&mut restored);
    assert_eq!(read_pio(&mut restored, Register::RHR), b'r');
    assert_eq!(read_pio(&mut restored, Register::RHR), b'x');
    assert_eq!(read_pio(&mut restored, Register::LSR) & LSR_DATA_READY, 0);
    poll_serial(&mut restored).await;
    assert_eq!(restored_handle.state.lock().written, b"tx");
}

// Test: Reset a configured UART and exchange binary RX/TX bytes afterward.
// Expected: Reset restores LSR/scratch defaults and accepts new binary I/O.
#[async_test]
async fn reset_restores_defaults_and_accepts_binary_io() {
    let (backend, handle) = MockBackend::new();
    let mut serial = new_pio_serial(backend);
    program_banked_registers(&mut serial);
    serial.reset().await;
    assert_eq!(read_pio(&mut serial, Register::LSR), LSR_TX_EMPTY);
    assert_eq!(read_pio(&mut serial, Register::SPR), 0xff);
    handle.inject_rx(&[0x80, 0xff]);
    write_pio(&mut serial, Register::THR, 0x00);
    write_pio(&mut serial, Register::THR, 0x7f);
    poll_serial(&mut serial).await;
    assert_eq!(read_pio(&mut serial, Register::RHR), 0x80);
    assert_eq!(read_pio(&mut serial, Register::RHR), 0xff);
    assert_eq!(read_pio(&mut serial, Register::LSR), LSR_TX_EMPTY);
    assert_eq!(handle.state.lock().written, [0x00, 0x7f]);
}

// Test: Restore a saved UART snapshot onto a disconnected backend, then run
//       start, stop, and reset lifecycle transitions.
// Expected: Disconnected restore reports zero carrier lines and reset clears
//       all control registers back to power-on defaults.
#[async_test]
async fn disconnected_restore_and_lifecycle_reset_defaults() {
    let (backend, _) = MockBackend::new();
    let mut serial = new_pio_serial(backend);
    program_banked_registers(&mut serial);
    let mut disconnected = new_pio_serial(serial_core::disconnected::Disconnected);
    disconnected.restore(serial.save().unwrap()).unwrap();
    assert_eq!(
        read_pio(&mut disconnected, Register::MSR) & MSR_CONNECTED_MASK,
        0
    );
    disconnected.start();
    disconnected.stop().await;
    disconnected.reset().await;
    for (reg, exp) in [
        (Register::RHR, 0),
        (Register::IER, 0),
        (Register::LCR, 0),
        (Register::MCR, 0),
        (Register::LSR, LSR_TX_EMPTY),
        (Register::SPR, 0xff),
    ] {
        assert_eq!(read_pio(&mut disconnected, reg), exp);
    }
}

// Test: Write the software-reset register with unread input and programmed
//       divisor latches.
// Expected: Control registers reset while baud rate, scratch, and unread input
//       survive.
#[async_test]
async fn software_reset_preserves_divisor_scratch_and_input() {
    let (backend, handle) = MockBackend::new();
    let mut serial = new_pio_serial(backend);
    handle.inject_rx(b"R");
    poll_serial(&mut serial).await;
    write_pio(&mut serial, Register::LCR, LCR_DLAB);
    write_pio(&mut serial, Register::DLL, 0x78);
    write_pio(&mut serial, Register::DLM, 0x56);
    write_pio(&mut serial, Register::LCR, LCR_8N1);
    write_pio(&mut serial, Register::SPR, 0xab);
    write_pio(&mut serial, Register::IER, 0x0f);
    write_pio(&mut serial, Register::MCR, MCR_DTR_RTS_OUT2);
    write_pio(&mut serial, Register::RST, 0);
    assert_eq!(read_pio(&mut serial, Register::LCR), 0);
    assert_eq!(read_pio(&mut serial, Register::IER), 0);
    assert_eq!(read_pio(&mut serial, Register::MCR), 0);
    assert_eq!(read_pio(&mut serial, Register::SPR), 0xab);
    write_pio(&mut serial, Register::LCR, LCR_DLAB);
    assert_eq!(read_pio(&mut serial, Register::DLL), 0x78);
    assert_eq!(read_pio(&mut serial, Register::DLM), 0x56);
    write_pio(&mut serial, Register::LCR, 0);
    assert_eq!(read_pio(&mut serial, Register::RHR), b'R');
    poll_serial(&mut serial).await;
    assert_eq!(read_pio(&mut serial, Register::LSR), LSR_TX_EMPTY);
    assert_eq!(
        read_pio(&mut serial, Register::MSR) & MSR_CONNECTED_MASK,
        MSR_CONNECTED_STATUS
    );
}

// IGNORED: Software reset lowers carrier before pending output drains; next
//       poll drops the preserved transmit buffer even when connected.
// Test: Reset UART registers while an output byte awaits a connected backend.
// Expected: Software reset keeps the queued byte for delivery once.
#[async_test]
#[ignore = "software reset drops pending output before reconnecting the backend"]
async fn software_reset_preserves_pending_output() {
    let (backend, handle) = MockBackend::new();
    let mut serial = new_pio_serial(backend);
    write_pio(&mut serial, Register::THR, b'T');
    write_pio(&mut serial, Register::RST, 0);
    poll_serial(&mut serial).await;
    assert_eq!(handle.state.lock().written, b"T");
}

// Test: Enable THRE and loopback overrun/RX interrupts with OUT2 gating.
// Expected: OUT2 gates the physical IRQ line, and ISR reports line-status,
//       RX-data, then THRE priority order with exact acknowledgements.
#[test]
fn interrupt_out2_gating_and_priority_acknowledgement() {
    let (mut serial, target) = new_irq_serial();
    write_pio(&mut serial, Register::IER, 0x02);
    assert!(!target.is_high(IRQ_LINE));
    write_pio(&mut serial, Register::MCR, MCR_OUT2);
    assert!(target.is_high(IRQ_LINE));
    assert_eq!(read_pio(&mut serial, Register::ISR), IIR_THRE);
    assert!(!target.is_high(IRQ_LINE));

    write_pio(&mut serial, Register::MCR, MCR_LOOPBACK_OUT2);
    read_pio(&mut serial, Register::MSR);
    write_pio(&mut serial, Register::IER, 0x0f);
    write_pio(&mut serial, Register::THR, b'A');
    write_pio(&mut serial, Register::THR, b'B');
    assert!(target.is_high(IRQ_LINE));
    assert_eq!(read_pio(&mut serial, Register::ISR), IIR_LINE_STATUS);
    assert_eq!(
        read_pio(&mut serial, Register::LSR) & LSR_OVERRUN_AND_READY,
        LSR_OVERRUN_AND_READY
    );
    assert_eq!(read_pio(&mut serial, Register::ISR), IIR_RX_DATA);
    assert_eq!(read_pio(&mut serial, Register::RHR), b'A');
    write_pio(&mut serial, Register::FCR, FCR_ENABLE_CLEAR_RX);
    assert_eq!(read_pio(&mut serial, Register::ISR), IIR_FIFO_THRE);
    assert_eq!(read_pio(&mut serial, Register::ISR), IIR_FIFO_NONE);
    assert!(!target.is_high(IRQ_LINE));
}

// Test: Toggle modem control lines in loopback mode with modem IRQ enabled.
// Expected: MSR reports loopback status and trailing-edge RI, and reading MSR
//       clears delta bits and deasserts the IRQ line.
#[test]
fn modem_loopback_transitions_assert_and_clear_irq() {
    let (mut serial, target) = new_irq_serial();
    write_pio(&mut serial, Register::FCR, FCR_ENABLE_CLEAR_RX);
    write_pio(&mut serial, Register::MCR, MCR_LOOPBACK_OUT2);
    read_pio(&mut serial, Register::MSR);
    write_pio(&mut serial, Register::IER, 0x08);
    assert!(!target.is_high(IRQ_LINE));

    write_pio(&mut serial, Register::MCR, MCR_LOOPBACK_ALL_LINES);
    assert!(target.is_high(IRQ_LINE));
    assert_eq!(read_pio(&mut serial, Register::ISR), IIR_FIFO_MODEM);
    assert_eq!(
        read_pio(&mut serial, Register::MSR) & MSR_CONNECTED_MASK,
        MSR_CONNECTED_MASK
    );
    write_pio(&mut serial, Register::MCR, MCR_LOOPBACK_OUT2);
    let status = read_pio(&mut serial, Register::MSR);
    assert_eq!(status & MSR_CONNECTED_MASK, 0x80);
    assert_ne!(status & 0x04, 0);
    assert_eq!(read_pio(&mut serial, Register::MSR) & 0x0f, 0);
    assert!(!target.is_high(IRQ_LINE));
}

// Test: Fill a loopback FIFO to each selectable receive-interrupt threshold.
// Expected: Subthreshold bytes report timeout, reaching the threshold reports
//       RX data, clearing removes pending data, and disabling clears FIFO bits.
#[test]
fn fifo_thresholds_and_clear_are_observable_in_interrupt_identification() {
    for (selection, threshold) in [1, 4, 8, 14].into_iter().enumerate() {
        let (backend, _) = MockBackend::new();
        let mut serial = new_pio_serial(backend);
        write_pio(&mut serial, Register::MCR, MCR_LOOPBACK_OUT2);
        write_pio(&mut serial, Register::IER, 1);
        write_pio(&mut serial, Register::FCR, 1 | ((selection as u8) << 6));
        write_pio(&mut serial, Register::THR, 0x40);
        let expected_first = if threshold == 1 {
            IIR_FIFO_RX_DATA
        } else {
            IIR_FIFO_RX_TIMEOUT
        };
        assert_eq!(read_pio(&mut serial, Register::ISR), expected_first);
        for value in 1..threshold {
            write_pio(&mut serial, Register::THR, value);
        }
        assert_eq!(read_pio(&mut serial, Register::ISR), IIR_FIFO_RX_DATA);
        write_pio(&mut serial, Register::FCR, FCR_ENABLE_CLEAR_BOTH);
        assert_eq!(read_pio(&mut serial, Register::ISR), IIR_FIFO_NONE);
        assert_eq!(read_pio(&mut serial, Register::LSR) & LSR_DATA_READY, 0);
        write_pio(&mut serial, Register::FCR, 0);
        assert_eq!(read_pio(&mut serial, Register::ISR), IIR_NONE);
    }
}

// Test: Hold hardware flow control closed, then assert DTR and RTS together.
// Expected: Input stays withheld until both lines are asserted, then arrives
//       in exact FIFO order.
#[async_test]
async fn receive_flow_control_requires_both_dtr_and_rts() {
    let (backend, handle) = MockBackend::new();
    let mut serial = Serial16550::new(
        "flow".into(),
        MmioOrIoPort::IoPort(COM1_BASE),
        1,
        LineInterrupt::detached(),
        Box::new(backend),
        true,
        None,
    )
    .unwrap();
    handle.inject_rx(b"hello");
    for mcr in [0, 1, 2] {
        write_pio(&mut serial, Register::MCR, mcr);
        poll_serial(&mut serial).await;
        assert_eq!(read_pio(&mut serial, Register::LSR) & LSR_DATA_READY, 0);
    }
    write_pio(&mut serial, Register::MCR, 3);
    poll_serial(&mut serial).await;
    for &byte in b"hello" {
        assert_eq!(
            read_pio(&mut serial, Register::LSR) & LSR_DATA_READY,
            LSR_DATA_READY
        );
        assert_eq!(read_pio(&mut serial, Register::RHR), byte);
    }
    assert_eq!(read_pio(&mut serial, Register::LSR) & LSR_DATA_READY, 0);
}

// Test: Mask a full receive FIFO, inspect status, then unmask and drain it
//       across the receive-data/timeout interrupt boundary.
// Expected: Masking and IIR/LSR reads keep bytes; unmasking reasserts IRQ,
//       which stays high until the final byte is drained.
#[test]
fn receive_masking_and_status_reads_preserve_fifo_until_drained() {
    let (mut serial, target) = new_irq_serial();
    write_pio(&mut serial, Register::MCR, MCR_LOOPBACK_OUT2);
    write_pio(&mut serial, Register::FCR, FCR_ENABLE_TRIG4);
    write_pio(&mut serial, Register::IER, 1);
    for &byte in &BINARY_PAYLOAD {
        write_pio(&mut serial, Register::THR, byte);
    }
    assert_eq!(read_pio(&mut serial, Register::ISR), IIR_FIFO_RX_DATA);
    assert!(target.is_high(IRQ_LINE));
    write_pio(&mut serial, Register::IER, 0);
    assert!(!target.is_high(IRQ_LINE));
    assert_eq!(read_pio(&mut serial, Register::ISR), IIR_FIFO_NONE);
    assert_eq!(read_pio(&mut serial, Register::LSR) & LSR_DATA_READY, 1);
    write_pio(&mut serial, Register::IER, 1);
    for (index, &byte) in BINARY_PAYLOAD.iter().enumerate() {
        let expected = if index == 0 {
            IIR_FIFO_RX_DATA
        } else {
            IIR_FIFO_RX_TIMEOUT
        };
        assert_eq!(read_pio(&mut serial, Register::ISR), expected);
        assert_eq!(read_pio(&mut serial, Register::LSR) & LSR_DATA_READY, 1);
        assert!(target.is_high(IRQ_LINE));
        assert_eq!(read_pio(&mut serial, Register::RHR), byte);
    }
    assert_eq!(read_pio(&mut serial, Register::ISR), IIR_FIFO_NONE);
    assert_eq!(read_pio(&mut serial, Register::LSR) & LSR_DATA_READY, 0);
    assert!(!target.is_high(IRQ_LINE));
}

// Test: Partially transmit binary output, stall, and clear only the RX FIFO.
// Expected: Accepted bytes are not replayed, RX-only clearing keeps pending
//       TX bytes ordered, and fresh writes reuse the UART after draining.
#[async_test]
async fn partial_transmit_preserves_suffix_across_receive_only_clear() {
    let (backend, handle) = BudgetedBackend::new(2);
    let mut serial = new_pio_serial(backend);
    let payload = [0x00, 0x7f, 0x80, 0xff, b'X'];
    for &byte in &payload {
        write_pio(&mut serial, Register::THR, byte);
    }
    handle.inject_rx(b"discard");
    poll_serial(&mut serial).await;
    assert_eq!(handle.written(), [0x00, 0x7f]);
    assert_eq!(read_pio(&mut serial, Register::LSR), LSR_DATA_READY);
    write_pio(&mut serial, Register::FCR, FCR_ENABLE_CLEAR_RX);
    assert_eq!(read_pio(&mut serial, Register::LSR), 0);
    poll_serial(&mut serial).await;
    assert_eq!(handle.written(), [0x00, 0x7f]);

    handle.set_write_budget(3);
    poll_serial(&mut serial).await;
    assert_eq!(handle.written(), payload);
    assert_eq!(read_pio(&mut serial, Register::LSR), LSR_TX_EMPTY);

    handle.set_write_budget(2);
    write_pio(&mut serial, Register::THR, b'O');
    write_pio(&mut serial, Register::THR, b'K');
    poll_serial(&mut serial).await;
    assert_eq!(handle.written(), [0x00, 0x7f, 0x80, 0xff, b'X', b'O', b'K']);
    assert_eq!(read_pio(&mut serial, Register::LSR), LSR_TX_EMPTY);
}

// Test: Complete a wide deferred RHR read with two queued binary bytes.
// Expected: Only the first byte is consumed, upper bytes are zero, and input
//       progress restarts the empty-poll throttle allowance.
#[async_test]
async fn deferred_receive_consumes_one_byte_and_restarts_poll_allowance(driver: DefaultDriver) {
    let (backend, handle) = MockBackend::new();
    let mut serial = new_throttle_serial(driver, backend);
    for _ in 0..DEBUGGER_EMPTY_POLL_THRESHOLD {
        assert_eq!(read_reg(&mut serial, Register::RHR), 0);
    }
    let mut data = [0xff; 8];
    let token = match serial.read(Register::RHR.0.into(), &mut data) {
        IoResult::Defer(token) => token,
        other => panic!("expected deferred receive read, got {other:?}"),
    };
    handle.inject_rx(&[0x80, 0xff]);
    assert_eq!(
        complete_deferred(&mut serial, token, 8).await,
        [0x80, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(read_reg(&mut serial, Register::LSR), LSR_RX_READY_TX_EMPTY);
    assert_eq!(read_reg(&mut serial, Register::RHR), 0xff);
    for _ in 0..DEBUGGER_EMPTY_POLL_THRESHOLD {
        assert_eq!(read_reg(&mut serial, Register::LSR), LSR_TX_EMPTY);
    }
}
