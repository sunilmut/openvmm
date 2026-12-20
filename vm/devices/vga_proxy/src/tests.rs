// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use chipset_device::io::deferred::DeferredToken;
use chipset_device::pci::PciConfigByteEnable;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Wake;
use test_with_tracing::test;
use vmcore::save_restore::SaveRestore;

const LEGACY_VGA_BDF: (u8, u8, u8) = (0, 8, 0);
const S3_PORT_RANGE: RangeInclusive<u16> = 0x4ae8..=0x4ae9;
const MDA_PORT_RANGE: RangeInclusive<u16> = 0x3b0..=0x3bf;
const VGA_PORT_RANGE: RangeInclusive<u16> = 0x3c0..=0x3cf;
const CGA_PORT_RANGE: RangeInclusive<u16> = 0x3d0..=0x3df;
const STRADDLING_VGA_PORT: u16 = 0x3cf;

const PCI_CMD_STATUS_OFFSET: u16 = 0x04;
const PCI_BAR0_OFFSET: u16 = 0x10;
const PCI_BAR1_OFFSET: u16 = 0x14;
const PCI_CAP_OFFSET: u16 = 0x24;
const PCI_NEXT_OFFSET: u16 = 0x28;
const PCI_LAST_LEGACY_OFFSET: u16 = 0xfc;
const PCI_EXT_OFFSET: u16 = 0x100;
const PCI_LAST_EXT_OFFSET: u16 = 0xffc;

const PCI_STATUS_MASK: u32 = 0xffff_0000;
const PCI_CMD_MASK: u32 = 0x0000_ffff;
const PCI_STATUS_PARITY_ERROR: u32 = 0x8000_0000;
const PCI_CMD_MEMORY_ENABLE: u32 = 0x0002;

const SENTINEL_BYTE: u8 = 0xa5;
const SOURCE_SENTINEL_DWORD: u32 = 0xa5a5_a5a5;
const TARGET_SENTINEL_DWORD: u32 = 0x5a5a_5a5a;
const INITIAL_DWORD: u32 = 0xa1b2_c3d4;
const WRITE_DWORD: u32 = 0x1122_3344;
const ALT_WRITE_DWORD: u32 = 0x89ab_cdef;
const FIRST_READ_DWORD: u32 = 0x1122_3344;
const SECOND_READ_DWORD: u32 = 0x5566_7788;
const TARGET_READ_DWORD: u32 = 0x8765_4321;
const SOURCE_READ_DWORD: u32 = 0x0123_4567;
const PARTIAL_BYTE1_INITIAL: u32 = 0x1234_5678;
const PARTIAL_BYTE1_WRITE: u32 = 0x0000_7700;
const PARTIAL_BYTE1_MERGED: u32 = 0x1234_7778;
const LOW_WORD_WRITE: u32 = 0xffff_5566;
const LOW_WORD_MERGED: u32 = 0xa1b2_5566;
const HIGH_WORD_MERGED: u32 = 0x1122_c3d4;

// (byte-enable mask bits, write value, expected merged value against
// INITIAL_DWORD).
const BYTE_ENABLE_WRITE_CASES: &[(u8, u32, u32)] = &[
    (0b1111, WRITE_DWORD, WRITE_DWORD),
    (0b0100, 0x0055_0000, 0xa155_c3d4),
    (0b0101, WRITE_DWORD, 0xa122_c344),
    (0b0001, WRITE_DWORD, 0xa1b2_c344),
    (0b0010, WRITE_DWORD, 0xa1b2_33d4),
    (0b0011, WRITE_DWORD, 0xa1b2_3344),
    (0b0110, WRITE_DWORD, 0xa122_33d4),
    (0b0111, WRITE_DWORD, 0xa122_3344),
    (0b1000, WRITE_DWORD, 0x11b2_c3d4),
    (0b1001, WRITE_DWORD, 0x11b2_c344),
    (0b1010, WRITE_DWORD, 0x11b2_33d4),
    (0b1011, WRITE_DWORD, 0x11b2_3344),
    (0b1100, WRITE_DWORD, HIGH_WORD_MERGED),
    (0b1101, WRITE_DWORD, 0x1122_c344),
    (0b1110, WRITE_DWORD, 0x1122_33d4),
];

#[derive(Default)]
struct Ports {
    active: Arc<Mutex<Vec<RangeInclusive<u16>>>>,
}

struct PortLease {
    active: Arc<Mutex<Vec<RangeInclusive<u16>>>>,
    range: RangeInclusive<u16>,
}

impl Drop for PortLease {
    fn drop(&mut self) {
        self.active.lock().retain(|r| *r != self.range);
    }
}

impl RegisterHostIoPortFastPath for Ports {
    fn register(&self, range: RangeInclusive<u16>) -> Box<dyn Send> {
        self.active.lock().push(range.clone());
        Box::new(PortLease {
            active: self.active.clone(),
            range,
        })
    }
}

enum HostRequest {
    Read(u16, mesh::OneshotSender<u32>),
    Write(u16, u32, mesh::OneshotSender<()>),
}

#[derive(Default)]
struct Host {
    requests: Mutex<VecDeque<HostRequest>>,
}

#[async_trait::async_trait]
impl ProxyVgaPciCfgAccess for Host {
    async fn vga_proxy_pci_read(&self, offset: u16) -> u32 {
        let (send, recv) = mesh::oneshot();
        self.requests
            .lock()
            .push_back(HostRequest::Read(offset, send));
        recv.await.unwrap()
    }

    async fn vga_proxy_pci_write(&self, offset: u16, value: u32) {
        let (send, recv) = mesh::oneshot();
        self.requests
            .lock()
            .push_back(HostRequest::Write(offset, value, send));
        recv.await.unwrap()
    }
}

impl Host {
    // Observe the next request at the host interface, not proxy-device state.
    fn next(&self) -> HostRequest {
        self.requests.lock().pop_front().unwrap()
    }

    fn is_empty(&self) -> bool {
        self.requests.lock().is_empty()
    }
}

#[derive(Default)]
struct WakeFlag(AtomicBool);

impl Wake for WakeFlag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn new_proxy() -> (Arc<Host>, VgaProxyDevice) {
    let host = Arc::new(Host::default());
    let device = VgaProxyDevice::new(host.clone(), &Ports::default());
    (host, device)
}

// Require an asynchronously completed PCI operation.
fn deferred(result: IoResult) -> DeferredToken {
    let IoResult::Defer(token) = result else {
        panic!("expected deferred PCI access");
    };
    token
}

fn start_read(device: &mut VgaProxyDevice, offset: u16, slot: &mut u32) -> DeferredToken {
    deferred(device.pci_cfg_read(offset, ByteEnabledDwordRead::with_all_bytes_enabled(slot)))
}

fn start_write(
    device: &mut VgaProxyDevice,
    offset: u16,
    value: u32,
    enable: PciConfigByteEnable,
) -> DeferredToken {
    deferred(device.pci_cfg_write(offset, ByteEnabledDwordWrite::new(value, enable)))
}

fn expect_host_read(host: &Host, expected_offset: u16) -> mesh::OneshotSender<u32> {
    let HostRequest::Read(offset, reply) = host.next() else {
        panic!("expected host read at offset {expected_offset:#x}");
    };
    assert_eq!(offset, expected_offset);
    reply
}

fn expect_host_write(
    host: &Host,
    expected_offset: u16,
    expected_value: u32,
) -> mesh::OneshotSender<()> {
    let HostRequest::Write(offset, value, reply) = host.next() else {
        panic!("expected host write at offset {expected_offset:#x}");
    };
    assert_eq!(offset, expected_offset);
    assert_eq!(value, expected_value);
    reply
}

fn assert_read_ready(token: &mut DeferredToken, cx: &mut Context<'_>, expected: u32) {
    let mut bytes = [0u8; 4];
    assert!(matches!(
        token.poll_read(cx, &mut bytes),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(bytes, expected.to_ne_bytes());
}

fn assert_read_pending_untouched(token: &mut DeferredToken, cx: &mut Context<'_>, sentinel: u8) {
    let mut bytes = [sentinel; 4];
    assert!(token.poll_read(cx, &mut bytes).is_pending());
    assert_eq!(bytes, [sentinel; 4]);
}

fn run_byte_enable_write(
    offset: u16,
    initial: u32,
    value: u32,
    enable: PciConfigByteEnable,
    expected: u32,
) {
    let (host, mut device) = new_proxy();
    let mut cx = Context::from_waker(Waker::noop());
    let mut token = start_write(&mut device, offset, value, enable);
    device.poll_device(&mut cx);
    if !enable.is_full() {
        let reply = expect_host_read(&host, offset);
        assert!(token.poll_write(&mut cx).is_pending());
        reply.send(initial);
        device.poll_device(&mut cx);
    }
    let reply = expect_host_write(&host, offset, expected);
    assert!(token.poll_write(&mut cx).is_pending());
    reply.send(());
    device.poll_device(&mut cx);
    assert!(matches!(token.poll_write(&mut cx), Poll::Ready(Ok(()))));
}

fn assert_abandoned_partial_write(
    offset: u16,
    initial: u32,
    value: u32,
    enable: PciConfigByteEnable,
    expected_merged: u32,
    phase: u8,
) {
    let (host, mut device) = new_proxy();
    let mut cx = Context::from_waker(Waker::noop());
    let mut token = start_write(&mut device, offset, value, enable);
    assert!(token.poll_write(&mut cx).is_pending());
    if phase >= 1 {
        device.poll_device(&mut cx);
    }
    if phase == 2 {
        expect_host_read(&host, offset).send(initial);
        device.poll_device(&mut cx);
    }
    assert!(token.poll_write(&mut cx).is_pending());
    drop(device);
    assert!(matches!(
        token.poll_write(&mut cx),
        Poll::Ready(Err(IoError::NoResponse))
    ));
    match phase {
        0 => {}
        1 => {
            let _ = expect_host_read(&host, offset);
        }
        2 => {
            let _ = expect_host_write(&host, offset, expected_merged);
        }
        _ => unreachable!(),
    }
    assert!(host.is_empty());
}

fn cycle_device_lifecycle(device: &mut VgaProxyDevice, cx: &mut Context<'_>) {
    device.start();
    assert!(std::pin::pin!(device.stop()).poll(cx).is_ready());
    let saved = device.save().unwrap();
    device.restore(saved).unwrap();
    assert!(std::pin::pin!(device.reset()).poll(cx).is_ready());
    device.start();
}

// Test: Verify legacy host port leases, BDF, and static PIO region assignments.
// Expected: All four legacy VGA ranges and BDF (0, 8, 0) are registered and
//       released when the device is dropped.
#[test]
fn host_port_leases_and_legacy_routing() {
    let ports = Ports::default();
    let mut device = VgaProxyDevice::new(Arc::new(Host::default()), &ports);
    assert_eq!(
        *ports.active.lock(),
        [
            S3_PORT_RANGE,
            MDA_PORT_RANGE,
            VGA_PORT_RANGE,
            CGA_PORT_RANGE,
        ]
    );
    assert_eq!(
        device.supports_pci().unwrap().suggested_bdf(),
        Some(LEGACY_VGA_BDF)
    );
    assert_eq!(
        device.supports_pio().unwrap().get_static_regions(),
        [
            ("s3", S3_PORT_RANGE),
            ("mda", MDA_PORT_RANGE),
            ("vga", VGA_PORT_RANGE),
            ("cga", CGA_PORT_RANGE),
        ]
    );
    drop(device);
    assert!(ports.active.lock().is_empty());
}

// Test: Reject straddling PIO accesses and drop a proxy with a queued PCI read.
// Expected: Straddling PIO fails with InvalidAccessSize leaving read buffers
//       untouched, and the abandoned read completes with NoResponse.
#[test]
fn straddling_pio_rejected_and_abandoned_read_fails() {
    let ports = Ports::default();
    let mut device = VgaProxyDevice::new(Arc::new(Host::default()), &ports);
    let mut bytes = [SENTINEL_BYTE; 2];
    let pio = device.supports_pio().unwrap();
    assert!(matches!(
        pio.io_read(STRADDLING_VGA_PORT, &mut bytes),
        IoResult::Err(IoError::InvalidAccessSize)
    ));
    assert_eq!(bytes, [SENTINEL_BYTE; 2]);
    assert!(matches!(
        pio.io_write(STRADDLING_VGA_PORT, &[1, 2]),
        IoResult::Err(IoError::InvalidAccessSize)
    ));
    let mut slot = 0;
    let mut token = start_read(&mut device, PCI_BAR0_OFFSET, &mut slot);
    drop(device);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        token.poll_read(&mut cx, &mut [0; 4]),
        Poll::Ready(Err(IoError::NoResponse))
    ));
    assert!(ports.active.lock().is_empty());
}

// Test: Complete two host reads out of order across a lifecycle transition.
// Expected: Each token receives its exact DWORD, pending buffers stay intact,
//       and queue/host readiness wakes the poller without losing work.
#[test]
fn pending_reads_keep_identity_across_lifecycle_transitions() {
    let (host, mut device) = new_proxy();
    let wake = Arc::new(WakeFlag::default());
    let waker = Waker::from(wake.clone());
    let mut cx = Context::from_waker(&waker);
    device.supports_poll_device().unwrap().poll_device(&mut cx);
    let mut slot = 0;
    let mut first = start_read(&mut device, PCI_BAR0_OFFSET, &mut slot);
    assert!(wake.0.swap(false, Ordering::SeqCst));
    let mut second = start_read(&mut device, PCI_BAR1_OFFSET, &mut slot);
    device.poll_device(&mut cx);
    let first_reply = expect_host_read(&host, PCI_BAR0_OFFSET);
    let second_reply = expect_host_read(&host, PCI_BAR1_OFFSET);
    assert_read_pending_untouched(&mut first, &mut cx, SENTINEL_BYTE);
    second_reply.send(SECOND_READ_DWORD);
    assert!(wake.0.swap(false, Ordering::SeqCst));
    device.poll_device(&mut cx);
    assert_read_ready(&mut second, &mut cx, SECOND_READ_DWORD);
    assert_read_pending_untouched(&mut first, &mut cx, SENTINEL_BYTE);
    cycle_device_lifecycle(&mut device, &mut cx);
    first_reply.send(FIRST_READ_DWORD);
    device.poll_device(&mut cx);
    assert_read_ready(&mut first, &mut cx, FIRST_READ_DWORD);
}

// Test: Forward PCI writes with each of the fifteen valid byte-enable masks.
// Expected: Full writes skip host reads; partial writes preserve disabled
//       lanes and withhold completion until host acknowledgment.
#[test]
fn writes_preserve_byte_lanes_and_wait_for_host_acknowledgment() {
    for &(mask, value, expected) in BYTE_ENABLE_WRITE_CASES {
        let enable = PciConfigByteEnable::new(mask).unwrap();
        run_byte_enable_write(PCI_BAR0_OFFSET, INITIAL_DWORD, value, enable, expected);
    }
}

struct CommandStatus(AtomicU32);

#[async_trait::async_trait]
impl ProxyVgaPciCfgAccess for CommandStatus {
    async fn vga_proxy_pci_read(&self, offset: u16) -> u32 {
        assert_eq!(offset, PCI_CMD_STATUS_OFFSET);
        self.0.load(Ordering::SeqCst)
    }

    async fn vga_proxy_pci_write(&self, offset: u16, value: u32) {
        assert_eq!(offset, PCI_CMD_STATUS_OFFSET);
        // Model PCI Status W1C bits beside the writable Command word.
        self.0
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |old| {
                Some((old & !value & PCI_STATUS_MASK) | (value & PCI_CMD_MASK))
            })
            .unwrap();
    }
}

// IGNORED: Reproduced a product bug: a partial write echoes unselected W1C
//       Status bits to the host, clearing them during a Command-only write.
//
// Test: Enable memory decoding while a PCI Status parity-error bit is set.
// Expected: A low-word Command write leaves the unselected W1C Status bit set.
#[test]
#[ignore = "product bug: partial Command writes clear unselected W1C Status bits"]
fn command_write_does_not_clear_unselected_pci_status() {
    let host = Arc::new(CommandStatus(AtomicU32::new(PCI_STATUS_PARITY_ERROR)));
    let mut device = VgaProxyDevice::new(host.clone(), &Ports::default());
    let mut cx = Context::from_waker(Waker::noop());
    let mut token = start_write(
        &mut device,
        PCI_CMD_STATUS_OFFSET,
        PCI_CMD_MEMORY_ENABLE,
        PciConfigByteEnable::LOW_WORD,
    );
    device.poll_device(&mut cx);
    assert!(matches!(token.poll_write(&mut cx), Poll::Ready(Ok(()))));
    assert_eq!(
        host.0.load(Ordering::SeqCst),
        PCI_STATUS_PARITY_ERROR | PCI_CMD_MEMORY_ENABLE
    );
}

// Test: Replace an idle poller's waker, enqueue a write, then acknowledge it.
// Expected: Only the current poller wakes for queued work and host readiness;
//       the deferred write completes only after the host acknowledges it.
#[test]
fn writes_wake_the_latest_poller_and_wait_for_acknowledgment() {
    let (host, mut device) = new_proxy();
    let old = Arc::new(WakeFlag::default());
    let current = Arc::new(WakeFlag::default());
    let old_waker = Waker::from(old.clone());
    let current_waker = Waker::from(current.clone());
    device.poll_device(&mut Context::from_waker(&old_waker));
    let mut cx = Context::from_waker(&current_waker);
    device.poll_device(&mut cx);

    let mut token = start_write(
        &mut device,
        PCI_LAST_LEGACY_OFFSET,
        ALT_WRITE_DWORD,
        PciConfigByteEnable::FULL,
    );
    assert!(current.0.swap(false, Ordering::SeqCst));
    assert!(!old.0.load(Ordering::SeqCst));
    assert!(token.poll_write(&mut cx).is_pending());
    device.poll_device(&mut cx);
    let reply = expect_host_write(&host, PCI_LAST_LEGACY_OFFSET, ALT_WRITE_DWORD);
    assert!(token.poll_write(&mut cx).is_pending());
    reply.send(());
    assert!(current.0.swap(false, Ordering::SeqCst));
    assert!(!old.0.load(Ordering::SeqCst));
    device.poll_device(&mut cx);
    assert!(matches!(token.poll_write(&mut cx), Poll::Ready(Ok(()))));
    device.poll_device(&mut cx);
    assert!(host.is_empty());
}

// Test: Drop a proxy with a partial write queued, reading, or awaiting ACK.
// Expected: Every abandoned write reports NoResponse, with no premature host
//       write before read completion and no duplicate request on drop.
#[test]
fn abandoned_writes_report_no_response_at_each_host_phase() {
    for phase in 0..=2 {
        assert_abandoned_partial_write(
            PCI_EXT_OFFSET,
            INITIAL_DWORD,
            WRITE_DWORD,
            PciConfigByteEnable::HIGH_WORD,
            HIGH_WORD_MERGED,
            phase,
        );
    }
}

// Test: Restore saved state from a proxy with an active read into another.
// Expected: Stateless restore neither imports nor cancels pending requests;
//       each proxy completes only its own host reads independently.
#[test]
fn restored_proxy_keeps_source_and_target_independent() {
    let (source_host, mut source) = new_proxy();
    let (target_host, mut target) = new_proxy();
    let mut cx = Context::from_waker(Waker::noop());
    let mut source_slot = SOURCE_SENTINEL_DWORD;
    let mut source_token = start_read(&mut source, PCI_BAR0_OFFSET, &mut source_slot);
    source.poll_device(&mut cx);
    let source_reply = expect_host_read(&source_host, PCI_BAR0_OFFSET);

    target.restore(source.save().unwrap()).unwrap();
    target.poll_device(&mut cx);
    assert!(target_host.is_empty());
    let mut target_slot = TARGET_SENTINEL_DWORD;
    let mut target_read = start_read(&mut target, PCI_LAST_EXT_OFFSET, &mut target_slot);
    target.poll_device(&mut cx);
    expect_host_read(&target_host, PCI_LAST_EXT_OFFSET).send(TARGET_READ_DWORD);
    target.poll_device(&mut cx);
    assert_read_ready(&mut target_read, &mut cx, TARGET_READ_DWORD);
    assert_read_pending_untouched(&mut source_token, &mut cx, SENTINEL_BYTE);
    assert_eq!(source_slot, SOURCE_SENTINEL_DWORD);
    assert_eq!(target_slot, TARGET_SENTINEL_DWORD);
    source_reply.send(SOURCE_READ_DWORD);
    source.poll_device(&mut cx);
    assert_read_ready(&mut source_token, &mut cx, SOURCE_READ_DWORD);
}

// Test: Queue an extended-config read and partial write, then restore/reset.
// Expected: Restore and reset preserve queued IO; the ready partial write
//       bypasses the stalled earlier read, which still completes afterward.
#[test]
fn partial_write_bypasses_stalled_extended_read_after_reset() {
    let (host, mut device) = new_proxy();
    let mut cx = Context::from_waker(Waker::noop());
    let mut slot = TARGET_SENTINEL_DWORD;
    let mut read_tok = start_read(&mut device, PCI_LAST_EXT_OFFSET, &mut slot);
    let mut write_tok = start_write(
        &mut device,
        PCI_EXT_OFFSET,
        LOW_WORD_WRITE,
        PciConfigByteEnable::LOW_WORD,
    );
    device.poll_device(&mut cx);
    let read_reply = expect_host_read(&host, PCI_LAST_EXT_OFFSET);
    let merge_reply = expect_host_read(&host, PCI_EXT_OFFSET);
    let saved = device.save().unwrap();
    device.restore(saved).unwrap();
    assert!(std::pin::pin!(device.reset()).poll(&mut cx).is_ready());
    merge_reply.send(INITIAL_DWORD);
    device.poll_device(&mut cx);
    let write_reply = expect_host_write(&host, PCI_EXT_OFFSET, LOW_WORD_MERGED);
    assert!(write_tok.poll_write(&mut cx).is_pending());
    write_reply.send(());
    device.poll_device(&mut cx);
    assert!(matches!(write_tok.poll_write(&mut cx), Poll::Ready(Ok(()))));
    assert_read_pending_untouched(&mut read_tok, &mut cx, SENTINEL_BYTE);
    read_reply.send(TARGET_READ_DWORD);
    device.poll_device(&mut cx);
    assert_read_ready(&mut read_tok, &mut cx, TARGET_READ_DWORD);
}

// Test: Drop a partial-write token after its host read has been accepted.
// Expected: Dropping the consumer does not cancel the accepted write; the
//       merged value reaches the host once and polling remains usable.
#[test]
fn dropped_completion_token_does_not_cancel_an_accepted_write() {
    let (host, mut device) = new_proxy();
    let mut cx = Context::from_waker(Waker::noop());
    let token = start_write(
        &mut device,
        PCI_CAP_OFFSET,
        PARTIAL_BYTE1_WRITE,
        PciConfigByteEnable::BYTE1,
    );
    device.poll_device(&mut cx);
    let read_reply = expect_host_read(&host, PCI_CAP_OFFSET);
    drop(token);
    read_reply.send(PARTIAL_BYTE1_INITIAL);
    device.poll_device(&mut cx);
    let write_reply = expect_host_write(&host, PCI_CAP_OFFSET, PARTIAL_BYTE1_MERGED);
    write_reply.send(());
    device.poll_device(&mut cx);
    let mut slot = 0;
    let mut next = start_read(&mut device, PCI_NEXT_OFFSET, &mut slot);
    device.poll_device(&mut cx);
    expect_host_read(&host, PCI_NEXT_OFFSET).send(ALT_WRITE_DWORD);
    device.poll_device(&mut cx);
    assert_read_ready(&mut next, &mut cx, ALT_WRITE_DWORD);
    device.poll_device(&mut cx);
    assert!(host.is_empty());
}
