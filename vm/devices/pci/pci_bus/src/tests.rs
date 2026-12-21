// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for GenericPciBus PIO routing, deferral, and snapshots.

use super::GenericPciBus;
use super::GenericPciBusDevice;
use chipset_device::ChipsetDevice;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::io::deferred::DeferredRead;
use chipset_device::io::deferred::DeferredWrite;
use chipset_device::io::deferred::defer_read;
use chipset_device::io::deferred::defer_write;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use chipset_device::pci::PciConfigAccessType;
use chipset_device::pci::PciConfigAddress;
use chipset_device::pci::PciConfigByteEnable;
use chipset_device::pio::ControlPortIoIntercept;
use chipset_device::pio::PortIoIntercept;
use chipset_device::pio::RegisterPortIoIntercept;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::task::Context;
use std::task::Poll;
use std::task::Wake;
use std::task::Waker;
use vmcore::device_state::ChangeDeviceState;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveRestore;

const ADDR: u16 = 0xcf8;
const DATA: u16 = 0xcfc;

fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match std::pin::pin!(future).poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("future unexpectedly pending"),
    }
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl WakeCount {
    fn new_waker() -> (Arc<Self>, Waker) {
        let count = Arc::new(Self::default());
        let waker = Waker::from(count.clone());
        (count, waker)
    }

    fn get(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

struct Bus;
struct Region {
    name: String,
    address: Option<u16>,
    length: u16,
}

impl RegisterPortIoIntercept for Bus {
    fn new_io_region(&mut self, name: &str, length: u16) -> Box<dyn ControlPortIoIntercept> {
        Box::new(Region {
            name: name.into(),
            address: None,
            length,
        })
    }
}

impl ControlPortIoIntercept for Region {
    fn region_name(&self) -> &str {
        &self.name
    }
    fn map(&mut self, address: u16) {
        self.address = Some(address);
    }
    fn unmap(&mut self) {
        self.address = None;
    }
    fn addr(&self) -> Option<u16> {
        self.address
    }
    fn len(&self) -> u16 {
        self.length
    }
    fn offset_of(&self, address: u16) -> Option<u16> {
        address
            .checked_sub(self.address?)
            .filter(|offset| *offset < self.length)
    }
}

#[derive(Clone, Copy, Debug)]
enum Mode {
    Online,
    Offline,
    Error(IoError),
    Deferred,
}

struct EndpointHandle {
    mode_tx: mpsc::Sender<Mode>,
    reads_rx: mpsc::Receiver<(u16, PciConfigByteEnable)>,
    writes_rx: mpsc::Receiver<(u16, ByteEnabledDwordWrite)>,
    deferred_read_rx: mpsc::Receiver<DeferredRead>,
    deferred_write_rx: mpsc::Receiver<DeferredWrite>,
}

impl EndpointHandle {
    fn set_mode(&self, mode: Mode) {
        self.mode_tx.send(mode).unwrap();
    }

    fn take_reads(&self) -> Vec<(u16, PciConfigByteEnable)> {
        self.reads_rx.try_iter().collect()
    }

    fn take_writes(&self) -> Vec<(u16, ByteEnabledDwordWrite)> {
        self.writes_rx.try_iter().collect()
    }

    fn take_deferred_read(&self) -> DeferredRead {
        self.deferred_read_rx.try_recv().unwrap()
    }

    fn take_deferred_write(&self) -> DeferredWrite {
        self.deferred_write_rx.try_recv().unwrap()
    }

    fn fail_deferred_ops(&self, read_err: IoError) {
        self.take_deferred_read().complete_error(read_err);
        drop(self.take_deferred_write());
    }
}

#[derive(Debug)]
struct Endpoint {
    value: u32,
    mode: Mode,
    mode_rx: mpsc::Receiver<Mode>,
    reads_tx: mpsc::Sender<(u16, PciConfigByteEnable)>,
    writes_tx: mpsc::Sender<(u16, ByteEnabledDwordWrite)>,
    deferred_read_tx: mpsc::Sender<DeferredRead>,
    deferred_write_tx: mpsc::Sender<DeferredWrite>,
}

impl Endpoint {
    fn refresh_mode(&mut self) {
        while let Ok(mode) = self.mode_rx.try_recv() {
            self.mode = mode;
        }
    }
}

impl GenericPciBusDevice for Endpoint {
    fn pci_cfg_read(
        &mut self,
        offset: u16,
        mut value: ByteEnabledDwordRead<'_>,
    ) -> Option<IoResult> {
        self.refresh_mode();
        let _ = self.reads_tx.send((offset, value.byte_enable()));
        Some(match self.mode {
            Mode::Online => {
                value.set(self.value);
                IoResult::Ok
            }
            Mode::Offline => return None,
            Mode::Error(error) => IoResult::Err(error),
            Mode::Deferred => {
                let (read, token) = defer_read();
                let _ = self.deferred_read_tx.send(read);
                IoResult::Defer(token)
            }
        })
    }

    fn pci_cfg_write(&mut self, offset: u16, value: ByteEnabledDwordWrite) -> Option<IoResult> {
        self.refresh_mode();
        let _ = self.writes_tx.send((offset, value));
        Some(match self.mode {
            Mode::Online => {
                self.value = value.merge(self.value);
                IoResult::Ok
            }
            Mode::Offline => return None,
            Mode::Error(error) => IoResult::Err(error),
            Mode::Deferred => {
                let (write, token) = defer_write();
                let _ = self.deferred_write_tx.send(write);
                IoResult::Defer(token)
            }
        })
    }
}

fn endpoint(value: u32) -> (Endpoint, EndpointHandle) {
    let (mode_tx, mode_rx) = mpsc::channel();
    let (reads_tx, reads_rx) = mpsc::channel();
    let (writes_tx, writes_rx) = mpsc::channel();
    let (deferred_read_tx, deferred_read_rx) = mpsc::channel();
    let (deferred_write_tx, deferred_write_rx) = mpsc::channel();
    (
        Endpoint {
            value,
            mode: Mode::Online,
            mode_rx,
            reads_tx,
            writes_tx,
            deferred_read_tx,
            deferred_write_tx,
        },
        EndpointHandle {
            mode_tx,
            reads_rx,
            writes_rx,
            deferred_read_rx,
            deferred_write_rx,
        },
    )
}

fn address(bus: u8, device: u8, function: u8, offset: u8) -> u32 {
    0x8000_0000
        | (u32::from(bus) << 16)
        | (u32::from(device) << 11)
        | (u32::from(function) << 8)
        | u32::from(offset)
}

fn read<const N: usize>(bus: &mut GenericPciBus, port: u16) -> [u8; N] {
    let mut bytes = [0xa5; N];
    bus.supports_pio()
        .unwrap()
        .io_read(port, &mut bytes)
        .unwrap();
    bytes
}

fn write(bus: &mut GenericPciBus, port: u16, bytes: &[u8]) {
    bus.supports_pio().unwrap().io_write(port, bytes).unwrap();
}

fn select(bus: &mut GenericPciBus, value: u32) {
    write(bus, ADDR, &value.to_le_bytes());
}

const INVALID_PORT_CASES: [(u16, usize, IoError); 8] = [
    (DATA, 0, IoError::InvalidAccessSize),
    (DATA, 3, IoError::InvalidAccessSize),
    (DATA, 8, IoError::InvalidAccessSize),
    (DATA + 1, 2, IoError::UnalignedAccess),
    (DATA + 2, 4, IoError::UnalignedAccess),
    (DATA + 3, 2, IoError::UnalignedAccess),
    (ADDR + 3, 2, IoError::UnalignedAccess),
    (ADDR + 3, 4, IoError::UnalignedAccess),
];

const LAST_DWORD_CASES: &[(u16, &[u8], &[u8], [u8; 4], PciConfigByteEnable, u32)] = &[
    (
        0,
        &[0xa1],
        &[0x11],
        [0xa1, 0x22, 0x33, 0x44],
        PciConfigByteEnable::BYTE0,
        0xa1,
    ),
    (
        1,
        &[0xa2],
        &[0x22],
        [0x11, 0xa2, 0x33, 0x44],
        PciConfigByteEnable::BYTE1,
        0xa200,
    ),
    (
        2,
        &[0xa3],
        &[0x33],
        [0x11, 0x22, 0xa3, 0x44],
        PciConfigByteEnable::BYTE2,
        0xa3_0000,
    ),
    (
        3,
        &[0xa4],
        &[0x44],
        [0x11, 0x22, 0x33, 0xa4],
        PciConfigByteEnable::BYTE3,
        0xa400_0000,
    ),
    (
        0,
        &[0xa1, 0xa2],
        &[0x11, 0x22],
        [0xa1, 0xa2, 0x33, 0x44],
        PciConfigByteEnable::LOW_WORD,
        0xa2a1,
    ),
    (
        2,
        &[0xa3, 0xa4],
        &[0x33, 0x44],
        [0x11, 0x22, 0xa3, 0xa4],
        PciConfigByteEnable::HIGH_WORD,
        0xa4a3_0000,
    ),
    (
        0,
        &[0xa1, 0xa2, 0xa3, 0xa4],
        &[0x11, 0x22, 0x33, 0x44],
        [0xa1, 0xa2, 0xa3, 0xa4],
        PciConfigByteEnable::FULL,
        0xa4a3_a2a1,
    ),
];

fn assert_restore_err(bus: &mut GenericPciBus, bad: u32, expected: &str) {
    let valid = bus.save().unwrap();
    let mut snapshot = bus.save().unwrap();
    snapshot.pio_addr_reg = bad;
    let RestoreError::InvalidSavedState(err) = bus.restore(snapshot).unwrap_err() else {
        panic!("expected InvalidSavedState");
    };
    assert_eq!(err.to_string(), expected);
    bus.restore(valid).unwrap();
}

fn assert_routing_ignored(dev: &mut Endpoint, access: PciConfigAccessType, devfn: u8) {
    let target = PciConfigAddress::new(7, devfn, 0x3ff).unwrap();
    let mut out = 0xa5a5_a5a5;
    let r = ByteEnabledDwordRead::with_all_bytes_enabled(&mut out);
    dev.pci_cfg_read_with_routing(access, target, r)
        .unwrap()
        .unwrap();
    assert_eq!(out, u32::MAX);
    let w = ByteEnabledDwordWrite::with_all_bytes_enabled(0);
    dev.pci_cfg_write_with_routing(access, target, w)
        .unwrap()
        .unwrap();
}

fn defer_io_read(
    bus: &mut GenericPciBus,
    port: u16,
    buf: &mut [u8],
) -> chipset_device::io::deferred::DeferredToken {
    let IoResult::Defer(tok) = bus.io_read(port, buf) else {
        panic!("read was not deferred");
    };
    tok
}

fn defer_io_write(
    bus: &mut GenericPciBus,
    port: u16,
    buf: &[u8],
) -> chipset_device::io::deferred::DeferredToken {
    let IoResult::Defer(tok) = bus.io_write(port, buf) else {
        panic!("write was not deferred");
    };
    tok
}

fn two_device_bus(first_val: u32, second_val: u32) -> (GenericPciBus, EndpointHandle) {
    let mut bus = GenericPciBus::new(&mut Bus, ADDR, DATA);
    let (first, first_backing) = endpoint(first_val);
    bus.add_pci_device(0, 1, 0, "first", first).unwrap();
    bus.add_pci_device(0, 2, 0, "second", endpoint(second_val).0)
        .unwrap();
    (bus, first_backing)
}

fn poll_bus(bus: &mut GenericPciBus, cx: &mut Context<'_>) {
    bus.supports_poll_device().unwrap().poll_device(cx);
}

fn route_local_read(
    dev: &mut Endpoint,
    local: PciConfigAddress,
    enable: PciConfigByteEnable,
) -> u32 {
    let mut val = 0xa5a5_a5a5;
    let r = ByteEnabledDwordRead::new(&mut val, enable);
    dev.pci_cfg_read_with_routing(PciConfigAccessType::Type0, local, r)
        .unwrap()
        .unwrap();
    val
}

fn assert_last_dword_lane(
    lane: u16,
    payload: &[u8],
    expected_read: &[u8],
    expected_full: [u8; 4],
    enable: PciConfigByteEnable,
    backend_value: u32,
) {
    let mut bus = GenericPciBus::new(&mut Bus, ADDR, DATA);
    let (device, backing) = endpoint(0x4433_2211);
    let (peer, peer_backing) = endpoint(0x8877_6655);
    bus.add_pci_device(0xff, 31, 7, "last", device).unwrap();
    bus.add_pci_device(0xff, 31, 6, "peer", peer).unwrap();
    select(&mut bus, 0x80ff_fffc);
    let mut bytes = vec![0xa5; payload.len()];
    bus.supports_pio()
        .unwrap()
        .io_read(DATA + lane, &mut bytes)
        .unwrap();
    assert_eq!(bytes, expected_read);
    write(&mut bus, DATA + lane, payload);
    assert_eq!(backing.take_reads(), [(0xfc, enable)]);
    assert_eq!(
        backing.take_writes(),
        [(0xfc, ByteEnabledDwordWrite::new(backend_value, enable))]
    );
    assert!(peer_backing.take_reads().is_empty() && peer_backing.take_writes().is_empty());
    assert_eq!(read::<4>(&mut bus, DATA), expected_full);
    let mut unmapped = [0xa5];
    assert!(matches!(
        bus.supports_pio().unwrap().io_read(DATA + 4, &mut unmapped),
        IoResult::Err(IoError::InvalidRegister)
    ));
    assert_eq!(unmapped, [0xa5]);
    write(&mut bus, DATA + 4, &[0]);
    assert!(backing.take_writes().is_empty());
    assert_eq!(read::<4>(&mut bus, ADDR), [0xfc, 0xff, 0xff, 0x80]);
    assert_eq!(read::<4>(&mut bus, DATA), expected_full);
    select(&mut bus, 0x80ff_fefc);
    assert_eq!(read::<4>(&mut bus, DATA), [0x55, 0x66, 0x77, 0x88]);
    assert_eq!(
        peer_backing.take_reads(),
        [(0xfc, PciConfigByteEnable::FULL)]
    );
    assert!(peer_backing.take_writes().is_empty());
}

// Test: Program the configuration address via full, byte, and word writes.
// Expected: Reserved and low alignment bits read zero; partial writes preserve
// sibling lanes and reset clears the latch.
#[test]
fn address_register_masks_reserved_bits_and_merges_partial_writes() {
    let mut bus = GenericPciBus::new(&mut Bus, ADDR, DATA);
    bus.start();
    assert_eq!(read::<4>(&mut bus, ADDR), [0; 4]);
    select(&mut bus, u32::MAX);
    assert_eq!(u32::from_le_bytes(read(&mut bus, ADDR)), 0x80ff_fffc);
    write(&mut bus, ADDR, &[0x27]);
    write(&mut bus, ADDR + 2, &[0x12, 0xff]);
    assert_eq!(u32::from_le_bytes(read(&mut bus, ADDR)), 0x8012_ff24);
    assert_eq!(read::<1>(&mut bus, ADDR + 1), [0xff]);
    assert_eq!(read::<2>(&mut bus, ADDR + 2), [0x12, 0x80]);
    poll_ready(bus.reset());
    assert_eq!(read::<4>(&mut bus, ADDR), [0; 4]);
    poll_ready(bus.stop());
}

// Test: Route full and partial reads/writes to a device at a nonzero BDF.
// Expected: Backend sees aligned offsets and exact byte enables; neighboring
// bus, slot, or function addresses never reach this device.
#[test]
fn configuration_accesses_route_bdf_offset_and_byte_lanes() {
    let mut bus = GenericPciBus::new(&mut Bus, ADDR, DATA);
    let (device, backing) = endpoint(0x4433_2211);
    bus.add_pci_device(2, 3, 4, "endpoint", device).unwrap();
    select(&mut bus, address(2, 3, 4, 0x24));
    assert_eq!(read::<4>(&mut bus, DATA), 0x4433_2211u32.to_le_bytes());
    assert_eq!(read::<1>(&mut bus, DATA + 1), [0x22]);
    assert_eq!(read::<2>(&mut bus, DATA + 2), [0x33, 0x44]);
    let expected_reads = [
        (0x24, PciConfigByteEnable::FULL),
        (0x24, PciConfigByteEnable::BYTE1),
        (0x24, PciConfigByteEnable::HIGH_WORD),
    ];
    assert_eq!(backing.take_reads(), expected_reads);
    write(&mut bus, DATA + 1, &[0xaa]);
    write(&mut bus, DATA + 2, &[0xbb, 0xcc]);
    assert_eq!(read::<4>(&mut bus, DATA), [0x11, 0xaa, 0xbb, 0xcc]);
    let w1 = ByteEnabledDwordWrite::new(0xaa00, PciConfigByteEnable::BYTE1);
    let w2 = ByteEnabledDwordWrite::new(0xccbb_0000, PciConfigByteEnable::HIGH_WORD);
    assert_eq!(backing.take_writes(), [(0x24, w1), (0x24, w2)]);
    for (b, d, f) in [(1, 3, 4), (2, 2, 4), (2, 3, 5)] {
        select(&mut bus, address(b, d, f, 0x24));
        assert_eq!(read::<4>(&mut bus, DATA), [0xff; 4]);
        write(&mut bus, DATA, &[0; 4]);
    }
    assert!(backing.take_writes().is_empty());
}

// Test: Access config data while decoding is disabled or no device exists.
// Expected: Reads return all ones and writes never reach registered devices.
#[test]
fn disabled_and_absent_configuration_targets_are_open_bus() {
    let mut bus = GenericPciBus::new(&mut Bus, ADDR, DATA);
    let (device, backing) = endpoint(7);
    bus.add_pci_device(0, 0, 0, "present", device).unwrap();
    assert_eq!(read::<4>(&mut bus, DATA), [0xff; 4]);
    write(&mut bus, DATA, &[0; 4]);
    assert!(backing.take_reads().is_empty());
    assert!(backing.take_writes().is_empty());
    select(&mut bus, address(0xff, 31, 7, 0xfc));
    assert_eq!(read::<4>(&mut bus, DATA), [0xff; 4]);
    write(&mut bus, DATA, &[0; 4]);
}

// Test: Register a second endpoint in an occupied slot and reuse the error.
// Expected: Original endpoint stays live; rejected endpoint is returned intact
// and registers cleanly at another slot.
#[test]
fn duplicate_slots_preserve_both_endpoint_ownerships() {
    let mut bus = GenericPciBus::new(&mut Bus, ADDR, DATA);
    let (first, _) = endpoint(11);
    let (second, _) = endpoint(22);
    bus.add_pci_device(0, 1, 0, "first", first).unwrap();
    let error = bus.add_pci_device(0, 1, 0, "second", second).unwrap_err();
    assert_eq!(&*error.existing_device_name, "first");
    assert!(error.to_string().contains("first"));
    bus.add_pci_device(0, 2, 0, "second", error.device).unwrap();
    for (slot, expected) in [(1, 11u32), (2, 22u32)] {
        select(&mut bus, address(0, slot, 0, 0));
        assert_eq!(read::<4>(&mut bus, DATA), expected.to_le_bytes());
    }
}

// Test: Take an endpoint offline and bring it back without unregistering.
// Expected: Offline reads yield 0xff and writes are ignored; recovery works.
#[test]
fn disappearing_endpoints_do_not_break_later_accesses() {
    let mut bus = GenericPciBus::new(&mut Bus, ADDR, DATA);
    let (device, backing) = endpoint(0x1234);
    bus.add_pci_device(0, 0, 0, "endpoint", device).unwrap();
    select(&mut bus, address(0, 0, 0, 0x40));
    backing.set_mode(Mode::Offline);
    assert_eq!(read::<4>(&mut bus, DATA), [0xff; 4]);
    write(&mut bus, DATA, &[0; 4]);
    backing.set_mode(Mode::Online);
    assert_eq!(read::<4>(&mut bus, DATA), 0x1234u32.to_le_bytes());
}

// Test: Return every IoError variant synchronously from a backend endpoint.
// Expected: Synchronous bus error policy returns zeroes for reads, ignores
// writes, and preserves the selected address for later valid accesses.
#[test]
fn synchronous_backend_errors_are_converted_to_bus_completion() {
    for error in [
        IoError::InvalidRegister,
        IoError::InvalidAccessSize,
        IoError::UnalignedAccess,
        IoError::NoResponse,
    ] {
        let mut bus = GenericPciBus::new(&mut Bus, ADDR, DATA);
        let (device, backing) = endpoint(0x1234);
        bus.add_pci_device(0, 0, 0, "endpoint", device).unwrap();
        select(&mut bus, address(0, 0, 0, 0x40));
        backing.set_mode(Mode::Error(error));
        assert_eq!(read::<4>(&mut bus, DATA), [0; 4]);
        write(&mut bus, DATA, &[0; 4]);
        backing.set_mode(Mode::Online);
        assert_eq!(read::<4>(&mut bus, DATA), 0x1234u32.to_le_bytes());
    }
}

// Test: Issue invalid widths, unaligned offsets, and unmapped port accesses.
// Expected: Invalid accesses fail with exact IoError without calling backend;
// unmapped reads fail and unmapped writes are ignored.
#[test]
fn invalid_port_accesses_are_rejected_without_backend_calls() {
    let mut bus = GenericPciBus::new(&mut Bus, ADDR, DATA);
    let (device, backing) = endpoint(0);
    bus.add_pci_device(0, 0, 0, "endpoint", device).unwrap();
    select(&mut bus, address(0, 0, 0, 0));
    for (port, size, expected) in INVALID_PORT_CASES {
        let mut bytes = vec![0xa5; size];
        for res in [bus.io_read(port, &mut bytes), bus.io_write(port, &bytes)] {
            let IoResult::Err(err) = res else {
                panic!("invalid access accepted")
            };
            assert_eq!(
                std::mem::discriminant(&err),
                std::mem::discriminant(&expected)
            );
        }
        assert_eq!(bytes, vec![0xa5; size]);
    }
    let unmapped = bus.io_read(ADDR - 4, &mut [0; 4]);
    assert!(matches!(unmapped, IoResult::Err(IoError::InvalidRegister)));
    bus.io_write(ADDR - 4, &[0; 4]).unwrap();
    assert!(backing.take_reads().is_empty() && backing.take_writes().is_empty());
    assert_eq!(read::<4>(&mut bus, ADDR), [0, 0, 0, 0x80]);
}

// Test: Defer a partial read and a write, completing them via bus polling.
// Expected: Tokens stay pending until polled after completion, and partial
// reads extract only the requested byte lanes.
#[test]
fn deferred_reads_and_writes_complete_through_bus_polling() {
    let mut bus = GenericPciBus::new(&mut Bus, ADDR, DATA);
    let (device, backing) = endpoint(0);
    bus.add_pci_device(0, 0, 0, "endpoint", device).unwrap();
    select(&mut bus, address(0, 0, 0, 0x40));
    backing.set_mode(Mode::Deferred);
    let mut cx = Context::from_waker(Waker::noop());
    let mut bytes = [0; 2];
    let IoResult::Defer(mut r_tok) = bus.io_read(DATA + 2, &mut bytes) else {
        panic!("not deferred")
    };
    let IoResult::Defer(mut w_tok) = bus.io_write(DATA, &[1, 2, 3, 4]) else {
        panic!("not deferred")
    };
    bus.supports_poll_device().unwrap().poll_device(&mut cx);
    assert!(r_tok.poll_read(&mut cx, &mut bytes).is_pending());
    assert!(w_tok.poll_write(&mut cx).is_pending());
    backing
        .take_deferred_read()
        .complete(&0x4433_2211u32.to_le_bytes());
    backing.take_deferred_write().complete();
    bus.supports_poll_device().unwrap().poll_device(&mut cx);
    assert!(matches!(
        r_tok.poll_read(&mut cx, &mut bytes),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(bytes, [0x33, 0x44]);
    assert!(matches!(w_tok.poll_write(&mut cx), Poll::Ready(Ok(()))));
}

// Test: Save/restore a valid address latch and reject malformed snapshots.
// Expected: Reserved bits and unaligned offsets return specific restore errors
// while subsequent valid restores keep working.
#[test]
fn snapshots_preserve_selection_and_reject_invalid_addresses() {
    let mut bus = GenericPciBus::new(&mut Bus, ADDR, DATA);
    let (device, _) = endpoint(0x1234);
    bus.add_pci_device(3, 4, 5, "endpoint", device).unwrap();
    let selected = address(3, 4, 5, 0xfc);
    select(&mut bus, selected);
    let valid = bus.save().unwrap();
    poll_ready(bus.reset());
    bus.restore(valid).unwrap();
    assert_eq!(read::<4>(&mut bus, DATA), 0x1234u32.to_le_bytes());
    assert_restore_err(
        &mut bus,
        selected | 0x0100_0000,
        "saved address contained non-zero reserved bits",
    );
    assert_restore_err(
        &mut bus,
        selected | 3,
        "saved address contained non-dword aligned register bits",
    );
    assert_eq!(read::<4>(&mut bus, DATA), 0x1234u32.to_le_bytes());
}

// Test: Exercise default endpoint routing with local, nonzero-fn, and Type 1.
// Expected: Only Type 0 function-0 reaches storage; other targets return open
// bus on read and ignore writes.
#[test]
fn default_endpoint_routing_rejects_forwarded_and_other_function_accesses() {
    let (mut dev, backing) = endpoint(0x4433_2211);
    let local = PciConfigAddress::new(7, 0, 0x3ff).unwrap();
    assert_eq!(
        route_local_read(&mut dev, local, PciConfigByteEnable::HIGH_WORD),
        0x4433_a5a5
    );
    let lo = ByteEnabledDwordWrite::new(0xbbaa, PciConfigByteEnable::LOW_WORD);
    dev.pci_cfg_write_with_routing(PciConfigAccessType::Type0, local, lo)
        .unwrap()
        .unwrap();
    for (access, devfn) in [
        (PciConfigAccessType::Type0, 1),
        (PciConfigAccessType::Type0, 0xf8),
        (PciConfigAccessType::Type1, 0),
        (PciConfigAccessType::Type1, 7),
    ] {
        assert_routing_ignored(&mut dev, access, devfn);
    }
    assert_eq!(
        backing.take_reads(),
        [(0xffc, PciConfigByteEnable::HIGH_WORD)]
    );
    assert_eq!(backing.take_writes(), [(0xffc, lo)]);
    assert_eq!(
        route_local_read(&mut dev, local, PciConfigByteEnable::FULL),
        0x4433_bbaa
    );
}

// Test: Reprogram and disable the address latch while a read is deferred.
// Expected: Deferred completion keeps its original device and lanes; peer
// accesses remain independent and the latch stays disabled.
#[test]
fn deferred_read_keeps_its_target_when_the_address_latch_changes() {
    let (mut bus, first_backing) = two_device_bus(0x1111_2222, 0x4433_2211);
    select(&mut bus, address(0, 1, 0, 0x40));
    first_backing.set_mode(Mode::Deferred);
    let mut bytes = [0xa5; 2];
    let mut tok = defer_io_read(&mut bus, DATA + 2, &mut bytes);
    select(&mut bus, address(0, 2, 0, 0x24));
    assert_eq!(read::<4>(&mut bus, DATA), 0x4433_2211u32.to_le_bytes());
    write(&mut bus, DATA + 1, &[0xaa]);
    select(&mut bus, 0);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(tok.poll_read(&mut cx, &mut bytes).is_pending());
    first_backing
        .take_deferred_read()
        .complete(&0x8877_6655u32.to_le_bytes());
    poll_bus(&mut bus, &mut cx);
    assert!(matches!(
        tok.poll_read(&mut cx, &mut bytes),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(bytes, [0x77, 0x88]);
    assert_eq!(read::<4>(&mut bus, ADDR), [0; 4]);
    assert_eq!(read::<4>(&mut bus, DATA), [0xff; 4]);
    select(&mut bus, address(0, 2, 0, 0x24));
    assert_eq!(read::<4>(&mut bus, DATA), [0x11, 0xaa, 0x33, 0x44]);
    first_backing.set_mode(Mode::Online);
    select(&mut bus, address(0, 1, 0, 0x40));
    assert_eq!(read::<4>(&mut bus, DATA), 0x1111_2222u32.to_le_bytes());
}

// Test: Exercise every valid byte/word/dword lane at legacy offset 0xfc.
// Expected: Reads/writes affect only selected lanes, neighbor function stays
// untouched, and DATA + 4 is rejected as InvalidRegister.
#[test]
fn last_configuration_dword_preserves_lanes_and_neighboring_function() {
    for &(lane, payload, exp_read, exp_full, enable, val) in LAST_DWORD_CASES {
        assert_last_dword_lane(lane, payload, exp_read, exp_full, enable, val);
    }
}

// Test: Restore a saved latch into a fresh bus with distinct endpoints, then
// reset and reselect both functions.
// Expected: Restore transfers only the latch; reset disables decoding without
// dropping or mutating registered endpoints on either bus.
#[test]
fn fresh_restore_and_reset_preserve_destination_endpoint_ownership() {
    let mut src = GenericPciBus::new(&mut Bus, ADDR, DATA);
    src.add_pci_device(0xff, 31, 7, "src", endpoint(0x4433_2211).0)
        .unwrap();
    select(&mut src, 0x80ff_fffc);
    let saved = src.save().unwrap();
    poll_ready(src.reset());

    let mut dst = GenericPciBus::new(&mut Bus, ADDR, DATA);
    dst.add_pci_device(0xff, 31, 7, "dst", endpoint(0x8877_6655).0)
        .unwrap();
    dst.add_pci_device(0xff, 31, 6, "peer", endpoint(0xccbb_aa99).0)
        .unwrap();
    dst.restore(saved).unwrap();
    assert_eq!(read::<4>(&mut dst, ADDR), [0xfc, 0xff, 0xff, 0x80]);
    assert_eq!(read::<4>(&mut dst, DATA), [0x55, 0x66, 0x77, 0x88]);
    write(&mut dst, DATA + 3, &[0xdd]);
    poll_ready(dst.reset());
    assert_eq!(read::<4>(&mut dst, ADDR), [0; 4]);
    assert_eq!(read::<4>(&mut dst, DATA), [0xff; 4]);
    write(&mut dst, DATA, &[0; 4]);
    select(&mut dst, 0x80ff_fffc);
    assert_eq!(read::<4>(&mut dst, DATA), [0x55, 0x66, 0x77, 0xdd]);
    select(&mut dst, 0x80ff_fefc);
    assert_eq!(read::<4>(&mut dst, DATA), [0x99, 0xaa, 0xbb, 0xcc]);
    select(&mut src, 0x80ff_fffc);
    assert_eq!(read::<4>(&mut src, DATA), [0x11, 0x22, 0x33, 0x44]);
}

// Test: Defer read/write ops, switch latch to a live peer, then fail the read
// and drop the write completion.
// Expected: Polling wakes for new work and completions; read errors preserve
// caller bytes, dropped writes yield NoResponse, and both endpoints recover.
#[test]
fn deferred_errors_wake_polling_and_leave_other_endpoint_accesses_independent() {
    let (wake, waker) = WakeCount::new_waker();
    let mut cx = Context::from_waker(&waker);
    let (mut bus, backing) = two_device_bus(0x4433_2211, 0x8877_6655);
    poll_bus(&mut bus, &mut cx);
    let before_work = wake.get();
    select(&mut bus, 0x8000_0840);
    backing.set_mode(Mode::Deferred);
    let mut bytes = [0xa5; 2];
    let mut r_tok = defer_io_read(&mut bus, DATA + 2, &mut bytes);
    let mut w_tok = defer_io_write(&mut bus, DATA + 1, &[0xaa]);
    assert!(wake.get() > before_work);
    poll_bus(&mut bus, &mut cx);
    let r_pending = r_tok.poll_read(&mut cx, &mut bytes).is_pending();
    assert!(r_pending && w_tok.poll_write(&mut cx).is_pending());
    select(&mut bus, 0x8000_1024);
    write(&mut bus, DATA + 3, &[0xbb]);
    let before_done = wake.get();
    backing.fail_deferred_ops(IoError::InvalidRegister);
    assert!(wake.get() > before_done);
    poll_bus(&mut bus, &mut cx);
    let r = r_tok.poll_read(&mut cx, &mut bytes);
    let w = w_tok.poll_write(&mut cx);
    assert!(matches!(r, Poll::Ready(Err(IoError::InvalidRegister))));
    assert!(matches!(w, Poll::Ready(Err(IoError::NoResponse))));
    assert_eq!(bytes, [0xa5; 2]);
    assert_eq!(read::<4>(&mut bus, DATA), [0x55, 0x66, 0x77, 0xbb]);
}
