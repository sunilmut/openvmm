// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for the PCAT stub floppy disk controller.

use super::StubFloppyDiskController;
use chipset_device::ChipsetDevice;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::pio::ControlPortIoIntercept;
use chipset_device::pio::PortIoIntercept;
use chipset_device::pio::RegisterPortIoIntercept;
use futures::executor::block_on;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Waker;
use test_with_tracing::test;
use vmcore::device_state::ChangeDeviceState;
use vmcore::line_interrupt::LineInterrupt;
use vmcore::line_interrupt::LineSetTarget;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveRestore;

const BASE: u16 = 0x3f0;

#[derive(Default)]
struct Irq(AtomicBool);

impl LineSetTarget for Irq {
    fn set_irq(&self, vector: u32, high: bool) {
        assert_eq!(vector, 6);
        self.0.store(high, Ordering::SeqCst);
    }
}

impl Irq {
    fn high(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
struct Bus {
    ports: Arc<Mutex<BTreeMap<u16, String>>>,
}

impl Bus {
    fn owner(&self, address: u16) -> Option<String> {
        self.ports.lock().get(&address).cloned()
    }
}

struct Region {
    name: String,
    address: Option<u16>,
    length: u16,
    ports: Arc<Mutex<BTreeMap<u16, String>>>,
}

impl RegisterPortIoIntercept for Bus {
    fn new_io_region(&mut self, name: &str, length: u16) -> Box<dyn ControlPortIoIntercept> {
        Box::new(Region {
            name: name.into(),
            address: None,
            length,
            ports: self.ports.clone(),
        })
    }
}

impl ControlPortIoIntercept for Region {
    fn region_name(&self) -> &str {
        &self.name
    }
    fn map(&mut self, address: u16) {
        self.unmap();
        let mut ports = self.ports.lock();
        for offset in 0..self.length {
            assert!(ports.insert(address + offset, self.name.clone()).is_none());
        }
        self.address = Some(address);
    }
    fn unmap(&mut self) {
        if let Some(address) = self.address.take() {
            let mut ports = self.ports.lock();
            for offset in 0..self.length {
                assert_eq!(
                    ports.remove(&(address + offset)).as_deref(),
                    Some(self.name.as_str())
                );
            }
        }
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

impl Drop for Region {
    fn drop(&mut self) {
        self.unmap();
    }
}

fn fixture_at(base: u16) -> (StubFloppyDiskController, Arc<Irq>) {
    let irq = Arc::new(Irq::default());
    let line = LineInterrupt::new_with_target("floppy-test", irq.clone(), 6);
    let mut device = StubFloppyDiskController::new(line, &mut Bus::default(), base);
    block_on(ChangeDeviceState::reset(&mut device));
    device.start();
    (device, irq)
}

fn fixture() -> (StubFloppyDiskController, Arc<Irq>) {
    fixture_at(BASE)
}

fn write_at(device: &mut StubFloppyDiskController, base: u16, offset: u16, value: u8) {
    assert!(matches!(
        device
            .supports_pio()
            .unwrap()
            .io_write(base + offset, &[value]),
        IoResult::Ok
    ));
}

fn read_at(device: &mut StubFloppyDiskController, base: u16, offset: u16) -> u8 {
    let mut data = [0];
    assert!(matches!(
        device
            .supports_pio()
            .unwrap()
            .io_read(base + offset, &mut data),
        IoResult::Ok
    ));
    data[0]
}

fn write(device: &mut StubFloppyDiskController, offset: u16, value: u8) {
    write_at(device, BASE, offset, value);
}

fn read(device: &mut StubFloppyDiskController, offset: u16) -> u8 {
    read_at(device, BASE, offset)
}

fn command(device: &mut StubFloppyDiskController, bytes: &[u8]) {
    for &byte in bytes {
        write(device, 5, byte);
    }
}

fn result<const N: usize>(device: &mut StubFloppyDiskController) -> [u8; N] {
    std::array::from_fn(|_| read(device, 5))
}

fn ready(device: &mut StubFloppyDiskController) {
    write(device, 2, 0x0c);
    for drive in 0..4 {
        command(device, &[0x08]);
        assert_eq!(result::<2>(device), [0xc0 | drive, 0]);
    }
}

fn assert_invalid_widths_preserve_phase(
    device: &mut StubFloppyDiskController,
    base: u16,
    irq: &Irq,
    phase: u8,
) {
    assert_eq!(read_at(device, base, 4), phase);
    assert_eq!(irq.high(), phase == 0x90);
    for width in [0, 2, 4] {
        let mut bytes = vec![0xa5; width];
        assert!(matches!(
            device.io_read(base + 5, &mut bytes),
            IoResult::Err(IoError::InvalidAccessSize)
        ));
        assert_eq!(bytes, vec![0xa5; width]);
        assert!(matches!(
            device.io_write(base + 5, &bytes),
            IoResult::Err(IoError::InvalidAccessSize)
        ));
        assert_eq!(read_at(device, base, 4), phase);
        assert_eq!(irq.high(), phase == 0x90);
    }
}

// Test: Route controller ports through registered ranges and exercise invalid
//       widths and the unmapped IDE hole.
// Expected: Offset 6 is unmapped, invalid widths leave buffers intact, and
//       invalid accesses return explicit IoError variants.
#[test]
fn ports_mapping_and_invalid_access_errors() {
    let (mut device, _) = fixture();
    for offset in 0..8 {
        let expected = (offset != 6).then_some(offset);
        assert_eq!(device.offset_of(BASE + offset), expected);
    }
    assert_eq!(device.offset_of(BASE - 1), None);
    assert_eq!(device.offset_of(BASE + 8), None);
    for width in [0, 2, 4] {
        let mut bytes = vec![0xa5; width];
        assert!(matches!(
            device.io_read(BASE + 5, &mut bytes),
            IoResult::Err(IoError::InvalidAccessSize)
        ));
        assert!(matches!(
            device.io_write(BASE + 5, &bytes),
            IoResult::Err(IoError::InvalidAccessSize)
        ));
        assert_eq!(bytes, vec![0xa5; width]);
    }
    assert!(matches!(
        device.io_read(BASE + 6, &mut [0]),
        IoResult::Err(IoError::InvalidRegister)
    ));
    assert!(matches!(
        device.io_write(BASE + 6, &[0]),
        IoResult::Err(IoError::InvalidRegister)
    ));
}

// Test: Exercise status, motor, poll, and stop behavior on controller ports.
// Expected: Documented status bits reflect controller/motor enablement and
//       commands continue working after poll and stop.
#[test]
fn motor_status_poll_and_stop_behavior() {
    let (mut device, _) = fixture();
    let initial = [0, 1, 3].map(|o| read(&mut device, o));
    assert_eq!(initial, [0xff, 0xfc, 0xff]);
    for offset in [0, 1, 3, 7] {
        write(&mut device, offset, 0xff);
    }
    assert_eq!((read(&mut device, 4), read(&mut device, 7)), (0, 0x7f));
    command(&mut device, &[0x0f, 0]);
    ready(&mut device);
    assert_eq!(read(&mut device, 4), 0x80);
    write(&mut device, 2, 0x1c);
    assert_eq!((read(&mut device, 2), read(&mut device, 7)), (0x1c, 0xff));
    device
        .supports_poll_device()
        .unwrap()
        .poll_device(&mut Context::from_waker(Waker::noop()));
    assert_eq!((read(&mut device, 2), read(&mut device, 4)), (0x1c, 0x80));
    block_on(device.stop());
    command(&mut device, &[0x10]);
    assert_eq!((read(&mut device, 5), read(&mut device, 4)), (0x90, 0x80));
}

// Test: Submit supported identification, configuration, and FIFO commands.
// Expected: Commands consume exact input bytes, return documented responses,
//       and restore data-register direction after the last byte.
#[test]
fn identification_configuration_and_result_handshake() {
    let (mut device, _) = fixture();
    ready(&mut device);
    let cases: &[(&[u8], Option<u8>)] = &[
        (&[0x10], Some(0x90)),
        (&[0x18], Some(1)),
        (&[0x94], Some(0x10)),
        (&[0x14], Some(0)),
        (&[0x03, 0, 0], None),
        (&[0x12, 0x55], None),
        (&[0x13, 0, 0x57, 0], None),
        (&[0xff], Some(0x80)),
    ];
    for &(bytes, reply) in cases {
        for (i, &byte) in bytes.iter().enumerate() {
            write(&mut device, 5, byte);
            if i + 1 < bytes.len() {
                assert_eq!((read(&mut device, 4), read(&mut device, 5)), (0x90, 0x80));
            }
        }
        if let Some(reply) = reply {
            assert_eq!((read(&mut device, 4), read(&mut device, 5)), (0xd0, reply));
        }
        assert_eq!(read(&mut device, 4), 0x80);
    }
    command(&mut device, &[0x0e]);
    assert_eq!(result::<10>(&mut device), [0; 10]);
    assert_eq!((read(&mut device, 4), read(&mut device, 5)), (0x80, 0x80));
}

// Test: Leave reset, consume each drive's reset indication, and request status
//       after all indications have been acknowledged.
// Expected: Four reset statuses identify drives 0-3, the interrupt clears on
//       acknowledgement, and a later sense reports no pending event.
#[test]
fn reset_interrupts_have_four_acknowledgements() {
    let (mut device, irq) = fixture();
    assert!(!irq.high());
    write(&mut device, 2, 0x04);
    assert!(irq.high());
    for drive in 0..4 {
        command(&mut device, &[0x08]);
        assert!(!irq.high());
        assert_eq!(result::<2>(&mut device), [0xc0 | drive, 0]);
    }
    command(&mut device, &[0x08]);
    assert_eq!(result::<2>(&mut device), [0x80, 0]);
    assert_eq!(read(&mut device, 4), 0x80);
}

// Test: Seek with interrupts disabled, enable them, seek again, recalibrate.
// Expected: Interrupt masking preserves pending completion and sense commands
//       report the current cylinder and clear the externally connected IRQ.
#[test]
fn seeks_recalibration_and_interrupt_masking() {
    let (mut device, irq) = fixture();
    ready(&mut device);
    write(&mut device, 2, 0x04);
    command(&mut device, &[0x0f, 2, 7]);
    assert!(!irq.high());
    assert_eq!(read(&mut device, 4) & 0xf, 4);
    write(&mut device, 2, 0x0c);
    assert!(irq.high());
    command(&mut device, &[0x04, 7]);
    assert_eq!(read(&mut device, 5), 0x2f);
    command(&mut device, &[0x0f, 0, 8]);
    command(&mut device, &[0x08]);
    assert_eq!(result::<2>(&mut device), [0x20, 8]);
    assert!(!irq.high());
    command(&mut device, &[0x07, 0]);
    assert!(irq.high());
    write(&mut device, 2, 0x04);
    assert!(!irq.high());
    command(&mut device, &[0x08]);
    assert_eq!(result::<2>(&mut device), [0x20, 0]);
    command(&mut device, &[0x04, 3]);
    assert_eq!(read(&mut device, 5), 0x3b);
}

// Test: Interrupt a pending command with DOR reset and with software reset.
// Expected: Reset discards partial input, clears the IRQ, and restores command
//       handling; software reset generates fresh reset acknowledgements.
#[test]
fn hardware_and_software_resets_discard_pending_work() {
    let (mut device, irq) = fixture();
    ready(&mut device);
    command(&mut device, &[0x0f, 0]);
    assert_eq!(read(&mut device, 4), 0x90);
    write(&mut device, 2, 0);
    assert!(!irq.high());
    assert_eq!(read(&mut device, 4), 0);
    ready(&mut device);
    command(&mut device, &[0x10]);
    assert_eq!(read(&mut device, 5), 0x90);
    write(&mut device, 4, 0);
    assert!(!irq.high());
    write(&mut device, 4, 0x80);
    assert!(irq.high());
    assert_eq!(read(&mut device, 2), 0x0c);
    command(&mut device, &[0x08]);
    assert_eq!(result::<2>(&mut device), [0xc0, 0]);
    block_on(ChangeDeviceState::reset(&mut device));
    assert_eq!(read(&mut device, 2), 0);
    assert!(!irq.high());
}

// Test: Restore a controller while reset acknowledgements or seek completion
//       are pending, then acknowledge through the normal data port.
// Expected: Restored IRQ level and replies match the source controller for
//       both reset-drive ordering and pending seek cylinder.
#[test]
fn snapshots_preserve_pending_reset_and_seek_interrupts() {
    let (mut source, _) = fixture();
    write(&mut source, 2, 0x0c);
    let (mut restored, irq) = fixture();
    restored.restore(source.save().unwrap()).unwrap();
    assert!(irq.high());
    for drive in 0..4 {
        for device in [&mut source, &mut restored] {
            command(device, &[0x08]);
            assert_eq!(result::<2>(device), [0xc0 | drive, 0]);
            assert_eq!(read(device, 4), 0x80);
        }
        assert!(!irq.high());
    }
    command(&mut source, &[0x0f, 0, 11]);
    restored.restore(source.save().unwrap()).unwrap();
    assert!(irq.high());
    command(&mut restored, &[0x08]);
    assert_eq!(result::<2>(&mut restored), [0x20, 11]);
    assert!(!irq.high());
}

// Test: Replace an interrupting receiver with a snapshot from a quiet source.
// Expected: Restore deasserts the IRQ line and preserves the quiet source's
//       cylinder and idle sense response.
#[test]
fn snapshot_restore_deasserts_interrupt_from_quiet_source() {
    let (mut source, _) = fixture();
    ready(&mut source);
    command(&mut source, &[0x0f, 0, 11]);
    command(&mut source, &[0x08]);
    assert_eq!(result::<2>(&mut source), [0x20, 11]);
    assert_eq!(read(&mut source, 4), 0x80);

    let (mut restored, irq) = fixture();
    write(&mut restored, 2, 0x0c);
    assert!(irq.high());
    restored.restore(source.save().unwrap()).unwrap();
    assert!(!irq.high());
    command(&mut restored, &[0x04, 0]);
    assert_eq!(read(&mut restored, 5), 0x28);
    command(&mut restored, &[0x08]);
    assert_eq!(result::<2>(&mut restored), [0x80, 11]);
}

// Test: Save during partial command input and again during partial reply.
// Expected: Restoring resumes from the next guest byte without repeating input
//       or sticking data direction; source and receiver diverge independently.
#[test]
fn snapshots_resume_partial_command_and_reply_transfers() {
    let (mut source, _) = fixture();
    ready(&mut source);
    command(&mut source, &[0x0f, 0]);
    let (mut restored, _) = fixture();
    restored.restore(source.save().unwrap()).unwrap();
    command(&mut restored, &[13]);
    command(&mut restored, &[0x08]);
    assert_eq!(
        (read(&mut restored, 5), read(&mut restored, 4)),
        (0x20, 0xd0)
    );
    let (mut fresh, irq) = fixture();
    fresh.restore(restored.save().unwrap()).unwrap();
    assert!(!irq.high());
    for device in [&mut restored, &mut fresh] {
        assert_eq!((read(device, 5), read(device, 4)), (13, 0x80));
        command(device, &[0x10]);
        assert_eq!((read(device, 5), read(device, 4)), (0x90, 0x80));
    }
    command(&mut source, &[29]);
    command(&mut source, &[0x08]);
    assert_eq!(result::<2>(&mut source), [0x20, 29]);
}

fn oversized_fifo_snapshot(
    source: &mut StubFloppyDiskController,
    input: bool,
) -> <StubFloppyDiskController as SaveRestore>::SavedState {
    let mut snap = source.save().unwrap();
    snap.digital_output = 0;
    snap.main_status = 0;
    snap.interrupt_level = false;
    snap.floppies[0].cur_cylinder = 99;
    if input {
        snap.input_bytes = vec![0; 17];
    } else {
        snap.output_bytes = vec![0; 17];
    }
    snap
}

// Test: Supply snapshot payloads with oversized command or response FIFOs.
// Expected: Restore rejects both payloads while preserving pending seek state
//       and IRQ; a later valid restore still works normally.
#[test]
fn oversized_snapshot_fifos_are_rejected() {
    let (mut source, irq) = fixture();
    ready(&mut source);
    command(&mut source, &[0x0f, 0, 31]);
    let valid = source.save().unwrap();
    for input in [true, false] {
        let snap = oversized_fifo_snapshot(&mut source, input);
        assert!(matches!(
            source.restore(snap),
            Err(RestoreError::InvalidSavedState(_))
        ));
        assert!(irq.high());
        assert_eq!((read(&mut source, 2), read(&mut source, 4)), (0x0c, 0x81));
        command(&mut source, &[0x08]);
        assert_eq!(result::<2>(&mut source), [0x20, 31]);
        assert!(!irq.high());
        command(&mut source, &[0x0f, 0, 31]);
    }
    source.restore(valid).unwrap();
    command(&mut source, &[0x08]);
    assert_eq!(result::<2>(&mut source), [0x20, 31]);
    assert!(!irq.high());
}

// IGNORED: DUMP_REGISTERS queues its bytes in guest order but emits them from
//       the back of the FIFO, reversing the entire result.
//
// Test: Dump registers after programming timing bytes and seeking a cylinder.
// Expected: Drive cylinders precede timing bytes in the controller's documented
//       ten-byte result order.
#[test]
#[ignore = "product bug: register-dump response bytes are reversed"]
fn register_dump_returns_cylinders_before_timing_bytes() {
    let (mut device, _) = fixture();
    ready(&mut device);
    command(&mut device, &[0x03, 0x12, 0x34]);
    command(&mut device, &[0x0f, 0, 7]);
    command(&mut device, &[0x08]);
    assert_eq!(result::<2>(&mut device), [0x20, 7]);
    command(&mut device, &[0x0e]);
    assert_eq!(
        result::<10>(&mut device),
        [7, 0, 0, 0, 0x12, 0x34, 0, 0, 0, 0]
    );
}

// Test: Apply DOR or software reset halfway through a seek-status reply.
// Expected: The old cylinder byte is discarded, all four reset indications
//       are fresh, and a new command completes with normal FIFO direction.
#[test]
fn resets_discard_unread_result_bytes_before_new_commands() {
    for software in [false, true] {
        let (mut device, irq) = fixture();
        ready(&mut device);
        command(&mut device, &[0x0f, 0, 23]);
        command(&mut device, &[0x08]);
        assert_eq!(read(&mut device, 5), 0x20);
        assert_eq!(read(&mut device, 4) & 0xd0, 0xd0);
        if software {
            write(&mut device, 4, 0x80);
        } else {
            write(&mut device, 2, 0);
            write(&mut device, 2, 0x0c);
        }
        assert!(irq.high());
        assert_eq!(read(&mut device, 4), 0x80);
        for drive in 0..4 {
            command(&mut device, &[0x08]);
            assert_eq!(result::<2>(&mut device), [0xc0 | drive, 0]);
        }
        assert!(!irq.high());
        command(&mut device, &[0x10]);
        assert_eq!((read(&mut device, 5), read(&mut device, 4)), (0x90, 0x80));
    }
}

// Test: Register a floppy controller beside an IDE port, then drop it.
// Expected: Only floppy ports are claimed and released; the IDE alternate
//       status mapping survives until its own owner drops it.
#[test]
fn registered_ports_preserve_ide_hole_ownership() {
    let mut bus = Bus::default();
    let mut ide = bus.new_io_region("ide alternate status", 1);
    ide.map(BASE + 6);
    let irq = Arc::new(Irq::default());
    let line = LineInterrupt::new_with_target("floppy-test", irq, 6);
    let device = StubFloppyDiskController::new(line, &mut bus, BASE);
    for offset in 0..8 {
        let owner = match offset {
            0..=5 => "floppy base",
            6 => "ide alternate status",
            _ => "floppy control",
        };
        assert_eq!(bus.owner(BASE + offset).as_deref(), Some(owner));
        assert_eq!(
            device.offset_of(BASE + offset),
            (offset != 6).then_some(offset)
        );
    }
    drop(device);
    for offset in 0..8 {
        let expected = (offset == 6).then_some("ide alternate status");
        assert_eq!(bus.owner(BASE + offset).as_deref(), expected);
    }
    assert_eq!(ide.offset_of(BASE + 6), Some(0));
    drop(ide);
    assert_eq!(bus.owner(BASE + 6), None);
}

// Test: Share an IRQ line with a peer across floppy acknowledgement, reset,
//       and drop.
// Expected: Floppy transitions never clear an active peer interrupt, and the
//       line drops only after both owners deassert.
#[test]
fn shared_irq_peer_survives_controller_reset_and_drop() {
    let irq = Arc::new(Irq::default());
    let line = LineInterrupt::new_with_target("floppy-test", irq.clone(), 6);
    let peer = line.new_shared("secondary floppy").unwrap();
    let mut device = StubFloppyDiskController::new(line, &mut Bus::default(), BASE);
    block_on(ChangeDeviceState::reset(&mut device));
    peer.set_level(true);
    ready(&mut device);
    assert!(irq.high());
    peer.set_level(false);
    assert!(!irq.high());
    peer.set_level(true);
    block_on(ChangeDeviceState::reset(&mut device));
    assert!(irq.high());
    assert_eq!(read(&mut device, 4), 0);
    write(&mut device, 2, 0x0c);
    peer.set_level(false);
    assert!(irq.high());
    peer.set_level(true);
    drop(device);
    assert!(irq.high());
    peer.set_level(false);
    assert!(!irq.high());
}

// Test: Reject multi-byte accesses during partial command input and reply
//       output on a controller registered at the secondary floppy base.
// Expected: Rejected accesses preserve buffers, IRQ, and transfer phase; the
//       base-independent port decoder completes the exact seek reply.
#[test]
fn secondary_ports_reject_widths_without_consuming_pending_transfers() {
    const SECONDARY: u16 = 0x370;
    let (mut device, irq) = fixture_at(SECONDARY);
    write_at(&mut device, SECONDARY, 2, 0x0c);
    write_at(&mut device, SECONDARY, 5, 0x0f);
    write_at(&mut device, SECONDARY, 5, 2);
    assert_invalid_widths_preserve_phase(&mut device, SECONDARY, &irq, 0x90);

    write_at(&mut device, SECONDARY, 5, 0x5a);
    assert!(irq.high());
    write_at(&mut device, SECONDARY, 5, 0x08);
    assert_eq!(read_at(&mut device, SECONDARY, 5), 0x20);
    assert!(!irq.high());
    assert_invalid_widths_preserve_phase(&mut device, SECONDARY, &irq, 0xd0);

    assert_eq!(read_at(&mut device, SECONDARY, 5), 0x5a);
    assert_eq!(read_at(&mut device, SECONDARY, 4), 0x80);
    write_at(&mut device, SECONDARY, 5, 0x10);
    assert_eq!(read_at(&mut device, SECONDARY, 5), 0x90);
}
