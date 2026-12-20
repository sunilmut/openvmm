// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use guestmem::MappedMemoryRegion;
use pal_async::local::block_on;
use sparse_mmap::AsMappableRef;
use sparse_mmap::alloc_shared_memory;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::Ordering;
use test_with_tracing::test;

const LINE1_OFFSET: usize = 96;
const GUARD_AA: u8 = 0xaa;
const GUARD_CC: u8 = 0xcc;
const GPA_PRIMARY: u64 = 0x1_0000;
const GPA_SUBRANGE: u64 = 0x2_0000;
const GPA_THIRD: u64 = 0x3_0000;
const GPA_RESOLVED: u64 = 0x4_0000;
const GPA_PEER: u64 = 0x5_0000;
const GPA_VTL2_FIXED: u64 = 0x80_0000;
const SUBRANGE_START: u64 = 4096;
const SUBRANGE_END: u64 = 8192;
const SUBRANGE_LEN: usize = (SUBRANGE_END - SUBRANGE_START) as usize;
const FAULT_STAGE_NONE: u8 = 0;
const FAULT_STAGE_CREATE: u8 = 1;
const FAULT_STAGE_BACK: u8 = 2;
const FAULT_STAGE_MAP_GUEST: u8 = 3;

#[derive(Debug, PartialEq, Eq)]
enum MappingEvent {
    Create(usize, String),
    Back(usize, u64, usize, bool),
    Map(u64, bool),
    Unmap,
}

#[derive(Clone, Default)]
struct Mapper {
    events: Arc<Mutex<Vec<MappingEvent>>>,
    fault: Arc<AtomicU8>,
}

impl Mapper {
    fn take(&self) -> Vec<MappingEvent> {
        std::mem::take(&mut self.events.lock())
    }

    fn check(&self, stage: u8) -> io::Result<()> {
        if self.fault.load(Ordering::SeqCst) == stage {
            Err(io::Error::other(format!("injected mapping stage {stage}")))
        } else {
            Ok(())
        }
    }
}

struct Region {
    mapper: Mapper,
    mapping: SparseMapping,
}

impl MappedMemoryRegion for Region {
    fn map(
        &self,
        offset: usize,
        section: &dyn AsMappableRef,
        file_offset: u64,
        len: usize,
        writable: bool,
    ) -> io::Result<()> {
        self.mapper
            .events
            .lock()
            .push(MappingEvent::Back(offset, file_offset, len, writable));
        self.mapper.check(FAULT_STAGE_BACK)?;
        self.mapping
            .map_file(offset, len, section, file_offset, writable)
    }

    fn unmap(&self, offset: usize, len: usize) -> io::Result<()> {
        self.mapping.unmap(offset, len)
    }
}

impl MappableGuestMemory for Mapper {
    fn map_to_guest(&mut self, gpa: u64, writable: bool) -> io::Result<()> {
        self.events.lock().push(MappingEvent::Map(gpa, writable));
        self.check(FAULT_STAGE_MAP_GUEST)
    }

    fn unmap_from_guest(&mut self) {
        self.events.lock().push(MappingEvent::Unmap);
    }
}

impl MemoryMapper for Mapper {
    fn new_region(
        &self,
        len: usize,
        debug_name: String,
    ) -> io::Result<(Box<dyn MappableGuestMemory>, Arc<dyn MappedMemoryRegion>)> {
        self.events
            .lock()
            .push(MappingEvent::Create(len, debug_name));
        self.check(FAULT_STAGE_CREATE)?;
        Ok((
            Box::new(self.clone()),
            Arc::new(Region {
                mapper: self.clone(),
                mapping: SparseMapping::new(len)?,
            }),
        ))
    }
}

fn pair() -> (Framebuffer, FramebufferAccess) {
    framebuffer(
        alloc_shared_memory(FRAMEBUFFER_SIZE, "framebuffer-test").unwrap(),
        FRAMEBUFFER_SIZE,
        0,
    )
    .unwrap()
}

fn offset_pair() -> (Framebuffer, FramebufferAccess, SparseMapping) {
    let backing = alloc_shared_memory(FRAMEBUFFER_SIZE * 2, "offset-view").unwrap();
    let writer = SparseMapping::new(FRAMEBUFFER_SIZE * 2).unwrap();
    writer
        .map_file(0, FRAMEBUFFER_SIZE * 2, &backing, 0, true)
        .unwrap();
    let (fb, access) = framebuffer(backing, FRAMEBUFFER_SIZE, FRAMEBUFFER_SIZE as u64).unwrap();
    (fb, access, writer)
}

fn device() -> (FramebufferDevice, View, Mapper) {
    let (fb, access) = pair();
    let mapper = Mapper::default();
    let device = FramebufferDevice::new(Box::new(mapper.clone()), fb, None).unwrap();
    (device, access.view().unwrap(), mapper)
}

fn subrange() -> MemoryRange {
    MemoryRange::new(SUBRANGE_START..SUBRANGE_END)
}

fn write_vram(control: &FramebufferLocalControl, offset: usize, bytes: &[u8]) {
    control
        .memory()
        .unwrap()
        .write_at(offset as u64, bytes)
        .unwrap();
}

fn format_with_width(width: usize) -> FramebufferFormat {
    FramebufferFormat { width, ..format() }
}

fn format() -> FramebufferFormat {
    FramebufferFormat {
        width: 3,
        height: 2,
        bytes_per_line: 32,
        offset: 64,
    }
}

fn mapped(gpa: u64, offset: u64, len: usize) -> Vec<MappingEvent> {
    vec![
        MappingEvent::Create(len, "framebuffer".to_owned()),
        MappingEvent::Back(0, offset, len, true),
        MappingEvent::Map(gpa, true),
    ]
}

fn roundtrip_access(access: FramebufferAccess) -> FramebufferAccess {
    let (data, resources) = mesh::Message::new(access).serialize();
    mesh::Message::serialized(&data, resources).parse().unwrap()
}

fn assert_read_line_guarded<const N: usize>(
    view: &mut View,
    line: u16,
    guard: u8,
    expected_prefix: &[u8],
) {
    let mut pixels = [guard; N];
    view.read_line(line, &mut pixels);
    assert_eq!(&pixels[..expected_prefix.len()], expected_prefix);
    assert!(pixels[expected_prefix.len()..].iter().all(|&b| b == guard));
}

// Test: Read a view before receiving a format, then publish strided pixel data.
// Expected: Unconfigured reads are black; formatted reads honor stride, offset,
//       and visible width without changing the caller's trailing bytes.
#[test]
fn views_read_shared_pixels_and_apply_format_updates() {
    let backing = alloc_shared_memory(FRAMEBUFFER_SIZE, "shared-pixels").unwrap();
    let memory = SparseMapping::new(FRAMEBUFFER_SIZE).unwrap();
    memory
        .map_file(0, FRAMEBUFFER_SIZE, &backing, 0, true)
        .unwrap();
    let (fb, access) = framebuffer(backing, FRAMEBUFFER_SIZE, 0).unwrap();
    let mut view = access.view().unwrap();
    assert_eq!(view.resolution(), (1, 1));
    assert_read_line_guarded::<16>(&mut view, 0, GUARD_AA, &[0; 16]);
    let sender = fb.format_send();
    memory.write_at(LINE1_OFFSET, b"abcdefghijkl").unwrap();
    sender.send(format());
    assert_eq!(view.resolution(), (3, 2));
    assert_read_line_guarded::<16>(&mut view, 1, GUARD_AA, b"abcdefghijkl");
    let mut short = [0; 3];
    view.read_line(1, &mut short);
    assert_eq!(&short, b"abc");
}

// Test: Serialize an accessor with a nonzero backing offset and queued format
//       updates, then reopen a view from the round-tripped accessor.
// Expected: The latest queued format wins and reads use the backing offset.
#[test]
fn accessor_round_trips_preserve_offset_and_latest_format() {
    let (fb, access, writer) = offset_pair();
    writer
        .write_at(FRAMEBUFFER_SIZE + LINE1_OFFSET, b"offset image")
        .unwrap();
    let sender = fb.format_send();
    let mut view = access.view().unwrap();
    sender.send(FramebufferFormat {
        width: 2,
        ..format()
    });
    assert_eq!(view.resolution(), (2, 2));
    sender.send(format());
    let mut restored = roundtrip_access(view.access()).view().unwrap();
    assert_eq!(restored.resolution(), (3, 2));
    assert_read_line_guarded::<12>(&mut restored, 1, 0, b"offset image");
}

// Test: Publish a new format and overwrite shared pixels after an accessor
//       round-trip, then drop the format sender.
// Expected: Live updates reach the restored view and dropping the sender
//       retains the last format and visible pixels.
#[test]
fn accessor_round_trips_retain_live_channel_and_last_image_after_drop() {
    let (fb, access, writer) = offset_pair();
    let sender = fb.format_send();
    let view = access.view().unwrap();
    let mut restored = roundtrip_access(view.access()).view().unwrap();
    writer
        .write_at(FRAMEBUFFER_SIZE + LINE1_OFFSET, b"changedimage")
        .unwrap();
    sender.send(FramebufferFormat {
        width: 1,
        height: 1,
        bytes_per_line: 4,
        offset: LINE1_OFFSET,
    });
    assert_eq!(restored.resolution(), (1, 1));
    drop(sender);
    assert_eq!(restored.resolution(), (1, 1));
    assert_read_line_guarded::<12>(&mut restored, 0, GUARD_AA, b"chan");
}

// Test: Request a scanline whose stride multiplication or offset addition
//       overflows usize.
// Expected: Each unrepresentable read produces black pixels without a panic.
#[test]
fn overflowing_scanline_addresses_are_black() {
    let (fb, access) = pair();
    let sender = fb.format_send();
    let mut view = access.view().unwrap();
    for (stride, offset) in [(usize::MAX, 0), (1, usize::MAX)] {
        sender.send(FramebufferFormat {
            bytes_per_line: stride,
            offset,
            ..format()
        });
        assert_eq!(view.resolution(), (3, 2));
        assert_read_line_guarded::<12>(&mut view, 2, GUARD_AA, &[0; 12]);
    }
}

// Test: Write through local guest memory, update format, and extract the
//       underlying framebuffer from the device.
// Expected: Shared writes and format updates appear; after extraction, stale
//       controls no-op while the extracted framebuffer still updates views.
#[test]
fn local_controls_share_memory_and_publish_only_active_framebuffer_updates() {
    let (device, mut view, mapper) = device();
    let mut control = device.control();
    assert_eq!(view.resolution(), (1024, 768));
    write_vram(&control, LINE1_OFFSET, b"shared image");
    control.set_format(format());
    control.set_format(format());
    assert_eq!(view.resolution(), (3, 2));
    assert_read_line_guarded::<12>(&mut view, 1, 0, b"shared image");

    let extracted = device.into_framebuffer();
    assert_eq!(extracted.len(), FRAMEBUFFER_SIZE);
    assert_eq!(control.len(), FRAMEBUFFER_SIZE);
    control.map(GPA_PRIMARY, None);
    control.set_format(format_with_width(2));
    assert!(mapper.take().is_empty());
    assert_eq!(view.resolution(), (3, 2));
    extracted.format_send().send(format_with_width(1));
    assert_eq!(view.resolution(), (1, 2));
    assert_read_line_guarded::<12>(&mut view, 1, GUARD_AA, b"shar");
}

// Test: Remap a full framebuffer to a subrange, unmap twice, then reset an
//       active mapping.
// Expected: The memory mapper sees exact backing offsets and GPAs, each active
//       mapping is removed once, and reset preserves the visible format.
#[test]
fn mapping_lifecycle_uses_requested_guest_ranges() {
    let (mut device, mut view, mapper) = device();
    let mut control = device.control();
    control.map(GPA_PRIMARY, None);
    assert_eq!(mapper.take(), mapped(GPA_PRIMARY, 0, FRAMEBUFFER_SIZE));
    control.map(
        GPA_SUBRANGE,
        Some(MemoryRange::new(SUBRANGE_START..SUBRANGE_END)),
    );
    let mut expected = vec![MappingEvent::Unmap];
    expected.extend(mapped(GPA_SUBRANGE, SUBRANGE_START, SUBRANGE_LEN));
    assert_eq!(mapper.take(), expected);
    control.unmap();
    control.unmap();
    assert_eq!(mapper.take(), [MappingEvent::Unmap]);
    control.set_format(format());
    control.map(GPA_THIRD, None);
    mapper.take();
    block_on(async {
        device.start();
        device.stop().await;
        device.reset().await;
        device.reset().await;
    });
    assert_eq!(mapper.take(), [MappingEvent::Unmap]);
    assert_eq!(view.resolution(), (3, 2));
}

// Test: Serialize a mapped device snapshot and restore it onto another backing.
// Expected: Destination recreates the guest mapping and format while keeping
//       its own pixels and leaving the source mapping and pixels undisturbed.
#[test]
fn snapshots_restore_mapping_and_format_without_disturbing_source() {
    let (mut source, mut source_view, source_mapper) = device();
    write_vram(&source.control(), LINE1_OFFSET, b"source image");
    source.control().map(GPA_SUBRANGE, Some(subrange()));
    source.control().set_format(format());
    source_mapper.take();
    let saved: SavedState =
        mesh::payload::decode(&mesh::payload::encode(source.save().unwrap())).unwrap();

    let (mut dest, mut view, mapper) = device();
    write_vram(&dest.control(), LINE1_OFFSET, b"target image");
    dest.restore(saved).unwrap();
    assert_eq!(
        mapper.take(),
        mapped(GPA_SUBRANGE, SUBRANGE_START, SUBRANGE_LEN)
    );
    assert_eq!(view.resolution(), (3, 2));
    assert_read_line_guarded::<12>(&mut view, 1, 0, b"target image");
    assert_eq!(source_view.resolution(), (3, 2));
    assert_read_line_guarded::<12>(&mut source_view, 1, 0, b"source image");
    assert!(source_mapper.take().is_empty());
    source.control().unmap();
    assert_eq!(source_mapper.take(), [MappingEvent::Unmap]);
}

// Test: Inject a guest-mapping fault during snapshot restore, then clear the
//       fault and retry restore with the same snapshot.
// Expected: First restore returns a descriptive error and retry succeeds.
#[test]
fn snapshot_restore_reports_mapping_failure_and_recovers_on_retry() {
    let (mut source, _, _) = device();
    source.control().map(
        GPA_SUBRANGE,
        Some(MemoryRange::new(SUBRANGE_START..SUBRANGE_END)),
    );
    source.control().set_format(format());
    let saved = source.save().unwrap();

    let (mut dest, mut view, mapper) = device();
    mapper.fault.store(FAULT_STAGE_MAP_GUEST, Ordering::SeqCst);
    let error = dest.restore(saved.clone()).unwrap_err();
    assert!(error.to_string().contains("failed to map VRAM to guest"));
    mapper.take();

    mapper.fault.store(FAULT_STAGE_NONE, Ordering::SeqCst);
    dest.restore(saved).unwrap();
    assert_eq!(
        mapper.take(),
        mapped(GPA_SUBRANGE, SUBRANGE_START, SUBRANGE_LEN)
    );
    assert_eq!(view.resolution(), (3, 2));
}

// Test: Create a fixed VTL2 mapping alongside a movable guest mapping.
// Expected: Both use the shared VRAM; moving or resetting the guest mapping
//       does not explicitly unmap the fixed address.
#[test]
fn fixed_mapping_survives_movable_mapping_reset() {
    let (fb, access) = pair();
    let mapper = Mapper::default();
    let mut device =
        FramebufferDevice::new(Box::new(mapper.clone()), fb, Some(GPA_VTL2_FIXED)).unwrap();
    assert_eq!(
        mapper.take(),
        [
            MappingEvent::Create(FRAMEBUFFER_SIZE, "framebuffer-vtl2".to_owned()),
            MappingEvent::Back(0, 0, FRAMEBUFFER_SIZE, true),
            MappingEvent::Map(GPA_VTL2_FIXED, true),
        ]
    );
    device.control().map(GPA_PRIMARY, None);
    assert_eq!(mapper.take(), mapped(GPA_PRIMARY, 0, FRAMEBUFFER_SIZE));
    block_on(device.reset());
    assert_eq!(mapper.take(), [MappingEvent::Unmap]);
    assert_eq!(access.view().unwrap().resolution(), (1024, 768));
}

// Test: Fail each mapper stage during construction and during a guest remap.
// Expected: Fixed mapping construction fails explicitly; control remapping can
//       retry successfully after the backend recovers without stale unmaps.
#[test]
fn mapper_failures_propagate_or_allow_clean_retry() {
    for stage in FAULT_STAGE_CREATE..=FAULT_STAGE_MAP_GUEST {
        let (fb, _) = pair();
        let mapper = Mapper::default();
        mapper.fault.store(stage, Ordering::SeqCst);
        assert!(FramebufferDevice::new(Box::new(mapper), fb, Some(GPA_VTL2_FIXED)).is_err());
        let (device, _, mapper) = device();
        let mut control = device.control();
        control.map(GPA_PRIMARY, None);
        mapper.take();
        mapper.fault.store(stage, Ordering::SeqCst);
        control.map(GPA_SUBRANGE, None);
        let mut expected = vec![MappingEvent::Unmap];
        expected.extend(
            mapped(GPA_SUBRANGE, 0, FRAMEBUFFER_SIZE)
                .into_iter()
                .take(stage as usize),
        );
        assert_eq!(mapper.take(), expected);
        mapper.fault.store(FAULT_STAGE_NONE, Ordering::SeqCst);
        control.map(GPA_THIRD, None);
        assert_eq!(mapper.take(), mapped(GPA_THIRD, 0, FRAMEBUFFER_SIZE));
    }
}

// Test: Resolve a shared framebuffer resource and drive its async control API.
// Expected: The resolved control maps and unmaps the guest framebuffer and its
//       format updates reach the original view.
#[test]
fn resolved_controls_drive_the_same_framebuffer() {
    let (device, mut view, mapper) = device();
    let ResolvedFramebuffer(mut resolved) = device
        .control()
        .resolve(SharedFramebufferHandle, ())
        .unwrap();
    block_on(async {
        resolved.set_format(format()).await;
        resolved.map(GPA_RESOLVED).await;
        resolved.unmap().await;
    });
    let mut expected = mapped(GPA_RESOLVED, 0, FRAMEBUFFER_SIZE);
    expected.push(MappingEvent::Unmap);
    assert_eq!(mapper.take(), expected);
    assert_eq!(view.resolution(), (3, 2));
}

// Test: Restore an unmapped snapshot onto a fresh device with another format.
// Expected: No guest mapping is created and the saved format reaches readers.
#[test]
fn unmapped_snapshots_restore_only_the_format() {
    let (mut source, _, _) = device();
    source.control().set_format(format());
    let (mut destination, mut view, mapper) = device();
    destination.restore(source.save().unwrap()).unwrap();
    assert!(mapper.take().is_empty());
    assert_eq!(view.resolution(), (3, 2));
}

// IGNORED: Restoring an unmapped snapshot leaves an existing guest mapping
// active because restore does not remove a mapping absent from the snapshot.
// Test: Restore an unmapped snapshot over a device with mapped VRAM.
// Expected: The destination removes its old mapping to match the snapshot.
#[test]
#[ignore = "product bug: restoring an unmapped snapshot keeps the old mapping"]
fn restoring_unmapped_snapshot_removes_destination_mapping() {
    let (mut source, _, _) = device();
    let (mut destination, _, mapper) = device();
    destination.control().map(GPA_PRIMARY, None);
    mapper.take();
    destination.restore(source.save().unwrap()).unwrap();
    assert_eq!(mapper.take(), [MappingEvent::Unmap]);
}

// Test: Read strided scanlines ending at the VRAM boundary, then shrink the
//       format to the final pixel without replacing the shared backing.
// Expected: Both rows and the final pixel remain readable; stride padding and
//       bytes past the visible width never overwrite the caller's output tail.
#[test]
fn scanline_reads_include_the_final_vram_pixel_after_format_changes() {
    let (device, mut view, _) = device();
    let mut control = device.control();
    let memory = control.memory().unwrap();
    let base = (FRAMEBUFFER_SIZE - 48) as u64;
    let rows = [b"first scanline!!", b"final scanline!!"];
    memory.write_at(base, &[0xa5; 48]).unwrap();
    memory.write_at(base, rows[0]).unwrap();
    memory.write_at(base + 32, rows[1]).unwrap();
    control.set_format(FramebufferFormat {
        width: 4,
        height: 2,
        bytes_per_line: 32,
        offset: FRAMEBUFFER_SIZE - 48,
    });
    assert_eq!(view.resolution(), (4, 2));
    for (line, expected) in rows.into_iter().enumerate() {
        assert_read_line_guarded::<24>(&mut view, line as u16, GUARD_CC, expected);
    }
    control.set_format(FramebufferFormat {
        width: 1,
        height: 1,
        bytes_per_line: 4,
        offset: FRAMEBUFFER_SIZE - 4,
    });
    assert_eq!(view.resolution(), (1, 1));
    assert_read_line_guarded::<8>(&mut view, 0, GUARD_CC, b"ne!!");
}

// Test: Clone local controls, drop one peer and the device, then map and write
//       through the surviving peer while retaining an earlier memory handle.
// Expected: The shared framebuffer remains usable; both memory handles and the
//       view observe complete writes, and the surviving control can unmap it.
#[test]
fn cloned_controls_keep_shared_memory_and_mapping_alive() {
    let (device, mut view, mapper) = device();
    let first = device.control();
    let mut peer = first.clone();
    let memory = first.memory().unwrap();
    drop((first, device));
    peer.map(GPA_PEER, Some(subrange()));
    assert_eq!(
        mapper.take(),
        mapped(GPA_PEER, SUBRANGE_START, SUBRANGE_LEN)
    );
    peer.set_format(format());
    let off = LINE1_OFFSET as u64;
    memory.write_at(off, b"first pixels").unwrap();
    let peer_memory = peer.memory().unwrap();
    let mut pixels = [0; 12];
    peer_memory.read_at(off, &mut pixels).unwrap();
    assert_eq!(&pixels, b"first pixels");
    peer_memory.write_at(off, b"other pixels").unwrap();
    memory.read_at(off, &mut pixels).unwrap();
    assert_eq!(&pixels, b"other pixels");
    assert_eq!(view.resolution(), (3, 2));
    assert_read_line_guarded::<12>(&mut view, 1, 0, b"other pixels");
    peer.unmap();
    assert_eq!(mapper.take(), [MappingEvent::Unmap]);
    assert_read_line_guarded::<12>(&mut view, 1, 0, b"other pixels");
}
