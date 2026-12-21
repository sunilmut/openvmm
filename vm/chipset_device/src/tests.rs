// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral unit tests for chipset I/O, deferred tokens, and PCI routing.

use crate::ChipsetDevice;
use crate::io::IoError;
use crate::io::IoResult;
use crate::io::deferred::defer_read;
use crate::io::deferred::defer_write;
use crate::mmio::MmioIntercept;
use crate::mmio::RegisterMmioIntercept;
use crate::pci::ByteEnabledDwordRead;
use crate::pci::ByteEnabledDwordWrite;
use crate::pci::PciConfigAccessType;
use crate::pci::PciConfigAddress;
use crate::pci::PciConfigByteEnable;
use crate::pci::PciConfigSpace;
use crate::pio::PortIoIntercept;
use crate::pio::RegisterPortIoIntercept;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::task::Wake;
use std::task::Waker;

const WRITE_LANE_CASES: &[(PciConfigByteEnable, &[u8], u32)] = &[
    (PciConfigByteEnable::BYTE0, &[0x11], 0x11),
    (PciConfigByteEnable::BYTE1, &[0x22], 0x2200),
    (PciConfigByteEnable::BYTE2, &[0x33], 0x330000),
    (PciConfigByteEnable::BYTE3, &[0x44], 0x44000000),
    (PciConfigByteEnable::LOW_WORD, &[0x11, 0x22], 0x2211),
    (PciConfigByteEnable::HIGH_WORD, &[0x33, 0x44], 0x44330000),
    (
        PciConfigByteEnable::FULL,
        &[0x11, 0x22, 0x33, 0x44],
        0x44332211,
    ),
];

const LEGAL_SUBWORD_LANES: &[(u16, usize, u8)] = &[
    (0, 1, 1),
    (1, 1, 2),
    (2, 1, 4),
    (3, 1, 8),
    (0, 2, 3),
    (2, 2, 12),
    (0, 4, 15),
];

#[derive(Default)]
struct WakeCounter(AtomicUsize);

impl Wake for WakeCounter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct Endpoint {
    reads: Vec<(u16, u8)>,
    writes: Vec<(u16, u8, u32)>,
}

impl ChipsetDevice for Endpoint {}

impl PciConfigSpace for Endpoint {
    fn pci_cfg_read(&mut self, offset: u16, mut value: ByteEnabledDwordRead<'_>) -> IoResult {
        self.reads.push((offset, value.byte_enable().bits()));
        value.set(u32::from(offset) | 0x12340000);
        IoResult::Ok
    }

    fn pci_cfg_write(&mut self, offset: u16, value: ByteEnabledDwordWrite) -> IoResult {
        self.writes
            .push((offset, value.byte_enable().bits(), value.extract()));
        IoResult::Ok
    }
}

impl MmioIntercept for Endpoint {
    fn mmio_read(&mut self, _addr: u64, _data: &mut [u8]) -> IoResult {
        IoResult::Err(IoError::InvalidRegister)
    }
    fn mmio_write(&mut self, _addr: u64, _data: &[u8]) -> IoResult {
        IoResult::Err(IoError::InvalidRegister)
    }
}

impl PortIoIntercept for Endpoint {
    fn io_read(&mut self, _port: u16, _data: &mut [u8]) -> IoResult {
        IoResult::Err(IoError::InvalidRegister)
    }
    fn io_write(&mut self, _port: u16, _data: &[u8]) -> IoResult {
        IoResult::Err(IoError::InvalidRegister)
    }
}

struct ResultEndpoint {
    read: Option<IoResult>,
    write: Option<IoResult>,
}

impl ResultEndpoint {
    fn route_rw(read: IoResult, write: IoResult, val: &mut u32) -> (IoResult, IoResult) {
        let addr = PciConfigAddress::new(0xff, 0, 0x3ff).unwrap();
        let mut ep = Self {
            read: Some(read),
            write: Some(write),
        };
        let rd = ep.pci_cfg_read_with_routing(
            PciConfigAccessType::Type0,
            addr,
            ByteEnabledDwordRead::with_all_bytes_enabled(val),
        );
        let wr = ep.pci_cfg_write_with_routing(
            PciConfigAccessType::Type0,
            addr,
            ByteEnabledDwordWrite::with_all_bytes_enabled(0xabcdef01),
        );
        (rd, wr)
    }
}

impl ChipsetDevice for ResultEndpoint {}

impl PciConfigSpace for ResultEndpoint {
    fn pci_cfg_read(&mut self, _offset: u16, _value: ByteEnabledDwordRead<'_>) -> IoResult {
        self.read.take().unwrap()
    }

    fn pci_cfg_write(&mut self, _offset: u16, _value: ByteEnabledDwordWrite) -> IoResult {
        self.write.take().unwrap()
    }
}

fn assert_endpoint_subword_rw(
    endpoint: &mut Endpoint,
    address: PciConfigAddress,
    offset: u16,
    lane: u16,
    len: usize,
    bits: u8,
) {
    let lanes = PciConfigByteEnable::from_offset_len(offset + lane, len).unwrap();
    let mut value = u32::from_le_bytes([0x55, 0x66, 0x77, 0x88]);
    endpoint
        .pci_cfg_read_with_routing(
            PciConfigAccessType::Type0,
            address,
            ByteEnabledDwordRead::new(&mut value, lanes),
        )
        .unwrap();
    let mut expected = [0x55, 0x66, 0x77, 0x88];
    let start = usize::from(lane);
    let supplied = (0x12340000 | u32::from(offset)).to_le_bytes();
    expected[start..start + len].copy_from_slice(&supplied[start..start + len]);
    assert_eq!(value.to_le_bytes(), expected);
    assert_eq!(endpoint.reads.last(), Some(&(offset, bits)));

    let data = &[0x12, 0x34, 0x56, 0x78][..len];
    endpoint
        .pci_cfg_write_with_routing(
            PciConfigAccessType::Type0,
            address,
            ByteEnabledDwordWrite::from_intercept_buffer(lanes, data),
        )
        .unwrap();
    let mut written = [0; 4];
    written[start..start + len].copy_from_slice(data);
    assert_eq!(
        endpoint.writes.last(),
        Some(&(offset, bits, u32::from_le_bytes(written)))
    );
}

// Test: Poll a deferred read before and after the device supplies its data.
// Expected: The caller is woken and receives exactly the completed bytes.
#[test]
fn deferred_read_wakes_and_delivers_data() {
    let (complete, mut token) = defer_read();
    let wake = Arc::new(WakeCounter::default());
    let waker = Waker::from(wake.clone());
    let mut cx = Context::from_waker(&waker);
    let mut bytes = [0x55; 3];
    assert!(token.poll_read(&mut cx, &mut bytes).is_pending());
    assert_eq!(bytes, [0x55; 3]);
    complete.complete(&[1, 2, 3]);
    assert!(wake.0.load(Ordering::SeqCst) > 0);
    assert!(matches!(
        token.poll_read(&mut cx, &mut bytes),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(bytes, [1, 2, 3]);
}

// Test: Complete a deferred read with an error or drop its device-side sender.
// Expected: The caller receives the exact error without overwriting bytes.
#[test]
fn deferred_read_errors_preserve_the_output_buffer() {
    let mut cx = Context::from_waker(Waker::noop());
    let mut bytes = [0x55; 2];
    let (complete, mut token) = defer_read();
    complete.complete_error(IoError::InvalidRegister);
    assert!(matches!(
        token.poll_read(&mut cx, &mut bytes),
        Poll::Ready(Err(IoError::InvalidRegister))
    ));
    assert_eq!(bytes, [0x55; 2]);
    let (complete, mut token) = defer_read();
    drop(complete);
    assert!(matches!(
        token.poll_read(&mut cx, &mut bytes),
        Poll::Ready(Err(IoError::NoResponse))
    ));
    assert_eq!(bytes, [0x55; 2]);
}

// Test: Poll deferred writes across success, device failure, and sender loss.
// Expected: Pending writes complete with their corresponding public result.
#[test]
fn deferred_writes_report_completion_and_errors() {
    let mut cx = Context::from_waker(Waker::noop());
    let (complete, mut token) = defer_write();
    assert!(token.poll_write(&mut cx).is_pending());
    complete.complete();
    assert!(matches!(token.poll_write(&mut cx), Poll::Ready(Ok(()))));
    let (complete, mut token) = defer_write();
    complete.complete_error(IoError::UnalignedAccess);
    assert!(matches!(
        token.poll_write(&mut cx),
        Poll::Ready(Err(IoError::UnalignedAccess))
    ));
    let (complete, mut token) = defer_write();
    drop(complete);
    assert!(matches!(
        token.poll_write(&mut cx),
        Poll::Ready(Err(IoError::NoResponse))
    ));
}

// Test: Await the convenience futures for deferred reads and writes.
// Expected: Each future waits for device completion and forwards its result.
#[test]
fn deferred_futures_wait_for_completion() {
    let mut cx = Context::from_waker(Waker::noop());
    let (complete, token) = defer_read();
    let mut bytes = [0; 2];
    {
        let mut future = pin!(token.read_future(&mut bytes));
        assert!(future.as_mut().poll(&mut cx).is_pending());
        complete.complete(&[4, 5]);
        assert!(matches!(future.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
    }
    assert_eq!(bytes, [4, 5]);
    let (complete, token) = defer_write();
    let mut future = pin!(token.write_future());
    assert!(future.as_mut().poll(&mut cx).is_pending());
    complete.complete();
    assert!(matches!(future.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
}

// Test: Complete a deferred read with the wrong number of bytes.
// Expected: Polling rejects the mismatched transfer length.
#[test]
#[should_panic(expected = "defer size mismatch")]
fn deferred_read_rejects_mismatched_sizes() {
    let (complete, mut token) = defer_read();
    complete.complete(&[1]);
    let _ = token.poll_read(&mut Context::from_waker(Waker::noop()), &mut [0; 2]);
}

// Test: Poll a write token as a read.
// Expected: The token rejects the operation-type mismatch.
#[test]
#[should_panic(expected = "defer type mismatch")]
fn write_token_rejects_read_polling() {
    let (_complete, mut token) = defer_write();
    let _ = token.poll_read(&mut Context::from_waker(Waker::noop()), &mut []);
}

// Test: Poll a read token as a write.
// Expected: The token rejects the operation-type mismatch.
#[test]
#[should_panic(expected = "defer type mismatch")]
fn read_token_rejects_write_polling() {
    let (_complete, mut token) = defer_read();
    let _ = token.poll_write(&mut Context::from_waker(Waker::noop()));
}

// Test: Probe invalid PCI byte-enable sizes and misaligned offsets across
//       conventional and extended config-space bases.
// Expected: Invalid lengths yield InvalidAccessSize; misaligned 2/4-byte
//       requests yield UnalignedAccess.
#[test]
fn pci_byte_enable_rejects_all_invalid_sizes_and_alignments() {
    for base in [0, 0xfc, 0x100, 0xffc] {
        for lane in 0..4 {
            let offset = base + lane;
            for len in [0, 3, 5, usize::MAX] {
                assert!(matches!(
                    PciConfigByteEnable::from_offset_len(offset, len),
                    Err(IoError::InvalidAccessSize)
                ));
            }
            for len in [2, 4] {
                if (len == 2 && lane % 2 != 0) || (len == 4 && lane != 0) {
                    assert!(matches!(
                        PciConfigByteEnable::from_offset_len(offset, len),
                        Err(IoError::UnalignedAccess)
                    ));
                }
            }
        }
    }
}

// Test: Merge all valid PCI lane selections into an existing DWORD.
// Expected: Enabled lanes change and disabled lanes keep original bytes.
#[test]
fn pci_byte_enables_merge_only_selected_lanes() {
    assert!(PciConfigByteEnable::new(0).is_none());
    assert!(PciConfigByteEnable::new(16).is_none());
    for bits in 1..16 {
        let lanes = PciConfigByteEnable::new(bits).unwrap();
        let initial = [0x11, 0x22, 0x33, 0x44];
        let incoming = [0x55, 0x66, 0x77, 0x88];
        let mut expected = initial;
        let mut extracted = [0; 4];
        for (i, byte) in expected.iter_mut().enumerate() {
            if bits & (1 << i) != 0 {
                *byte = incoming[i];
                extracted[i] = incoming[i];
            }
        }
        let init = u32::from_le_bytes(initial);
        let inc = u32::from_le_bytes(incoming);
        assert_eq!(lanes.merge(init, inc), u32::from_le_bytes(expected));
        assert_eq!(lanes.extract(inc), u32::from_le_bytes(extracted));
        assert_eq!(lanes.is_full(), bits == 15);
        assert_eq!(lanes.restrict(PciConfigByteEnable::FULL), Some(lanes));
        assert!(lanes.exclude(PciConfigByteEnable::FULL).is_none());
    }
}

// Test: Convert PCI intercept buffers to byte-enabled DWORD writes.
// Expected: Legal accesses map bytes to exact lanes and merge cleanly.
#[test]
fn pci_write_buffers_preserve_lane_positions() {
    for &(lanes, bytes, expected) in WRITE_LANE_CASES {
        let value = ByteEnabledDwordWrite::from_intercept_buffer(lanes, bytes);
        assert_eq!(value.as_valid_byte_slice(), bytes);
        assert_eq!(value.byte_enable(), lanes);
        assert_eq!(value.valid_mask(), lanes.mask());
        assert_eq!(value.is_full(), lanes.is_full());
        assert_eq!(value.extract(), expected);
        assert_eq!(value.extract_low(), expected as u16);
        assert_eq!(value.extract_high(), (expected >> 16) as u16);
        let mut current = 0xaabbccdd;
        value.merge_into(&mut current);
        let mut merged = [0xdd, 0xcc, 0xbb, 0xaa];
        let (off, len) = lanes.to_byte_offset_len();
        merged[usize::from(off)..usize::from(off) + len].copy_from_slice(bytes);
        assert_eq!(current.to_le_bytes(), merged);
        assert_eq!(value.merge_low(0xccdd), current as u16);
        assert_eq!(value.merge_high(0xaabb), (current >> 16) as u16);
    }
    let full = ByteEnabledDwordWrite::with_all_bytes_enabled(0x12345678);
    assert_eq!(full.merge(0), 0x12345678);
}

// Test: Set PCI read results through each supported byte-source method.
// Expected: Only the selected byte lanes are written into the caller's DWORD.
#[test]
fn pci_reads_preserve_disabled_lanes() {
    let mut value = 0xaabbccdd;
    {
        let mut read = ByteEnabledDwordRead::new(&mut value, PciConfigByteEnable::HIGH_WORD);
        assert_eq!(read.byte_enable(), PciConfigByteEnable::HIGH_WORD);
        assert_eq!(read.valid_mask(), 0xffff0000);
        read.set_low_high(0x1122, 0x3344);
        assert_eq!(read.extract(), 0x33440000);
        assert_eq!(read.reborrow().into_valid_byte_slice(), &[0x44, 0x33]);
        assert_eq!(
            (
                read.reborrow().extract_high(),
                read.reborrow().extract_low()
            ),
            (0x3344, 0)
        );
        read.set_bytes(1, 2, 3, 4);
        assert_eq!(read.extract(), 0x04030000);
        read.reborrow()
            .into_valid_byte_slice()
            .copy_from_slice(&[0x66, 0x77]);
        let mut buffer = [0; 2];
        read.fill_intercept_buffer(&mut buffer);
        assert_eq!(buffer, [0x66, 0x77]);
    }
    assert_eq!(value, 0x7766ccdd);
}

// Test: Restrict and exclude lanes from an existing PCI read.
// Expected: Nested reads cannot modify lanes excluded by their parent.
#[test]
fn nested_pci_reads_respect_lane_intersections() {
    let mut value = 0;
    let mut read = ByteEnabledDwordRead::with_all_bytes_enabled(&mut value);
    read.restrict(PciConfigByteEnable::LOW_WORD)
        .unwrap()
        .set(0x11223344);
    read.exclude(PciConfigByteEnable::LOW_WORD)
        .unwrap()
        .set(0x55667788);
    let mut low = read.restrict(PciConfigByteEnable::LOW_WORD).unwrap();
    assert!(low.restrict(PciConfigByteEnable::HIGH_WORD).is_none());
    assert!(low.exclude(PciConfigByteEnable::FULL).is_none());
    assert_eq!(value, 0x55663344);
}

// Test: Route type-0 function-zero accesses and accesses to absent functions.
// Expected: Only endpoint accesses hit callbacks; absent reads return !0.
#[test]
fn pci_default_routing_dispatches_only_the_endpoint() {
    let mut endpoint = Endpoint::default();
    for (kind, devfn, expected) in [
        (PciConfigAccessType::Type0, 0, 0x1234000c),
        (PciConfigAccessType::Type0, 1, u32::MAX),
        (PciConfigAccessType::Type1, 0, u32::MAX),
    ] {
        let addr = PciConfigAddress::new(2, devfn, 3).unwrap();
        let mut val = 0;
        let rd = ByteEnabledDwordRead::with_all_bytes_enabled(&mut val);
        endpoint.pci_cfg_read_with_routing(kind, addr, rd).unwrap();
        assert_eq!(val, expected);
        let wr = ByteEnabledDwordWrite::with_all_bytes_enabled(42);
        endpoint.pci_cfg_write_with_routing(kind, addr, wr).unwrap();
    }
    assert_eq!(
        (endpoint.reads.as_slice(), endpoint.writes.as_slice()),
        (&[(12, 15)][..], &[(12, 15, 42)][..])
    );
    assert!(endpoint.suggested_bdf().is_none());
    assert!(PciConfigAddress::new(0, 0, 1024).is_none());
}

// Test: Host a device without optional bus or interrupt capabilities.
// Expected: Capability discovery advertises no unsupported interfaces.
#[test]
fn minimal_device_does_not_advertise_optional_interfaces() {
    let mut device = Endpoint::default();
    assert!(device.supports_pio().is_none());
    assert!(device.supports_mmio().is_none());
    assert!(device.supports_pci().is_none());
    assert!(device.supports_poll_device().is_none());
    assert!(device.supports_line_interrupt_target().is_none());
    assert!(device.supports_handle_eoi().is_none());
    assert!(device.supports_acknowledge_pic_interrupt().is_none());
    assert!(device.supports_tdisp_host().is_none());
    assert!(device.supports_tdisp_relay().is_none());
}

// Test: Use externally managed MMIO regions through map and unmap requests.
// Expected: The no-op registration never creates a local address mapping.
#[test]
fn externally_managed_mmio_never_creates_a_mapping() {
    let mut registration = crate::mmio::ExternallyManagedMmioIntercepts;
    let mut region = registration.new_io_region("test", 16);
    region.map(0x1000);
    assert_eq!(region.addr(), None);
    assert_eq!(region.offset_of(0x1000), None);
    region.unmap();
    assert_eq!(region.addr(), None);
}

// Test: Use externally managed port regions through map and unmap requests.
// Expected: The no-op registration never creates a local port mapping.
#[test]
fn externally_managed_pio_never_creates_a_mapping() {
    let mut registration = crate::pio::ExternallyManagedPortIoIntercepts;
    let mut region = registration.new_io_region("test", 16);
    region.map(0x100);
    assert_eq!(region.addr(), None);
    assert_eq!(region.offset_of(0x100), None);
    region.unmap();
    assert_eq!(region.addr(), None);
}

// Test: Query static regions for a device declaring no fixed bus mappings.
// Expected: Both buses return empty static region slices.
#[test]
fn devices_without_static_regions_require_explicit_registration() {
    let mut endpoint = Endpoint::default();
    assert!(MmioIntercept::get_static_regions(&mut endpoint).is_empty());
    assert!(PortIoIntercept::get_static_regions(&mut endpoint).is_empty());
}

// Test: Convert immediate IO completion and error results to std::Result.
// Expected: Success and the exact device error are forwarded synchronously.
#[test]
fn immediate_io_results_preserve_errors() {
    assert!(IoResult::Ok.now_or_never().is_ok());
    assert!(matches!(
        IoResult::Err(IoError::InvalidAccessSize).now_or_never(),
        Err(IoError::InvalidAccessSize)
    ));
}

// Test: Force an error result through the success-only IO assertion.
// Expected: The assertion panics on the failed IO result.
#[test]
#[should_panic(expected = "unexpected IO result")]
fn io_unwrap_rejects_errors() {
    IoResult::Err(IoError::InvalidRegister).unwrap();
}

// Test: Force a deferred result through the synchronous IO conversion.
// Expected: Conversion panics on an incomplete deferred request.
#[test]
#[should_panic(expected = "unexpected IO result")]
fn immediate_io_conversion_rejects_deferred_requests() {
    let (_complete, token) = defer_write();
    let _ = IoResult::Defer(token).now_or_never();
}

// Test: Probe absent PCI functions with byte, word, and DWORD accesses.
// Expected: Selected read bytes return 0xff while other bytes stay intact,
//       and no read or write reaches endpoint callbacks.
#[test]
fn absent_pci_routes_preserve_subword_access_boundaries() {
    let mut endpoint = Endpoint::default();
    for (kind, devfn) in [
        (PciConfigAccessType::Type0, 1),
        (PciConfigAccessType::Type0, u8::MAX),
        (PciConfigAccessType::Type1, 0),
    ] {
        let addr = PciConfigAddress::new(0, devfn, 0).unwrap();
        for &(off, len, _) in LEGAL_SUBWORD_LANES {
            let lanes = PciConfigByteEnable::from_offset_len(off, len).unwrap();
            let initial = [0x12, 0x34, 0x56, 0x78];
            let mut val = u32::from_le_bytes(initial);
            let rd = ByteEnabledDwordRead::new(&mut val, lanes);
            endpoint.pci_cfg_read_with_routing(kind, addr, rd).unwrap();
            let mut expected = initial;
            expected[usize::from(off)..usize::from(off) + len].fill(0xff);
            assert_eq!(val.to_le_bytes(), expected);
            let wr = ByteEnabledDwordWrite::from_intercept_buffer(lanes, &[0x5a; 4][..len]);
            endpoint.pci_cfg_write_with_routing(kind, addr, wr).unwrap();
        }
    }
    assert!(endpoint.writes.is_empty() && endpoint.reads.is_empty());
}

// Test: Split a PCI read between two providers across all 15x15 lane masks.
// Expected: Restriction and exclusion partition parent bytes and never touch
//       disabled parent lanes.
#[test]
fn nested_pci_reads_partition_overlapping_lane_selections() {
    for p in 1..16 {
        for c in 1..16 {
            let (parent, child) = (
                PciConfigByteEnable::new(p).unwrap(),
                PciConfigByteEnable::new(c).unwrap(),
            );
            let mut val = u32::from_le_bytes([0x11, 0x22, 0x33, 0x44]);
            let mut rd = ByteEnabledDwordRead::new(&mut val, parent);
            match rd.restrict(child) {
                Some(mut sel) => sel.set(u32::from_le_bytes([0x55, 0x66, 0x77, 0x88])),
                None => assert_eq!(p & c, 0),
            }
            match rd.exclude(child) {
                Some(mut rem) => rem.set(u32::from_le_bytes([0x99, 0xaa, 0xbb, 0xcc])),
                None => assert_eq!(p & !c, 0),
            }
            let expected: [u8; 4] =
                std::array::from_fn(|i| match (p & (1 << i) != 0, c & (1 << i) != 0) {
                    (false, _) => [0x11, 0x22, 0x33, 0x44][i],
                    (true, true) => [0x55, 0x66, 0x77, 0x88][i],
                    (true, false) => [0x99, 0xaa, 0xbb, 0xcc][i],
                });
            assert_eq!(val.to_le_bytes(), expected);
        }
    }
}

// Test: Route legal subword accesses across conventional and extended PCI
//       offsets on multiple buses.
// Expected: Callbacks receive aligned offsets and byte enables with exact lane
//       data and disabled bytes preserved.
#[test]
fn pci_endpoint_routes_preserve_subword_data_and_extended_offsets() {
    let mut endpoint = Endpoint::default();
    for bus in [0, 0xff] {
        for dword in [0, 0x3f, 0x40, 0x3ff] {
            let address = PciConfigAddress::new(bus, 0, dword).unwrap();
            let offset = dword * 4;
            for &(lane, len, bits) in LEGAL_SUBWORD_LANES {
                assert_endpoint_subword_rw(&mut endpoint, address, offset, lane, len, bits);
            }
        }
    }
    assert_eq!((endpoint.reads.len(), endpoint.writes.len()), (56, 56));
}

// Test: Complete a read from temporary storage, overwrite/drop that buffer,
//       and cancel separate read and write tokens before completion.
// Expected: Read data is copied by value, and dropped callers do not break
//       either successful or error device completion.
#[test]
fn deferred_completion_owns_read_data_and_tolerates_cancelled_callers() {
    let (complete, mut token) = defer_read();
    let mut source = vec![0x12, 0x34, 0x56];
    complete.complete(&source);
    source.fill(0xff);
    drop(source);
    let mut bytes = [0; 3];
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        token.poll_read(&mut cx, &mut bytes),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(bytes, [0x12, 0x34, 0x56]);
    let (c, token) = defer_read();
    drop(token);
    c.complete(&[1]);
    let (c, token) = defer_read();
    drop(token);
    c.complete_error(IoError::InvalidAccessSize);
    let (c, token) = defer_write();
    drop(token);
    c.complete();
    let (c, token) = defer_write();
    drop(token);
    c.complete_error(IoError::InvalidRegister);
}

// Test: Await deferred read futures when the device errors or drops sender.
// Expected: Future wakes, returns the exact error, and leaves buffer intact.
#[test]
fn deferred_read_future_wakes_on_errors_and_sender_loss() {
    for lost_sender in [false, true] {
        let wake = Arc::new(WakeCounter::default());
        let waker = Waker::from(wake.clone());
        let mut cx = Context::from_waker(&waker);
        let (complete, token) = defer_read();
        let mut bytes = [0x55; 2];
        {
            let mut fut = pin!(token.read_future(&mut bytes));
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            if lost_sender {
                drop(complete);
            } else {
                complete.complete_error(IoError::InvalidAccessSize);
            }
            assert!(wake.0.load(Ordering::SeqCst) > 0);
            assert!(matches!(
                (lost_sender, fut.as_mut().poll(&mut cx)),
                (true, Poll::Ready(Err(IoError::NoResponse)))
                    | (false, Poll::Ready(Err(IoError::InvalidAccessSize)))
            ));
        }
        assert_eq!(bytes, [0x55; 2]);
    }
}

// Test: Await deferred write futures when the device errors or drops sender.
// Expected: Future wakes and returns NoResponse or the device error.
#[test]
fn deferred_write_future_wakes_on_errors_and_sender_loss() {
    for lost_sender in [false, true] {
        let wake = Arc::new(WakeCounter::default());
        let waker = Waker::from(wake.clone());
        let mut cx = Context::from_waker(&waker);
        let (complete, token) = defer_write();
        let mut fut = pin!(token.write_future());
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        if lost_sender {
            drop(complete);
        } else {
            complete.complete_error(IoError::UnalignedAccess);
        }
        assert!(wake.0.load(Ordering::SeqCst) > 0);
        assert!(matches!(
            (lost_sender, fut.as_mut().poll(&mut cx)),
            (true, Poll::Ready(Err(IoError::NoResponse)))
                | (false, Poll::Ready(Err(IoError::UnalignedAccess)))
        ));
    }
}

// Test: Route endpoint PCI accesses that return each IoError variant.
// Expected: Every error propagates unchanged and read storage stays intact.
#[test]
fn pci_endpoint_routes_forward_all_io_errors() {
    let mut val = 0x12345678;
    let errors = [
        IoError::InvalidRegister,
        IoError::InvalidAccessSize,
        IoError::UnalignedAccess,
        IoError::NoResponse,
    ];
    for (idx, err) in errors.into_iter().enumerate() {
        let (rd, wr) = ResultEndpoint::route_rw(IoResult::Err(err), IoResult::Err(err), &mut val);
        for res in [rd, wr] {
            assert!(matches!(
                (idx, res),
                (0, IoResult::Err(IoError::InvalidRegister))
                    | (1, IoResult::Err(IoError::InvalidAccessSize))
                    | (2, IoResult::Err(IoError::UnalignedAccess))
                    | (3, IoResult::Err(IoError::NoResponse))
            ));
        }
        assert_eq!(val, 0x12345678);
    }
}

// Test: Route endpoint PCI accesses that return deferred read/write tokens.
// Expected: Tokens stay pending until the device completes them with exact
//       read data or write error.
#[test]
fn pci_endpoint_routes_forward_deferred_tokens() {
    let (mut val, mut bytes) = (0x12345678, [0x55; 4]);
    let (rc, rt) = defer_read();
    let (wc, wt) = defer_write();
    let (rd, wr) = ResultEndpoint::route_rw(IoResult::Defer(rt), IoResult::Defer(wt), &mut val);
    let (IoResult::Defer(mut read), IoResult::Defer(mut write)) = (rd, wr) else {
        panic!("endpoint accesses must remain deferred");
    };
    let mut cx = Context::from_waker(Waker::noop());
    assert!(read.poll_read(&mut cx, &mut bytes).is_pending() && bytes == [0x55; 4]);
    assert!(write.poll_write(&mut cx).is_pending());
    rc.complete(&[0x12, 0x34, 0x56, 0x78]);
    wc.complete_error(IoError::UnalignedAccess);
    assert!(matches!(
        read.poll_read(&mut cx, &mut bytes),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(bytes, [0x12, 0x34, 0x56, 0x78]);
    assert!(matches!(
        write.poll_write(&mut cx),
        Poll::Ready(Err(IoError::UnalignedAccess))
    ));
}
