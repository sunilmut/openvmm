// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use chipset_device::ChipsetDevice;
use chipset_device::io::IoResult;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::task::Wake;
use std::task::Waker;
use test_with_tracing::test;

const MSIX_CAP_OFFSET: usize = 0x40;
const MSIX_CAP_ID: u32 = 0x11;
const BAR0_LEN: usize = 4096;
const MSIX_TABLE_BASE: u64 = 0x1_0000_0000;
const MSIX_ENTRY_STRIDE: u64 = 16;
const MSIX_INIT_ENTRIES: u64 = 64;
const REG32_READ_OFFSET: usize = 0x80;
const REG64_READ_OFFSET: usize = 0xff8;
const REG32_WRITE_OFFSET: usize = 0x20;
const REG64_WRITE_OFFSET: usize = 0x38;
const SEEDED_U32: u32 = 0xdf9b_5713;
const SEEDED_U64: u64 = 0xefcd_ab89_6745_2301;
const WRITTEN_U32: u32 = 0x4433_2211;
const WRITTEN_U64: u64 = 0x9182_7364_5546_3728;
const FANOUT_VECTOR_COUNTS: [u32; 3] = [1, 64, 2048];

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct Calls {
    pci_writes: Vec<(u16, u32)>,
    reads: Vec<(u64, usize)>,
    writes: Vec<(u64, Vec<u8>)>,
}

struct Device {
    config: [u32; 64],
    memory: BTreeMap<u64, u8>,
    calls: Arc<Mutex<Calls>>,
}

impl InspectMut for Device {
    fn inspect_mut(&mut self, _request: inspect::Request<'_>) {}
}

impl ChipsetDevice for Device {}

impl PciConfigSpace for Device {
    fn pci_cfg_read(&mut self, address: u16, mut output: ByteEnabledDwordRead<'_>) -> IoResult {
        let value = self.config[address as usize / 4];
        output.set(if (0x10..=0x24).contains(&address) && value == u32::MAX {
            if address == 0x10 { 0xffff_f000 } else { 0 }
        } else {
            value
        });
        IoResult::Ok
    }

    fn pci_cfg_write(&mut self, address: u16, value: ByteEnabledDwordWrite) -> IoResult {
        self.calls
            .lock()
            .pci_writes
            .push((address, value.extract()));
        value.merge_into(&mut self.config[address as usize / 4]);
        IoResult::Ok
    }
}

impl MmioIntercept for Device {
    fn mmio_read(&mut self, address: u64, output: &mut [u8]) -> IoResult {
        self.calls.lock().reads.push((address, output.len()));
        for (offset, byte) in output.iter_mut().enumerate() {
            *byte = self
                .memory
                .get(&(address + offset as u64))
                .copied()
                .unwrap_or(0);
        }
        IoResult::Ok
    }

    fn mmio_write(&mut self, address: u64, input: &[u8]) -> IoResult {
        self.calls.lock().writes.push((address, input.to_vec()));
        for (offset, byte) in input.iter().copied().enumerate() {
            self.memory.insert(address + offset as u64, byte);
        }
        IoResult::Ok
    }
}

fn seeded_register_memory() -> BTreeMap<u64, u8> {
    let mut mem = BTreeMap::new();
    for (i, b) in SEEDED_U32.to_le_bytes().into_iter().enumerate() {
        mem.insert(REG32_READ_OFFSET as u64 + i as u64, b);
    }
    for (i, b) in SEEDED_U64.to_le_bytes().into_iter().enumerate() {
        mem.insert(REG64_READ_OFFSET as u64 + i as u64, b);
    }
    mem
}

fn make_emulated_device(
    vectors: u32,
    pages: u64,
    memory_seed: BTreeMap<u64, u8>,
) -> (
    EmulatedDevice<Device, PagePoolAllocator>,
    DeviceTestMemory,
    Arc<Mutex<Calls>>,
    pci_core::msi::MsiTarget,
) {
    let calls = Arc::new(Mutex::new(Calls::default()));
    let mut config = [0; 64];
    config[MSIX_CAP_OFFSET / 4] = ((vectors - 1) << 16) | MSIX_CAP_ID;
    let mem = DeviceTestMemory::new(pages, false, "device-wrapper");
    let msi = MsiConnection::new();
    let target = msi.target();
    let wrapper = EmulatedDevice::new(
        Device {
            config,
            memory: memory_seed,
            calls: calls.clone(),
        },
        msi,
        mem.dma_client(),
    );
    (wrapper, mem, calls, target)
}

// Test: Construct EmulatedDevice with a 4-vector MSI-X capability and inspect
//       the recorded PCI config and MSI-X table initialization writes.
// Expected: Device reports id "emulated" and 4 vectors, enables MMIO/MSI-X,
//       and initializes all 64 MSI-X table entries with exact wire bytes.
#[test]
fn emulated_device_initializes_pci_and_msix_table_writes() {
    let (wrapper, _mem, calls, _target) = make_emulated_device(4, 8, BTreeMap::new());
    assert_eq!(wrapper.id(), "emulated");
    assert_eq!(wrapper.max_interrupt_count(), 4);

    let calls = calls.lock();
    for expected in [(0x20, 0), (0x24, 1), (4, 2), (0x40, 0x8000_0000)] {
        assert!(calls.pci_writes.contains(&expected));
    }
    assert_eq!(calls.writes.len(), (MSIX_INIT_ENTRIES * 2) as usize);
    for index in 0..MSIX_INIT_ENTRIES {
        let base = MSIX_TABLE_BASE + index * MSIX_ENTRY_STRIDE;
        assert_eq!(
            calls.writes[index as usize * 2],
            (base, index.to_ne_bytes().to_vec())
        );
        assert_eq!(
            calls.writes[index as usize * 2 + 1],
            (base + 12, 0u32.to_ne_bytes().to_vec())
        );
    }
}

// Test: Attempt to map unsupported BAR indices on an EmulatedDevice.
// Expected: Each unsupported BAR returns a descriptive "invalid bar" error.
#[test]
fn emulated_device_rejects_unsupported_bars() {
    let (mut wrapper, _mem, _calls, _target) = make_emulated_device(4, 8, BTreeMap::new());
    for unsupported in [1, 5, u8::MAX] {
        assert_eq!(
            wrapper.map_bar(unsupported).err().unwrap().to_string(),
            format!("invalid bar {unsupported}")
        );
    }
}

// Test: Map BAR0 on an EmulatedDevice and its clone, then read/write 32-bit
//       and 64-bit registers across both mappings.
// Expected: BAR0 is 4 KiB and reads/writes match exact byte order and record
//       expected MMIO access sizes through shared clones.
#[test]
fn emulated_device_bar_mapping_shares_registers_across_clones() {
    let (mut wrapper, _mem, calls, _target) = make_emulated_device(4, 8, seeded_register_memory());
    let mapping = wrapper.map_bar(0).unwrap();
    assert_eq!(mapping.len(), BAR0_LEN);
    let cloned = wrapper.clone().map_bar(0).unwrap();
    assert_eq!(mapping.read_u32(REG32_READ_OFFSET), SEEDED_U32);
    assert_eq!(cloned.read_u64(REG64_READ_OFFSET), SEEDED_U64);
    mapping.write_u32(REG32_WRITE_OFFSET, WRITTEN_U32);
    assert_eq!(cloned.read_u32(REG32_WRITE_OFFSET), WRITTEN_U32);
    cloned.write_u64(REG64_WRITE_OFFSET, WRITTEN_U64);
    assert_eq!(mapping.read_u64(REG64_WRITE_OFFSET), WRITTEN_U64);
    let calls = calls.lock();
    let app_writes = &calls.writes[(MSIX_INIT_ENTRIES * 2) as usize..];
    assert_eq!(
        app_writes,
        &[
            (REG32_WRITE_OFFSET as u64, WRITTEN_U32.to_ne_bytes().into()),
            (REG64_WRITE_OFFSET as u64, WRITTEN_U64.to_ne_bytes().into()),
        ]
    );
    assert_eq!(
        calls.reads,
        [
            (REG32_READ_OFFSET as u64, 4),
            (REG64_READ_OFFSET as u64, 8),
            (REG32_WRITE_OFFSET as u64, 4),
            (REG64_WRITE_OFFSET as u64, 8),
        ]
    );
}

// Test: Map valid/invalid MSI-X interrupts and allocate DMA from default and
//       persistent pools across cloned EmulatedDevice handles.
// Expected: Only addressed valid vectors signal once, invalid vectors fail,
//       and separate DMA allocations receive distinct PFNs.
#[test]
fn emulated_device_routes_interrupts_and_allocates_dma_pools() {
    let (mut wrapper, _mem, _calls, target) = make_emulated_device(4, 8, BTreeMap::new());
    let mut clone = wrapper.clone();
    let mut first = wrapper.map_interrupt(0, 0).unwrap();
    let mut fourth = clone.map_interrupt(3, 15).unwrap();
    assert_eq!(
        wrapper.map_interrupt(4, 0).err().unwrap().to_string(),
        "invalid msix index 4"
    );
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(first.poll(&mut cx), Poll::Pending);
    target.signal_msi(3, 0);
    assert_eq!(first.poll(&mut cx), Poll::Pending);
    assert_eq!(fourth.poll(&mut cx), Poll::Ready(()));
    assert_eq!(fourth.poll(&mut cx), Poll::Pending);
    target.signal_msi(4, 0);
    assert_eq!(first.poll(&mut cx), Poll::Pending);
    target.signal_msi(0, 0);
    assert_eq!(first.poll(&mut cx), Poll::Ready(()));

    let alloc_a = wrapper.dma_client().allocate_dma_buffer(BAR0_LEN).unwrap();
    assert_eq!(alloc_a.len(), BAR0_LEN);
    let alloc_b = clone
        .dma_client_for(user_driver::DmaPool::Persistent)
        .unwrap()
        .allocate_dma_buffer(BAR0_LEN)
        .unwrap();
    assert_ne!(alloc_a.pfns(), alloc_b.pfns());
}

// Test: Map the highest MSI-X vector twice through device clones across
//       capability boundaries and signal invalid then valid addresses.
// Expected: Out-of-range MSI addresses cause zero wakeups; signaling the valid
//       vector wakes every live subscriber exactly once.
#[test]
fn msi_connection_fans_out_and_ignores_out_of_range_addresses() {
    for vectors in FANOUT_VECTOR_COUNTS {
        let (mut device, _mem, _calls, target) = make_emulated_device(vectors, 2, BTreeMap::new());
        assert_eq!(device.max_interrupt_count(), vectors);
        let last = vectors - 1;
        let mut first = device.map_interrupt(last, 0).unwrap();
        let mut clone = device.clone();
        let mut second = clone.map_interrupt(last, u32::MAX).unwrap();
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        assert_eq!(first.poll(&mut cx), Poll::Pending);
        assert_eq!(second.poll(&mut cx), Poll::Pending);
        for invalid in [vectors as u64, u64::MAX] {
            target.signal_msi(invalid, 0xfeed);
            assert_eq!(first.poll(&mut cx), Poll::Pending);
            assert_eq!(second.poll(&mut cx), Poll::Pending);
        }
        assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
        target.signal_msi(last.into(), 0x1234);
        assert_eq!(wakes.0.load(Ordering::SeqCst), 2);
        assert_eq!(first.poll(&mut cx), Poll::Ready(()));
        assert_eq!(second.poll(&mut cx), Poll::Ready(()));
    }
}

// Test: Signal a shared MSI-X vector, drop one subscriber and the original
//       device handle, then remap the same vector while another is pending.
// Expected: Pending delivery survives remapping and owner drop, later signals
//       wake both active subscribers, and out-of-range mapping still fails.
#[test]
fn msi_connection_survives_remap_and_original_device_drop() {
    for vectors in FANOUT_VECTOR_COUNTS {
        let (mut device, _mem, _calls, target) = make_emulated_device(vectors, 2, BTreeMap::new());
        let last = vectors - 1;
        let mut first = device.map_interrupt(last, 0).unwrap();
        let mut clone = device.clone();
        let mut second = clone.map_interrupt(last, u32::MAX).unwrap();
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        assert_eq!(first.poll(&mut cx), Poll::Pending);
        assert_eq!(second.poll(&mut cx), Poll::Pending);
        target.signal_msi(last.into(), 0x1234);
        assert_eq!(first.poll(&mut cx), Poll::Ready(()));
        drop((first, device));

        let mut remapped = clone.map_interrupt(last, 1).unwrap();
        assert_eq!(remapped.poll(&mut cx), Poll::Pending);
        assert_eq!(second.poll(&mut cx), Poll::Ready(()));
        assert_eq!(second.poll(&mut cx), Poll::Pending);
        target.signal_msi(last.into(), 0);
        assert_eq!(wakes.0.load(Ordering::SeqCst), 4);
        assert_eq!(second.poll(&mut cx), Poll::Ready(()));
        assert_eq!(remapped.poll(&mut cx), Poll::Ready(()));
        assert_eq!(
            clone.map_interrupt(vectors, 0).err().unwrap().to_string(),
            format!("invalid msix index {vectors}")
        );
    }
}
