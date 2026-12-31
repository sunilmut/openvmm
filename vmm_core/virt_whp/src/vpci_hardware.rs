// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Host hardware backing for VPCI devices whose configuration space is
//! emulated in user mode, such as FlexIOV devices in hardware mode.

use crate::WhpPartitionInner;
use crate::device::Device;
use anyhow::Context as _;
use hvdef::Vtl;
use parking_lot::Mutex;
use pci_resources::VpciHardwareAllocation;
use pci_resources::VpciHardwareBacking;
use pci_resources::VpciHardwareDevice;
use pci_resources::VpciHardwareInfo;
use std::sync::Arc;
use windows_sys::Win32::System::Power;

const PAGE_SIZE: u64 = 4096;

/// Hardware backing for the VPCI device with a given device ID.
///
/// Once hardware is attached, its hypervisor device, available through
/// [`Self::device`], must be used as the VPCI bus's interrupt target so that
/// device interrupts are remapped by the hypervisor.
pub struct VpciHardwareSlot(Arc<SlotInner>);

struct SlotInner {
    partition: Arc<WhpPartitionInner>,
    vtl: Vtl,
    device_id: u64,
    device: Mutex<Option<Arc<Device>>>,
}

impl VpciHardwareSlot {
    pub(crate) fn new(partition: Arc<WhpPartitionInner>, vtl: Vtl, device_id: u64) -> Self {
        Self(Arc::new(SlotInner {
            partition,
            vtl,
            device_id,
            device: Mutex::new(None),
        }))
    }

    /// Returns the hypervisor device, if hardware is attached.
    pub fn device(&self) -> Option<Arc<Device>> {
        self.0.device.lock().clone()
    }
}

impl VpciHardwareBacking for VpciHardwareSlot {
    fn allocate(
        &self,
        provider: guid::Guid,
        config: &[u8],
    ) -> anyhow::Result<Box<dyn VpciHardwareAllocation>> {
        anyhow::ensure!(
            self.0.device.lock().is_none(),
            "hardware is already attached"
        );
        let resource = whp::VpciResource::new(
            Some(&provider),
            whp::abi::WHV_ALLOCATE_VPCI_RESOURCE_FLAGS(0),
            &whp::VpciResourceDescriptor::Opaque(config),
        )
        .with_context(|| format!("failed to allocate hardware from provider {provider}"))?;
        let hw = resource
            .allocated_hardware()
            .context("failed to query allocated hardware")?;
        Ok(Box::new(Allocation {
            slot: self.0.clone(),
            resource,
            info: VpciHardwareInfo {
                physical_function_id: hw.physical_function_id,
                virtual_function_id: hw.virtual_function_id,
                virtual_function_index: hw.virtual_function_index,
                physical_function_path: hw.physical_function_path,
            },
        }))
    }
}

struct Allocation {
    slot: Arc<SlotInner>,
    resource: whp::VpciResource,
    info: VpciHardwareInfo,
}

impl VpciHardwareAllocation for Allocation {
    fn info(&self) -> &VpciHardwareInfo {
        &self.info
    }

    fn create_device(
        self: Box<Self>,
        probed_bars: &[u32; 6],
    ) -> anyhow::Result<Box<dyn VpciHardwareDevice>> {
        let Self {
            slot,
            resource,
            info: _,
        } = *self;
        let mut current = slot.device.lock();
        anyhow::ensure!(current.is_none(), "hardware is already attached");
        let device = Arc::new(
            Device::new_emulator(
                slot.partition.clone(),
                slot.vtl,
                slot.device_id,
                &resource,
                *probed_bars,
            )
            .context("failed to create hardware-backed device")?,
        );
        *current = Some(device.clone());
        drop(current);
        Ok(Box::new(HardwareDevice {
            slot,
            device,
            powered_on: false,
            ranges: Vec::new(),
            mmio_mapped: false,
            _resource: resource,
        }))
    }
}

/// A BAR range that the hardware provider allows to be accessed directly.
struct DirectRange {
    bar: u8,
    offset: u64,
    len: u64,
    va: *mut u8,
    readable: bool,
    writable: bool,
    /// The guest physical address at which the range is mapped, if it is.
    gpa: Option<u64>,
}

// SAFETY: the VA is a mapping owned by the device, valid on any thread until
// the device's MMIO is unmapped.
unsafe impl Send for DirectRange {}

impl DirectRange {
    fn find(&self, bar: u8, offset: u64, len: usize) -> bool {
        self.bar == bar
            && offset >= self.offset
            && offset
                .checked_add(len as u64)
                .is_some_and(|end| end <= self.offset + self.len)
    }
}

/// Copies between `data` and the device range at `ptr` using a single access
/// of the requested width if possible, as device registers require.
///
/// # Safety
/// `ptr` must be valid for volatile accesses of `len` bytes.
unsafe fn read_device(ptr: *const u8, data: &mut [u8]) {
    // SAFETY: guaranteed by caller. The aligned cases use a single access of
    // the requested width.
    unsafe {
        match data.len() {
            1 => data[0] = ptr.read_volatile(),
            2 if ptr.cast::<u16>().is_aligned() => {
                data.copy_from_slice(&ptr.cast::<u16>().read_volatile().to_ne_bytes())
            }
            4 if ptr.cast::<u32>().is_aligned() => {
                data.copy_from_slice(&ptr.cast::<u32>().read_volatile().to_ne_bytes())
            }
            8 if ptr.cast::<u64>().is_aligned() => {
                data.copy_from_slice(&ptr.cast::<u64>().read_volatile().to_ne_bytes())
            }
            _ => {
                for (i, b) in data.iter_mut().enumerate() {
                    *b = ptr.add(i).read_volatile();
                }
            }
        }
    }
}

/// # Safety
/// `ptr` must be valid for volatile accesses of `len` bytes.
unsafe fn write_device(ptr: *mut u8, data: &[u8]) {
    // SAFETY: guaranteed by caller.
    unsafe {
        match data.len() {
            1 => ptr.write_volatile(data[0]),
            2 if ptr.cast::<u16>().is_aligned() => ptr
                .cast::<u16>()
                .write_volatile(u16::from_ne_bytes(data.try_into().unwrap())),
            4 if ptr.cast::<u32>().is_aligned() => ptr
                .cast::<u32>()
                .write_volatile(u32::from_ne_bytes(data.try_into().unwrap())),
            8 if ptr.cast::<u64>().is_aligned() => ptr
                .cast::<u64>()
                .write_volatile(u64::from_ne_bytes(data.try_into().unwrap())),
            _ => {
                for (i, &b) in data.iter().enumerate() {
                    ptr.add(i).write_volatile(b);
                }
            }
        }
    }
}

struct HardwareDevice {
    slot: Arc<SlotInner>,
    device: Arc<Device>,
    powered_on: bool,
    mmio_mapped: bool,
    ranges: Vec<DirectRange>,
    _resource: whp::VpciResource,
}

impl HardwareDevice {
    fn whp_device(&self) -> whp::Device<'_> {
        self.device.whp_device()
    }

    fn vtlp(&self) -> &crate::VtlPartition {
        self.slot.partition.vtlp(self.slot.vtl)
    }

    fn set_power_state(&mut self, on: bool) {
        let state = if on {
            Power::PowerDeviceD0
        } else {
            Power::PowerDeviceD3
        };
        match self.whp_device().set_power_state(state) {
            Ok(()) => self.powered_on = on,
            Err(err) => tracing::error!(
                on,
                error = &err as &dyn std::error::Error,
                "failed to set hardware power state"
            ),
        }
    }
}

impl VpciHardwareDevice for HardwareDevice {
    fn enable_mmio(&mut self, bars: &[(u8, u64)]) -> anyhow::Result<()> {
        self.disable_mmio();
        if !self.powered_on {
            self.set_power_state(true);
            anyhow::ensure!(self.powered_on, "failed to power on hardware");
        }
        let mappings = self
            .whp_device()
            .map_mmio()
            .context("failed to map hardware MMIO")?;
        self.mmio_mapped = true;
        for m in mappings {
            if m.VirtualAddress.is_null() {
                continue;
            }
            let Ok(bar) = u8::try_from(m.Location.0) else {
                continue;
            };
            let mut range = DirectRange {
                bar,
                offset: m.OffsetInBytes,
                len: m.SizeInBytes,
                va: m.VirtualAddress.cast(),
                readable: m.Flags.is_set(whp::abi::WHvVpciMmioRangeFlagReadAccess),
                writable: m.Flags.is_set(whp::abi::WHvVpciMmioRangeFlagWriteAccess),
                gpa: None,
            };
            // Map whole pages of readable ranges into the guest so that
            // accesses do not exit. Writes to read-only ranges still exit and
            // are emulated.
            if let Some(&(_, base)) = bars.iter().find(|&&(b, _)| b == bar) {
                let gpa = base.wrapping_add(range.offset);
                if range.readable
                    && gpa.is_multiple_of(PAGE_SIZE)
                    && range.len.is_multiple_of(PAGE_SIZE)
                    && range.len > 0
                {
                    // SAFETY: the VA is valid for `len` bytes until the MMIO is
                    // unmapped, which happens only after the GPA range is
                    // unmapped in `disable_mmio`.
                    let r = unsafe {
                        self.vtlp()
                            .map_device_range(range.va, range.len, gpa, range.writable)
                    };
                    match r {
                        Ok(()) => range.gpa = Some(gpa),
                        Err(err) => tracelimit::warn_ratelimited!(
                            bar,
                            gpa,
                            len = range.len,
                            error = err.as_ref() as &dyn std::error::Error,
                            "failed to map hardware BAR range, accesses will exit"
                        ),
                    }
                }
            }
            tracing::info!(
                bar,
                offset = range.offset,
                len = range.len,
                readable = range.readable,
                writable = range.writable,
                gpa = range.gpa,
                "hardware BAR range"
            );
            self.ranges.push(range);
        }
        Ok(())
    }

    fn disable_mmio(&mut self) {
        let mut unmap_failed = false;
        for range in self.ranges.drain(..) {
            if let Some(gpa) = range.gpa {
                if let Err(err) = self
                    .slot
                    .partition
                    .vtlp(self.slot.vtl)
                    .unmap_device_range(gpa, range.len)
                {
                    tracing::error!(
                        gpa,
                        len = range.len,
                        error = err.as_ref() as &dyn std::error::Error,
                        "failed to unmap hardware BAR range"
                    );
                    unmap_failed = true;
                }
            }
        }
        if std::mem::take(&mut self.mmio_mapped) {
            // If the guest may still map the VA, leak it rather than free it.
            if unmap_failed {
                return;
            }
            if let Err(err) = self.whp_device().unmap_mmio() {
                tracing::error!(
                    error = &err as &dyn std::error::Error,
                    "failed to unmap hardware MMIO"
                );
            }
        }
    }

    fn mmio_read(&mut self, bar: u8, offset: u64, data: &mut [u8]) -> bool {
        let Some(range) = self
            .ranges
            .iter()
            .find(|r| r.readable && r.find(bar, offset, data.len()))
        else {
            return false;
        };
        // SAFETY: the range is mapped and contains the access.
        unsafe { read_device(range.va.add((offset - range.offset) as usize), data) };
        true
    }

    fn mmio_write(&mut self, bar: u8, offset: u64, data: &[u8]) -> bool {
        let Some(range) = self
            .ranges
            .iter()
            .find(|r| r.writable && r.find(bar, offset, data.len()))
        else {
            return false;
        };
        // SAFETY: the range is mapped and contains the access.
        unsafe { write_device(range.va.add((offset - range.offset) as usize), data) };
        true
    }
}

impl Drop for HardwareDevice {
    fn drop(&mut self) {
        self.disable_mmio();
        if self.powered_on {
            self.set_power_state(false);
        }
        // The hypervisor device is deleted once the VPCI bus releases it too.
        let mut current = self.slot.device.lock();
        if current
            .as_ref()
            .is_some_and(|d| Arc::ptr_eq(d, &self.device))
        {
            *current = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::read_device;
    use super::write_device;
    use test_with_tracing::test;

    #[test]
    fn device_access_widths() {
        let mut backing = [0u64; 2];
        let base = backing.as_mut_ptr().cast::<u8>();
        // SAFETY: all accesses are within `backing`.
        unsafe {
            write_device(base, &0x1122_3344_5566_7788u64.to_ne_bytes());
            write_device(base.add(8), &[0xaa]);
            write_device(base.add(10), &0xbbccu16.to_ne_bytes());
            write_device(base.add(12), &0xddee_ff00u32.to_ne_bytes());
            // Unaligned and odd-sized accesses fall back to bytes.
            write_device(base.add(9), &[0x99]);

            let mut d8 = [0; 8];
            read_device(base, &mut d8);
            assert_eq!(u64::from_ne_bytes(d8), 0x1122_3344_5566_7788);
            let mut d4 = [0; 4];
            read_device(base.add(12), &mut d4);
            assert_eq!(u32::from_ne_bytes(d4), 0xddee_ff00);
            let mut d3 = [0; 3];
            read_device(base.add(8), &mut d3);
            assert_eq!(d3, [0xaa, 0x99, 0xbbccu16.to_ne_bytes()[0]]);
            let mut d2 = [0; 2];
            read_device(base.add(1), &mut d2);
            assert_eq!(d2, [0x77, 0x66]);
        }
    }
}
