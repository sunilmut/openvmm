// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Shared IOMMU infrastructure for DMA translation and interrupt remapping.
//!
//! This crate provides:
//!
//! - A generic [`TranslatingMemory`] implementation of
//!   [`GuestMemoryAccess`](guestmem::GuestMemoryAccess) that translates IOVAs
//!   to GPAs via an [`IommuTranslator`] before delegating to an inner
//!   [`GuestMemory`].
//!
//! - An [`InterruptRemapper`] trait and [`RetranslateInterruptsList`] for
//!   routing pre-registered interrupt routes (IOAPIC, IrqFd) through an
//!   IOMMU's interrupt remapping table, with invalidation support.
//!
//! Both the ARM SMMUv3 and AMD IOMMU implementations use this crate to avoid
//! duplicating the per-page-boundary splitting, lock-across-translate-and-access
//! pattern, and `GuestMemoryAccess` boilerplate.

// UNSAFETY: needed to implement `GuestMemoryAccess`.
#![expect(unsafe_code)]

use guestmem::GuestMemory;
use guestmem::GuestMemoryBackingError;
use parking_lot::Mutex;
use pci_core::bus_range::AssignedBusRange;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::Weak;
use std::sync::atomic::AtomicU8;

/// Trait for IOMMU translation backends.
///
/// Each IOMMU implementation (SMMU, AMD IOMMU, etc.) provides a type that
/// implements this trait. The [`translate`](IommuTranslator::translate) method
/// acquires whatever lock the IOMMU needs, translates the IOVA to a GPA,
/// calls the provided closure while the lock is held, and returns the result.
///
/// The closure-based API preserves the TOCTOU invariant: the GPA cannot go
/// stale between translation and use because the IOMMU's lock is held across
/// both operations.
///
/// The `rid` (requester ID / BDF) parameter identifies the device making the
/// DMA request. The translator maps it to the IOMMU-specific device identity
/// (stream ID for SMMU, DeviceID for AMD IOMMU) and uses it for page-table
/// lookup.
pub trait IommuTranslator: Send + Sync + 'static {
    /// The IOMMU-specific error type for translation faults.
    type Error: std::error::Error + Send + Sync + 'static;

    /// The exclusive upper bound of translatable IOVAs.
    ///
    /// This is typically `1 << va_bits` for the IOMMU's virtual address
    /// width. Used as the `max_address` for the `GuestMemoryAccess`
    /// implementation, which rejects out-of-range accesses before they
    /// reach the translator.
    fn max_iova(&self) -> u64;

    /// Translate an IOVA and execute `op` with the resulting GPA while the
    /// IOMMU's translation lock is held.
    ///
    /// - `rid`: requester ID (BDF) of the device making the DMA request
    /// - `iova`: the I/O virtual address to translate
    /// - `write`: whether this is a write access
    /// - `op`: closure called with the translated GPA; its return value is
    ///   forwarded to the caller
    ///
    /// On translation failure, the implementation should queue any
    /// IOMMU-specific fault events internally before returning `Err`.
    fn translate<R>(
        &self,
        rid: u16,
        iova: u64,
        write: bool,
        op: impl FnOnce(u64) -> R,
    ) -> Result<R, TranslationFault<Self::Error>>;
}

/// A translation fault returned by [`IommuTranslator::translate`].
///
/// The IOMMU-specific event/fault has already been queued by the translator;
/// this error carries enough information for the `GuestMemoryAccess` layer
/// to produce a [`GuestMemoryBackingError`].
#[derive(Debug, thiserror::Error)]
#[error("IOMMU translation fault at IOVA {iova:#x}")]
pub struct TranslationFault<E: std::error::Error + 'static> {
    /// The faulting IOVA.
    pub iova: u64,
    /// The IOMMU-specific error.
    #[source]
    pub error: E,
}

/// Error returned when a requester ID's bus falls outside the device's
/// assigned bus range, faulting the DMA access.
#[derive(Debug, thiserror::Error)]
#[error(
    "DMA requester ID {rid:#06x} bus outside assigned bus range {secondary:#04x}..={subordinate:#04x}"
)]
struct RidOutOfRange {
    rid: u32,
    secondary: u8,
    subordinate: u8,
}

/// A [`GuestMemoryAccess`](guestmem::GuestMemoryAccess) implementation that
/// translates IOVAs via an [`IommuTranslator`] before accessing guest memory.
///
/// Each PCI device behind an IOMMU gets its own `TranslatingMemory`. DMA
/// accesses are split at 4KB page boundaries (since each page may have a
/// different translation), and the IOMMU's lock is held across translation
/// and memory access for each chunk.
pub struct TranslatingMemory<T: IommuTranslator> {
    /// The IOMMU-specific translator.
    translator: T,
    /// The device's assigned bus range, used to derive the RID.
    bus_range: AssignedBusRange,
    /// Offset added to `(secondary_bus << 8)` to form the requester ID for
    /// each access. For a single-function device this is just its devfn; for
    /// SR-IOV VFs it may carry into the bus byte to address functions on
    /// higher buses within the assigned range.
    rid_offset: u16,
    /// The raw (untranslated) guest memory.
    inner_gm: GuestMemory,
}

impl<T: IommuTranslator> TranslatingMemory<T> {
    /// Create a new `GuestMemory` that translates IOVAs via the given translator.
    ///
    /// The `bus_range` is used to derive the requester ID (RID) at each DMA
    /// access: `(secondary_bus << 8)`. If the secondary bus is 0, the RID is
    /// 0 and the IOMMU translates or faults accordingly.
    pub fn new_guest_memory(
        label: impl Into<Arc<str>>,
        translator: T,
        bus_range: AssignedBusRange,
        inner_gm: GuestMemory,
    ) -> GuestMemory {
        Self::new_guest_memory_for_rid_offset(label, translator, bus_range, 0, inner_gm)
    }

    /// Create a new translating `GuestMemory` for a requester-ID offset
    /// relative to the secondary bus.
    ///
    /// Every access resolves the RID as `(secondary_bus << 8) + rid_offset`,
    /// reading the secondary bus from the live `bus_range`, so the identity
    /// tracks the bus assignment. This is the primitive for SR-IOV virtual
    /// functions, which are constructed before the PF's bus is programmed.
    pub fn new_guest_memory_for_rid_offset(
        label: impl Into<Arc<str>>,
        translator: T,
        bus_range: AssignedBusRange,
        rid_offset: u16,
        inner_gm: GuestMemory,
    ) -> GuestMemory {
        let tm = TranslatingMemory {
            translator,
            bus_range,
            rid_offset,
            inner_gm,
        };
        GuestMemory::new(label, tm)
    }

    /// Derive the requester ID (RID) for a DMA access.
    ///
    /// The RID is composed as `(secondary_bus << 8) + rid_offset` against the
    /// live bus range. [`RidOutOfRange`] is returned when the resulting bus
    /// reaches past the subordinate bus — the access then faults rather than
    /// translating with a device identity outside the assigned range. The
    /// offset is non-negative, so the bus is always at least the secondary
    /// bus.
    fn rid(&self) -> Result<u16, RidOutOfRange> {
        let (secondary, subordinate) = self.bus_range.bus_range();
        let rid = ((secondary as u32) << 8) + self.rid_offset as u32;
        if rid >> 8 > subordinate as u32 {
            return Err(RidOutOfRange {
                rid,
                secondary,
                subordinate,
            });
        }
        Ok(rid as u16)
    }
}

/// Compute the size of the next chunk for a page-splitting DMA access.
///
/// Returns the number of bytes from `iova` to the end of the current 4KB
/// page, or `remaining` if that is smaller.
fn chunk_size(iova: u64, remaining: usize) -> usize {
    let page_offset = (iova & 0xFFF) as usize;
    let bytes_in_page = 0x1000 - page_offset;
    remaining.min(bytes_in_page)
}

impl<T: IommuTranslator> TranslatingMemory<T> {
    /// Perform a translated memory operation, splitting at page boundaries.
    ///
    /// For each 4KB-aligned chunk, calls `translator.translate()` which holds
    /// the IOMMU lock across both translation and the memory access closure.
    fn do_translated_op(
        &self,
        iova: u64,
        len: usize,
        write: bool,
        mut op: impl FnMut(u64, usize, usize) -> Result<(), GuestMemoryBackingError>,
    ) -> Result<(), GuestMemoryBackingError> {
        let mut offset = 0usize;
        while offset < len {
            let current_iova = iova + offset as u64;
            let chunk_len = chunk_size(current_iova, len - offset);

            let rid = self
                .rid()
                .map_err(|err| GuestMemoryBackingError::other(current_iova, err))?;
            let result = self
                .translator
                .translate(rid, current_iova, write, |gpa| op(gpa, offset, chunk_len));

            match result {
                Ok(inner_result) => inner_result?,
                Err(fault) => {
                    return Err(GuestMemoryBackingError::other(current_iova, fault));
                }
            }

            offset += chunk_len;
        }

        Ok(())
    }
}

// SAFETY: TranslatingMemory returns `None` from `mapping()`, so the caller
// never gets a raw pointer. All accesses go through the fallback methods which
// translate IOVAs to GPAs and delegate to the inner GuestMemory.
unsafe impl<T: IommuTranslator> guestmem::GuestMemoryAccess for TranslatingMemory<T> {
    fn mapping(&self) -> Option<NonNull<u8>> {
        None
    }

    fn max_address(&self) -> u64 {
        self.translator.max_iova()
    }

    unsafe fn read_fallback(
        &self,
        addr: u64,
        dest: *mut u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        self.do_translated_op(addr, len, false, |gpa, offset, chunk_len| {
            // SAFETY: The caller guarantees `dest[..len]` is valid for writes,
            // and `offset + chunk_len <= len`. `dest` may be concurrently
            // accessed by other threads or the guest, so it is viewed as
            // `AtomicU8` (same layout as `u8`, shared mutation allowed) rather
            // than as an exclusive `&mut [u8]`.
            let chunk_dest = unsafe {
                std::slice::from_raw_parts(dest.add(offset).cast::<AtomicU8>(), chunk_len)
            };
            self.inner_gm
                .read_to_atomic(gpa, chunk_dest)
                .map_err(|e| GuestMemoryBackingError::other(addr, e))
        })
    }

    unsafe fn write_fallback(
        &self,
        addr: u64,
        src: *const u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        self.do_translated_op(addr, len, true, |gpa, offset, chunk_len| {
            // SAFETY: src is valid for len bytes per the trait contract.
            let chunk_src = unsafe { std::slice::from_raw_parts(src.add(offset), chunk_len) };
            self.inner_gm
                .write_at(gpa, chunk_src)
                .map_err(|e| GuestMemoryBackingError::other(addr, e))
        })
    }

    fn fill_fallback(&self, addr: u64, val: u8, len: usize) -> Result<(), GuestMemoryBackingError> {
        self.do_translated_op(addr, len, true, |gpa, _offset, chunk_len| {
            self.inner_gm
                .fill_at(gpa, val, chunk_len)
                .map_err(|e| GuestMemoryBackingError::other(addr, e))
        })
    }
}

/// A [`DmaTargetIommu`](pci_core::dma::DmaTargetIommu) implementation that
/// produces per-RID translating [`GuestMemory`] from any [`IommuTranslator`].
///
/// IOMMU backends (SMMU, AMD-Vi, …) plug into the
/// [`DmaTarget`](pci_core::dma::DmaTarget) machinery by handing one of these
/// their arch-specific [`IommuTranslator`]. They do not need to depend on
/// `pci_core::dma` or construct [`GuestMemory`] for virtual functions
/// themselves — this type performs the RID composition and `GuestMemory`
/// construction generically.
pub struct TranslatingDmaTarget<T: IommuTranslator + Clone> {
    /// Debug label applied to each VF's `GuestMemory`.
    label: Arc<str>,
    /// The IOMMU's arch-specific translator, cloned per derived VF.
    translator: T,
    /// The device's assigned bus range; the requester ID is derived as
    /// `(secondary << 8) + rid_offset` per access.
    bus_range: AssignedBusRange,
    /// The raw (untranslated) guest memory.
    inner_gm: GuestMemory,
}

impl<T: IommuTranslator + Clone> TranslatingDmaTarget<T> {
    /// Creates a new per-RID `GuestMemory` factory.
    ///
    /// - `label`: debug label applied to each VF's `GuestMemory`
    /// - `translator`: the IOMMU's arch-specific translator (cloned per VF)
    /// - `bus_range`: the device's assigned bus range, used to derive the
    ///   default function-0 RID
    /// - `inner_gm`: the raw (untranslated) guest memory
    pub fn new(
        label: impl Into<Arc<str>>,
        translator: T,
        bus_range: AssignedBusRange,
        inner_gm: GuestMemory,
    ) -> Self {
        Self {
            label: label.into(),
            translator,
            bus_range,
            inner_gm,
        }
    }
}

impl<T: IommuTranslator + Clone> pci_core::dma::DmaTargetIommu for TranslatingDmaTarget<T> {
    fn guest_memory_for_rid_offset(&self, rid_offset: u16) -> GuestMemory {
        TranslatingMemory::new_guest_memory_for_rid_offset(
            self.label.clone(),
            self.translator.clone(),
            self.bus_range.clone(),
            rid_offset,
            self.inner_gm.clone(),
        )
    }
}

/// Build a [`DmaTarget`](pci_core::dma::DmaTarget) backed by an IOMMU translator.
///
/// Builds a [`TranslatingDmaTarget`] factory over `translator`/`guest_memory`
/// and hands it to [`DmaTarget::with_iommu`](pci_core::dma::DmaTarget::with_iommu),
/// which derives the base function-`devfn` translating memory from it and
/// stamps the MSI identity from `msi`. IOMMU backends (SMMU, AMD-Vi, …) call
/// this to plug their arch-specific translator into the
/// [`DmaTarget`](pci_core::dma::DmaTarget) machinery.
pub fn new_dma_target<T>(
    label: &str,
    translator: T,
    bus_range: AssignedBusRange,
    devfn: u8,
    guest_memory: GuestMemory,
    msi: &pci_core::msi::MsiConnection,
) -> pci_core::dma::DmaTarget
where
    T: IommuTranslator + Clone,
{
    let iommu = Arc::new(TranslatingDmaTarget::new(
        format!("{label}-translating"),
        translator,
        bus_range.clone(),
        guest_memory,
    ));
    pci_core::dma::DmaTarget::with_iommu(bus_range, devfn, iommu, msi)
}

/// Build a hardware-nestable [`DmaTarget`](pci_core::dma::DmaTarget) backed by
/// an IOMMU translator.
///
/// Like [`new_dma_target`], but hands the resulting factory to
/// [`DmaTarget::with_nestable_iommu`](pci_core::dma::DmaTarget::with_nestable_iommu)
/// along with an opaque nesting `handle`, marking the device
/// [`DmaPassthrough::HardwareNestable`](pci_core::dma::DmaPassthrough::HardwareNestable).
/// Accel-capable IOMMUs (e.g. an SMMU programming the host IOMMU for nested
/// stage-1 translation) call this so the device may be VFIO-assigned; the
/// assignment backend downcasts `handle` to wire the device into the emulated
/// IOMMU.
pub fn new_nestable_dma_target<T>(
    label: &str,
    translator: T,
    bus_range: AssignedBusRange,
    devfn: u8,
    guest_memory: GuestMemory,
    handle: Arc<dyn std::any::Any + Send + Sync>,
    msi: &pci_core::msi::MsiConnection,
) -> pci_core::dma::DmaTarget
where
    T: IommuTranslator + Clone,
{
    let iommu = Arc::new(TranslatingDmaTarget::new(
        format!("{label}-translating"),
        translator,
        bus_range.clone(),
        guest_memory,
    ));
    pci_core::dma::DmaTarget::with_nestable_iommu(bus_range, devfn, iommu, handle, msi)
}

// =============================================================================
// Interrupt Remapping Infrastructure
// =============================================================================

/// The IOMMU's decision, consumed at interrupt resolution rather than delivery.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum InterruptRemapOutcome {
    /// Decode the original MSI without remapping.
    PassThrough,
    /// Deliver the resolved interrupt from the interrupt remapping table.
    Remapped(vmcore::apic::ApicInterrupt),
}

impl InterruptRemapOutcome {
    /// Resolves a remapping decision at the raw-MSI ingress boundary.
    pub fn resolve(self, message: vmcore::msi::MsiMessage) -> Option<vmcore::apic::ApicInterrupt> {
        match self {
            Self::PassThrough => message.decode_x86(),
            Self::Remapped(interrupt) => Some(interrupt),
        }
    }
}

/// An IOMMU's interrupt-remapping decision and invalidation interface.
///
/// Disabled remapping returns [`InterruptRemapOutcome::PassThrough`].
/// On a fault, queue the IOMMU-specific event before returning `None`.
pub trait InterruptRemapper: Send + Sync {
    /// Translate a raw MSI message for a device.
    ///
    /// Returns a passthrough decision or a remapped APIC interrupt, or `None`
    /// if the MSI should be masked (remapping fault or abort).
    fn remap_msi(
        &self,
        device_id: u16,
        message: vmcore::msi::MsiMessage,
    ) -> Option<InterruptRemapOutcome>;

    /// Resolves a guest MSI into the APIC interrupt accepted by a backend.
    fn resolve_msi(
        &self,
        device_id: u16,
        message: vmcore::msi::MsiMessage,
    ) -> Option<vmcore::apic::ApicInterrupt> {
        self.remap_msi(device_id, message)?.resolve(message)
    }

    /// Register a route for invalidation callbacks.
    ///
    /// When the IOMMU processes an `INVALIDATE_INTERRUPT_TABLE` command
    /// matching this route's device ID, it will call
    /// [`RetranslateInterrupts::retranslate`] so the route can re-translate
    /// its cached MSI parameters.
    fn register_route(&self, route: &Arc<dyn RetranslateInterrupts>);

    /// Unregister a route. Dead (dropped) routes are also cleaned up
    /// lazily during invalidation.
    fn unregister_route(&self, route: &Arc<dyn RetranslateInterrupts>);
}

/// Trait for pre-registered interrupt routes that can be retranslated on
/// IOMMU invalidation.
///
/// Routes that cache translated MSI parameters (e.g., IOAPIC routes
/// registered with KVM, or IrqFd routes) implement this trait so the
/// IOMMU can ask them to retranslate when the guest issues an
/// `INVALIDATE_INTERRUPT_TABLE` command.
pub trait RetranslateInterrupts: Send + Sync {
    /// The device ID (BDF) this route is associated with.
    fn device_id(&self) -> u16;

    /// Re-translate all cached routes and re-push any that changed to
    /// the hypervisor.
    fn retranslate(&self);
}

/// Shared infrastructure for managing registered interrupt routes.
///
/// IOMMU implementations embed this struct and delegate
/// `register_route`/`unregister_route` to it. On invalidation commands,
/// call [`invalidate`](RetranslateInterruptsList::invalidate) to retranslate
/// matching routes.
///
/// Routes are stored as `Weak` references and cleaned up lazily.
pub struct RetranslateInterruptsList {
    routes: Mutex<Vec<Weak<dyn RetranslateInterrupts>>>,
}

impl RetranslateInterruptsList {
    /// Create an empty route list.
    pub fn new() -> Self {
        Self {
            routes: Mutex::new(Vec::new()),
        }
    }

    /// Register a route for invalidation callbacks.
    pub fn register(&self, route: &Arc<dyn RetranslateInterrupts>) {
        let mut routes = self.routes.lock();
        routes.push(Arc::downgrade(route));
    }

    /// Unregister a route. Removes all dead weak references as well.
    pub fn unregister(&self, route: &Arc<dyn RetranslateInterrupts>) {
        let mut routes = self.routes.lock();
        routes.retain(|w| w.upgrade().is_some_and(|r| !Arc::ptr_eq(&r, route)));
    }

    /// Invalidate routes for a specific device, or all routes if
    /// `device_id` is `None`.
    ///
    /// For each matching route, calls `retranslate`. Dead references are
    /// cleaned up lazily.
    pub fn invalidate(&self, device_id: Option<u16>) {
        let routes = {
            let mut routes = self.routes.lock();
            let mut live_routes = Vec::new();

            routes.retain(|weak| {
                let Some(route) = weak.upgrade() else {
                    return false; // dead, remove
                };
                live_routes.push(route);
                true
            });

            live_routes
        };

        for route in routes {
            if device_id.is_none_or(|device_id| device_id == route.device_id()) {
                route.retranslate();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;
    use std::sync::atomic::Ordering;

    /// Identity translator: GPA == IOVA, never faults. Records nothing — the
    /// `rid` validation happens in `TranslatingMemory` before `translate` is
    /// ever called.
    #[derive(Clone)]
    struct IdentityTranslator;

    #[derive(Debug, thiserror::Error)]
    #[error("identity translator never faults")]
    struct NeverFault;

    impl IommuTranslator for IdentityTranslator {
        type Error = NeverFault;

        fn max_iova(&self) -> u64 {
            u64::MAX
        }

        fn translate<R>(
            &self,
            _rid: u16,
            iova: u64,
            _write: bool,
            op: impl FnOnce(u64) -> R,
        ) -> Result<R, TranslationFault<Self::Error>> {
            Ok(op(iova))
        }
    }

    fn bus_range(secondary: u8, subordinate: u8) -> AssignedBusRange {
        let r = AssignedBusRange::new();
        r.set_bus_range(secondary, subordinate);
        r
    }

    struct ReentrantRoute {
        list: Arc<RetranslateInterruptsList>,
        retranslates: AtomicU32,
    }

    impl RetranslateInterrupts for ReentrantRoute {
        fn device_id(&self) -> u16 {
            assert!(self.list.routes.try_lock().is_some());
            7
        }

        fn retranslate(&self) {
            self.retranslates.fetch_add(1, Ordering::SeqCst);
            assert!(self.list.routes.try_lock().is_some());
        }
    }

    #[test]
    fn invalidate_does_not_hold_lock_during_retranslate() {
        let list = Arc::new(RetranslateInterruptsList::new());
        let route = Arc::new(ReentrantRoute {
            list: list.clone(),
            retranslates: AtomicU32::new(0),
        });
        let route_dyn = route.clone() as Arc<dyn RetranslateInterrupts>;
        list.register(&route_dyn);

        list.invalidate(Some(7));

        assert_eq!(route.retranslates.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn rid_offset_in_range_translates() {
        let inner = GuestMemory::allocate(0x1000);
        let gm = TranslatingMemory::new_guest_memory_for_rid_offset(
            "test",
            IdentityTranslator,
            bus_range(5, 10),
            (2 << 8) | 0x02, // secondary 5 + offset -> bus 7 within [5, 10]
            inner.clone(),
        );

        gm.write_at(0x100, &[0xAB, 0xCD]).unwrap();
        let mut buf = [0u8; 2];
        gm.read_at(0x100, &mut buf).unwrap();
        assert_eq!(buf, [0xAB, 0xCD]);

        // Identity mapping wrote through to inner GPA 0x100.
        let mut inner_buf = [0u8; 2];
        inner.read_at(0x100, &mut inner_buf).unwrap();
        assert_eq!(inner_buf, [0xAB, 0xCD]);
    }

    #[test]
    fn rid_offset_out_of_range_faults() {
        let inner = GuestMemory::allocate(0x1000);
        let mut buf = [0u8; 2];

        // secondary 5 + offset (6 << 8) -> bus 11, above subordinate 10 ->
        // access faults
        let gm_above = TranslatingMemory::new_guest_memory_for_rid_offset(
            "test",
            IdentityTranslator,
            bus_range(5, 10),
            6 << 8,
            inner.clone(),
        );
        assert!(gm_above.read_at(0x100, &mut buf).is_err());
        assert!(gm_above.write_at(0x100, &[1, 2]).is_err());
    }

    #[test]
    fn derived_rid_uses_secondary_bus_in_range() {
        // No override: the derived RID uses the secondary bus, which is
        // always within the range, so the access translates.
        let inner = GuestMemory::allocate(0x1000);
        let gm = TranslatingMemory::new_guest_memory(
            "test",
            IdentityTranslator,
            bus_range(5, 10),
            inner.clone(),
        );

        gm.write_at(0x40, &[0x11]).unwrap();
        let mut buf = [0u8; 1];
        gm.read_at(0x40, &mut buf).unwrap();
        assert_eq!(buf, [0x11]);
    }

    /// Maps IOVA page `n` (of 4) to GPA page `3 - n`, so accesses must be
    /// split and offset correctly at every page boundary.
    #[derive(Clone)]
    struct ReversePagesTranslator;

    impl IommuTranslator for ReversePagesTranslator {
        type Error = NeverFault;

        fn max_iova(&self) -> u64 {
            0x4000
        }

        fn translate<R>(
            &self,
            _rid: u16,
            iova: u64,
            _write: bool,
            op: impl FnOnce(u64) -> R,
        ) -> Result<R, TranslationFault<Self::Error>> {
            Ok(op(((3 - (iova >> 12)) << 12) | (iova & 0xfff)))
        }
    }

    /// A backing without a mapping, served entirely by the fallback routines.
    /// Unlike `GuestMemory::allocate`, this can run under Miri.
    struct FallbackMemory(Mutex<Vec<u8>>);

    #[derive(Debug, thiserror::Error)]
    #[error("access out of range")]
    struct OutOfRange;

    fn checked_range(
        mem: &[u8],
        addr: u64,
        len: usize,
    ) -> Result<std::ops::Range<usize>, GuestMemoryBackingError> {
        let start =
            usize::try_from(addr).map_err(|_| GuestMemoryBackingError::other(addr, OutOfRange))?;
        start
            .checked_add(len)
            .filter(|&end| end <= mem.len())
            .map(|end| start..end)
            .ok_or_else(|| GuestMemoryBackingError::other(addr, OutOfRange))
    }

    /// Views a caller-provided fallback buffer as atomics, since the fallback
    /// contracts allow it to be concurrently accessed by others.
    ///
    /// # Safety
    /// `ptr[..len]` must be valid for the accesses made through the returned
    /// slice for its lifetime.
    unsafe fn shared_buffer<'a>(ptr: *const u8, len: usize) -> &'a [AtomicU8] {
        // SAFETY: `AtomicU8` has the same layout as `u8` and permits shared
        // mutation; validity is guaranteed by the caller.
        unsafe { std::slice::from_raw_parts(ptr.cast::<AtomicU8>(), len) }
    }

    // SAFETY: `mapping()` returns `None` and no bitmaps or cache backings are
    // provided, so only the fallback contracts apply; `read_fallback`
    // initializes all of `dest[..len]` whenever it succeeds.
    unsafe impl guestmem::GuestMemoryAccess for FallbackMemory {
        fn mapping(&self) -> Option<NonNull<u8>> {
            None
        }

        fn max_address(&self) -> u64 {
            self.0.lock().len() as u64
        }

        unsafe fn read_fallback(
            &self,
            addr: u64,
            dest: *mut u8,
            len: usize,
        ) -> Result<(), GuestMemoryBackingError> {
            let mem = self.0.lock();
            let range = checked_range(&mem, addr, len)?;
            // SAFETY: The caller guarantees `dest[..len]` is valid for writes.
            let dest = unsafe { shared_buffer(dest, len) };
            for (d, &s) in dest.iter().zip(&mem[range]) {
                d.store(s, Ordering::Relaxed);
            }
            Ok(())
        }

        unsafe fn write_fallback(
            &self,
            addr: u64,
            src: *const u8,
            len: usize,
        ) -> Result<(), GuestMemoryBackingError> {
            let mut mem = self.0.lock();
            let range = checked_range(&mem, addr, len)?;
            // SAFETY: The caller guarantees `src[..len]` is valid for reads,
            // and it cannot overlap the privately owned `Vec`.
            //
            // Unlike `read_fallback`, this cannot view `src` as atomics: for
            // `write_at` it is derived from a `&[u8]`, and Stacked Borrows
            // rejects retagging that as `&[AtomicU8]`. These tests never
            // mutate a source buffer concurrently, so a plain copy is race-free.
            unsafe { std::ptr::copy_nonoverlapping(src, mem[range].as_mut_ptr(), len) };
            Ok(())
        }

        fn fill_fallback(
            &self,
            addr: u64,
            val: u8,
            len: usize,
        ) -> Result<(), GuestMemoryBackingError> {
            let mut mem = self.0.lock();
            let range = checked_range(&mem, addr, len)?;
            mem[range].fill(val);
            Ok(())
        }
    }

    fn reverse_pages_memory() -> (GuestMemory, GuestMemory) {
        let inner = GuestMemory::new("inner", FallbackMemory(Mutex::new(vec![0; 0x4000])));
        let gm = TranslatingMemory::new_guest_memory(
            "test",
            ReversePagesTranslator,
            bus_range(0, 0),
            inner.clone(),
        );
        (gm, inner)
    }

    #[test]
    fn translated_access_splits_at_page_boundaries() {
        let (gm, inner) = reverse_pages_memory();

        // Covers the tail of IOVA page 0, all of page 1, and the head of page
        // 2, which land on GPA pages 3, 2, and 1 respectively.
        let data: Vec<u8> = (0..0x1020).map(|i| (i % 251) as u8).collect();
        gm.write_at(0xff0, &data).unwrap();

        let mut page = vec![0; 0x1000];
        inner.read_at(0x3ff0, &mut page[..0x10]).unwrap();
        assert_eq!(&page[..0x10], &data[..0x10]);
        inner.read_at(0x2000, &mut page).unwrap();
        assert_eq!(&page[..], &data[0x10..0x1010]);
        inner.read_at(0x1000, &mut page[..0x10]).unwrap();
        assert_eq!(&page[..0x10], &data[0x1010..]);

        let mut read_back = vec![0; data.len()];
        gm.read_at(0xff0, &mut read_back).unwrap();
        assert_eq!(read_back, data);

        gm.fill_at(0x1ffe, 0xee, 4).unwrap();
        let mut filled = [0; 2];
        inner.read_at(0x2ffe, &mut filled).unwrap();
        assert_eq!(filled, [0xee; 2]);
        inner.read_at(0x1000, &mut filled).unwrap();
        assert_eq!(filled, [0xee; 2]);
    }

    #[test]
    fn translated_access_with_shared_atomic_buffers() {
        let (gm, _inner) = reverse_pages_memory();

        let src: Vec<AtomicU8> = (0..0x1800).map(|i| AtomicU8::new(i as u8)).collect();
        gm.write_from_atomic(0x800, &src).unwrap();
        let dest: Vec<AtomicU8> = (0..0x1800).map(|_| AtomicU8::new(0)).collect();
        gm.read_to_atomic(0x800, &dest).unwrap();
        for (i, (s, d)) in src.iter().zip(&dest).enumerate() {
            assert_eq!(
                s.load(Ordering::Relaxed),
                d.load(Ordering::Relaxed),
                "byte {i:#x}"
            );
        }
    }

    #[test]
    fn translated_access_beyond_max_iova_fails() {
        let (gm, _inner) = reverse_pages_memory();
        let mut buf = [0; 2];
        assert!(gm.read_at(0x3fff, &mut buf).is_err());
        assert!(gm.write_at(0x3fff, &buf).is_err());
    }
}

#[cfg(test)]
mod contract_tests {
    use super::AssignedBusRange;
    use super::IommuTranslator;
    use super::RetranslateInterrupts;
    use super::RetranslateInterruptsList;
    use super::TranslatingMemory;
    use super::TranslationFault;
    use super::new_dma_target;
    use super::new_nestable_dma_target;
    use guestmem::GuestMemory;
    use parking_lot::Mutex;
    use pci_core::dma::DmaPassthrough;
    use pci_core::dma::DmaTarget;
    use pci_core::msi::MsiConnection;
    use pci_core::msi::SignalMsi;
    use std::sync::Arc;
    use test_with_tracing::test;

    const MEM_SIZE: usize = 0x4000;
    const MAX_IOVA: u64 = 0x4000;
    const PAGE_SHIFT: u64 = 12;
    const PAGE_OFFSET_MASK: u64 = 0xfff;
    const INITIAL_FILL: u8 = 0x55;
    const SENTINEL_FILL: u8 = 0x5a;
    const WRITE_BYTE: u8 = 0x73;
    const FILL_BYTE: u8 = 0x81;
    const CROSS_PAGE_IOVA: u64 = 0xffa;
    const CROSS_PAGE_FILL_IOVA: u64 = 0xffe;
    const CROSS_PAGE_PAYLOAD: [u8; 12] = [1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23];
    const UNMAPPED_IOVA: u64 = 0x2000;
    const OUT_OF_BACKING_IOVA: u64 = 0x3000;
    const MSI_ADDR_BEFORE: u64 = 0xfee0_1000;
    const MSI_ADDR_AFTER: u64 = 0xfee0_2000;
    const MSI_DATA_BEFORE: u32 = 0xa5;
    const MSI_DATA_AFTER: u32 = 0x5a;
    const BASE_DEVFN: u8 = 7;
    const VF_RID_OFFSET: u16 = 0x102;
    const NESTING_CONTEXT_VALUE: u64 = 0x1234;

    #[derive(Clone, Default)]
    struct PagedTranslator(Arc<Mutex<Vec<(u16, u64, bool)>>>);

    impl IommuTranslator for PagedTranslator {
        type Error = std::io::Error;

        fn max_iova(&self) -> u64 {
            MAX_IOVA
        }

        fn translate<R>(
            &self,
            rid: u16,
            iova: u64,
            write: bool,
            op: impl FnOnce(u64) -> R,
        ) -> Result<R, TranslationFault<Self::Error>> {
            self.0.lock().push((rid, iova, write));
            let page = match iova >> PAGE_SHIFT {
                0 => 2,
                1 => 0,
                2 => {
                    return Err(TranslationFault {
                        iova,
                        error: std::io::Error::other("unmapped IOVA"),
                    });
                }
                _ => 8,
            };
            Ok(op((page << PAGE_SHIFT) | (iova & PAGE_OFFSET_MASK)))
        }
    }

    #[derive(Default)]
    struct MsiRecorder(Mutex<Vec<(Option<u32>, u64, u32)>>);

    impl SignalMsi for MsiRecorder {
        fn signal_msi(&self, device: Option<u32>, address: u64, data: u32) {
            self.0.lock().push((device, address, data));
        }
    }

    struct Route {
        device: u16,
        delivered: Arc<Mutex<Vec<u16>>>,
    }

    impl RetranslateInterrupts for Route {
        fn device_id(&self) -> u16 {
            self.device
        }

        fn retranslate(&self) {
            self.delivered.lock().push(self.device);
        }
    }

    fn assigned_buses(secondary: u8, subordinate: u8) -> AssignedBusRange {
        let buses = AssignedBusRange::new();
        buses.set_bus_range(secondary, subordinate);
        buses
    }

    fn allocated_memory(fill: u8) -> GuestMemory {
        let inner = GuestMemory::allocate(MEM_SIZE);
        inner.fill_at(0, fill, MEM_SIZE).unwrap();
        inner
    }

    fn make_paged_memory(
        name: &str,
        translator: &PagedTranslator,
        buses: AssignedBusRange,
        inner: &GuestMemory,
    ) -> GuestMemory {
        TranslatingMemory::new_guest_memory(name, translator.clone(), buses, inner.clone())
    }

    fn read_all_memory(inner: &GuestMemory) -> Vec<u8> {
        let mut physical = vec![0; MEM_SIZE];
        inner.read_at(0, &mut physical).unwrap();
        physical
    }

    fn make_vf_memory(
        name: &str,
        translator: &PagedTranslator,
        buses: &AssignedBusRange,
        rid_offset: u16,
        inner: &GuestMemory,
    ) -> GuestMemory {
        TranslatingMemory::new_guest_memory_for_rid_offset(
            name,
            translator.clone(),
            buses.clone(),
            rid_offset,
            inner.clone(),
        )
    }

    fn make_dma_targets(
        translator: &PagedTranslator,
        buses: &AssignedBusRange,
        devfn: u8,
        context: &Arc<u64>,
        connection: &MsiConnection,
    ) -> (DmaTarget, DmaTarget) {
        let memory = GuestMemory::allocate(MEM_SIZE);
        let software = new_dma_target(
            "software",
            translator.clone(),
            buses.clone(),
            devfn,
            memory.clone(),
            connection,
        );
        let nested = new_nestable_dma_target(
            "nested",
            translator.clone(),
            buses.clone(),
            devfn,
            memory,
            context.clone(),
            connection,
        );
        (software, nested)
    }

    fn exercise_vf_reassignment(target: &DmaTarget, buses: &AssignedBusRange) {
        let vf = target.with_rid_offset(VF_RID_OFFSET);
        vf.guest_memory().write_at(0, &[WRITE_BYTE]).unwrap();
        vf.msi_target().signal_msi(MSI_ADDR_BEFORE, MSI_DATA_BEFORE);
        buses.set_bus_range(8, 10);
        let mut observed = [0];
        vf.guest_memory().read_at(0, &mut observed).unwrap();
        assert_eq!(observed, [WRITE_BYTE]);
        vf.msi_target().signal_msi(MSI_ADDR_AFTER, MSI_DATA_AFTER);
        buses.set_bus_range(4, 6);
    }

    fn make_route(device: u16, delivered: &Arc<Mutex<Vec<u16>>>) -> Arc<dyn RetranslateInterrupts> {
        Arc::new(Route {
            device,
            delivered: delivered.clone(),
        })
    }

    // Test: Access memory with a requester offset past the subordinate bus.
    // Expected: Read and write both fault without modifying the caller buffer
    // or backing RAM.
    #[test]
    fn out_of_range_rid_offset_leaves_backing_memory_untouched() {
        let inner = allocated_memory(SENTINEL_FILL);
        let mut buf = [0u8; 2];
        let gm = make_vf_memory(
            "above",
            &PagedTranslator::default(),
            &assigned_buses(5, 10),
            6 << 8,
            &inner,
        );
        assert!(gm.read_at(0x100, &mut buf).is_err());
        assert!(gm.write_at(0x100, &[1, 2]).is_err());
        assert_eq!(buf, [0; 2]);
        let mut backing = [0; 2];
        inner.read_at(0x100, &mut backing).unwrap();
        assert_eq!(backing, [SENTINEL_FILL; 2]);
    }

    // Test: Perform DMA read, write, and fill across two noncontiguous
    // translated IOVA pages.
    // Expected: Operations split cleanly at page boundaries without modifying
    // adjacent physical pages, and record exact RID/IOVA translations.
    #[test]
    fn noncontiguous_dma_splits_read_write_and_fill_at_page_boundaries() {
        let inner = allocated_memory(INITIAL_FILL);
        let translator = PagedTranslator::default();
        let gm = make_paged_memory("paged", &translator, assigned_buses(4, 6), &inner);
        gm.write_at(CROSS_PAGE_IOVA, &CROSS_PAGE_PAYLOAD).unwrap();
        let mut read = [0; 12];
        gm.read_at(CROSS_PAGE_IOVA, &mut read).unwrap();
        assert_eq!(read, CROSS_PAGE_PAYLOAD);
        gm.fill_at(CROSS_PAGE_FILL_IOVA, FILL_BYTE, 4).unwrap();
        let mut expected = vec![INITIAL_FILL; MEM_SIZE];
        expected[0x2ffa..0x3000].copy_from_slice(&CROSS_PAGE_PAYLOAD[..6]);
        expected[..6].copy_from_slice(&CROSS_PAGE_PAYLOAD[6..]);
        expected[0x2ffe..0x3000].fill(FILL_BYTE);
        expected[..2].fill(FILL_BYTE);
        assert_eq!(read_all_memory(&inner), expected);
        assert_eq!(
            *translator.0.lock(),
            [
                (0x400, CROSS_PAGE_IOVA, true),
                (0x400, 0x1000, true),
                (0x400, CROSS_PAGE_IOVA, false),
                (0x400, 0x1000, false),
                (0x400, CROSS_PAGE_FILL_IOVA, true),
                (0x400, 0x1000, true),
            ]
        );
    }

    // Test: Trigger translation faults, out-of-backing physical addresses, and
    // accesses at max_iova.
    // Expected: Every fault returns an error, max_iova faults skip the
    // translator, and backing RAM remains untouched.
    #[test]
    fn translation_backing_and_max_iova_faults_leave_memory_unchanged() {
        let inner = allocated_memory(INITIAL_FILL);
        let translator = PagedTranslator::default();
        let gm = TranslatingMemory::new_guest_memory(
            "paged",
            translator.clone(),
            assigned_buses(4, 6),
            inner.clone(),
        );
        assert!(gm.write_at(UNMAPPED_IOVA, &[0xee]).is_err());
        assert!(gm.read_at(OUT_OF_BACKING_IOVA, &mut [0]).is_err());
        let translated = translator.0.lock().len();
        assert!(gm.fill_at(MAX_IOVA, 0xee, 1).is_err());
        assert_eq!(translator.0.lock().len(), translated);
        let mut physical = vec![0; MEM_SIZE];
        inner.read_at(0, &mut physical).unwrap();
        assert_eq!(physical, vec![INITIAL_FILL; MEM_SIZE]);
    }

    // Test: Access through a VF whose requester offset overflows u16 at the
    // assigned bus range.
    // Expected: DMA faults without wrapping, invoking the translator, or
    // modifying the caller buffer or RAM.
    #[test]
    fn overflowing_rid_offset_faults_without_invoking_translator() {
        let inner = allocated_memory(SENTINEL_FILL);
        let translator = PagedTranslator::default();
        let vf = make_vf_memory("vf", &translator, &assigned_buses(254, 255), 0x201, &inner);
        let mut observed = [0xcc];
        assert!(vf.read_at(0x40, &mut observed).is_err());
        assert!(vf.write_at(0x40, &[WRITE_BYTE]).is_err());
        assert_eq!(observed, [0xcc]);
        assert!(translator.0.lock().is_empty());
    }

    // Test: Reassign a live bus range so a VF moves into range, shares the bus
    // with a peer, and later falls out of range.
    // Expected: DMA succeeds with the updated RID while in range, leaves peer
    // bytes intact, and faults again after narrowing the range.
    #[test]
    fn live_bus_reassignment_recovers_vf_dma_and_isolates_peers() {
        let inner = allocated_memory(SENTINEL_FILL);
        let translator = PagedTranslator::default();
        let buses = assigned_buses(4, 6);
        let vf = make_vf_memory("vf", &translator, &buses, 0x201, &inner);
        let peer = make_vf_memory("peer", &translator, &buses, 0x01, &inner);
        let mut observed = [0xcc];
        vf.write_at(0x40, &[WRITE_BYTE]).unwrap();
        peer.read_at(0x41, &mut observed).unwrap();
        assert_eq!(observed, [SENTINEL_FILL]);
        buses.set_bus_range(5, 5);
        assert!(vf.fill_at(0x40, 0x11, 1).is_err());
        let mut physical = [0; 3];
        inner.read_at(0x203f, &mut physical).unwrap();
        assert_eq!(physical, [SENTINEL_FILL, WRITE_BYTE, SENTINEL_FILL]);
        assert_eq!(
            *translator.0.lock(),
            [(0x601, 0x40, true), (0x401, 0x41, false)]
        );
    }

    // Test: Derive VF targets in software and nestable IOMMU modes and rebase
    // their shared live bus range between DMA and MSI operations.
    // Expected: Both DMA and MSI track the rebased RID consistently.
    #[test]
    fn derived_vf_dma_and_msi_track_live_bus_reassignment() {
        let translator = PagedTranslator::default();
        let buses = assigned_buses(4, 6);
        let connection = MsiConnection::new();
        let interrupts = Arc::new(MsiRecorder::default());
        connection.connect(interrupts.clone());
        let context = Arc::new(NESTING_CONTEXT_VALUE);
        let (software, nested) =
            make_dma_targets(&translator, &buses, BASE_DEVFN, &context, &connection);
        exercise_vf_reassignment(&software, &buses);
        exercise_vf_reassignment(&nested, &buses);
        assert_eq!(
            *translator.0.lock(),
            [
                (0x509, 0, true),
                (0x909, 0, false),
                (0x509, 0, true),
                (0x909, 0, false),
            ]
        );
        assert_eq!(
            *interrupts.0.lock(),
            [
                (Some(0x509), MSI_ADDR_BEFORE, MSI_DATA_BEFORE),
                (Some(0x909), MSI_ADDR_AFTER, MSI_DATA_AFTER),
                (Some(0x509), MSI_ADDR_BEFORE, MSI_DATA_BEFORE),
                (Some(0x909), MSI_ADDR_AFTER, MSI_DATA_AFTER),
            ]
        );
    }

    // Test: Query passthrough mode on software and hardware-nestable targets.
    // Expected: Software targets block passthrough; nestable targets preserve
    // the exact Arc assignment context pointer.
    #[test]
    fn dma_target_passthrough_distinguishes_software_and_nested_modes() {
        let translator = PagedTranslator::default();
        let buses = assigned_buses(4, 6);
        let connection = MsiConnection::new();
        let context = Arc::new(NESTING_CONTEXT_VALUE);
        let (software, nested) =
            make_dma_targets(&translator, &buses, BASE_DEVFN, &context, &connection);
        assert!(matches!(
            software.passthrough(),
            DmaPassthrough::SoftwareBlocked
        ));
        let DmaPassthrough::HardwareNestable(handle) = nested.passthrough() else {
            panic!("nested DMA target lost assignment context");
        };
        assert!(std::ptr::eq(
            handle.downcast_ref::<u64>().unwrap(),
            context.as_ref()
        ));
    }

    // Test: Invalidate selectively and globally across unregister and drop.
    // Expected: Only live matching routes are notified; unregister removes only
    // that specific route even when another route shares the same device ID.
    #[test]
    fn route_lifetime_and_device_selection() {
        let list = RetranslateInterruptsList::new();
        let delivered = Arc::new(Mutex::new(Vec::new()));
        let first = make_route(7, &delivered);
        let sibling = make_route(7, &delivered);
        let other = make_route(8, &delivered);
        let dead = make_route(9, &delivered);
        for r in [&first, &sibling, &other, &dead] {
            list.register(r);
        }
        drop(dead);
        list.invalidate(Some(7));
        assert_eq!(*delivered.lock(), [7, 7]);
        delivered.lock().clear();
        list.unregister(&first);
        list.invalidate(None);
        assert_eq!(*delivered.lock(), [7, 8]);
        delivered.lock().clear();
        drop(sibling);
        list.invalidate(Some(7));
        assert!(delivered.lock().is_empty());
        list.invalidate(None);
        assert_eq!(*delivered.lock(), [8]);
        delivered.lock().clear();
        list.unregister(&other);
        list.invalidate(None);
        assert!(delivered.lock().is_empty());
    }
}
