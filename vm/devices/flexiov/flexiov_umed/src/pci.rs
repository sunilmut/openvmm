// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! A PCI device backed by a FlexIOV UMED.
//!
//! The standard type 0 header (identity, BARs, command register, interrupt
//! line) is emulated locally so that BAR decoding works with OpenVMM's MMIO
//! intercepts. The status register, capabilities pointer, and everything
//! from offset 0x40 up (including the UMED's MSI-X and PCIe capabilities) are
//! forwarded to the UMED. BAR accesses are forwarded to the UMED by BAR
//! index and offset.
//!
//! A UMED that requires hardware is given a virtual function allocated from
//! its host provider. The hypervisor device for the virtual function then
//! remaps the device's interrupts, and the BAR ranges that the provider
//! exposes directly are mapped into the guest while memory decoding is
//! enabled. Accesses to the rest of the BARs are still emulated by the UMED.

// UNSAFETY: Building RAM aperture pointers into the guest memory mapping.
#![expect(unsafe_code)]

use crate::BAR_COUNT;
use crate::BarSelector;
use crate::CriticalErrorKind;
use crate::DeviceDetails;
use crate::FiovDeviceCapabilities;
use crate::FiovPlatform;
use crate::HardwareLuids;
use crate::RamMapping;
use crate::UmedDevice;
use crate::UmedError;
use crate::VmInformation;
use anyhow::Context as _;
use chipset_device::ChipsetDevice;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::mmio::MmioIntercept;
use chipset_device::mmio::RegisterMmioIntercept;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use chipset_device::pci::PciConfigSpace;
use guestmem::AccessType;
use guestmem::GuestMemory;
use inspect::Inspect;
use inspect::InspectMut;
use pci_core::cfg_space_emu::BarMemoryKind;
use pci_core::cfg_space_emu::ConfigSpaceType0Emulator;
use pci_core::cfg_space_emu::DeviceBars;
use pci_core::cfg_space_emu::Prefetchability;
use pci_core::dma::DmaTarget;
use pci_core::msi::MsiTarget;
use pci_core::spec::hwid::ClassCode;
use pci_core::spec::hwid::HardwareIds;
use pci_core::spec::hwid::ProgrammingInterface;
use pci_core::spec::hwid::Subclass;
use pci_resources::VpciHardwareAllocation;
use pci_resources::VpciHardwareBacking;
use pci_resources::VpciHardwareDevice;
use power_resources::PowerRequest;
use power_resources::PowerRequestClient;
use std::fs::File;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsHandle;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use thiserror::Error;
use vmcore::device_state::ChangeDeviceState;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SaveRestore;
use vmcore::save_restore::SavedStateNotSupported;

const COMMAND_STATUS: u16 = 0x04;
/// Memory space enable in the command register.
const COMMAND_MEMORY: u32 = 1 << 1;
const CAPABILITIES_PTR: u16 = 0x34;
const HEADER_END: u16 = 0x40;
const PAGE_SIZE: u64 = 4096;

/// Parameters for creating a [`FlexIovPciDevice`].
pub struct FlexIovPciDeviceConfig<'a> {
    /// Path to the UMED DLL.
    pub dll_path: &'a Path,
    /// The UMED's COM class ID.
    pub clsid: guid::Guid,
    /// UMED configuration strings.
    pub configuration: &'a [String],
    /// VM metadata reported to the UMED.
    pub vm_info: VmInformation,
    /// Client for powering off or crashing the VM on fatal UMED errors.
    pub power_request: PowerRequestClient,
    /// Host hardware backing, for UMEDs that require hardware.
    pub vpci_hardware: Option<&'a dyn VpciHardwareBacking>,
}

/// An error creating a [`FlexIovPciDevice`].
#[derive(Debug, Error)]
pub enum NewDeviceError {
    /// A UMED call failed.
    #[error(transparent)]
    Umed(#[from] UmedError),
    /// The UMED reported a BAR layout that is not supported.
    #[error("unsupported BAR {index} layout {probed:#x}")]
    UnsupportedBar {
        /// The BAR index.
        index: usize,
        /// The probed BAR value.
        probed: u32,
    },
    /// The UMED reported a different device after being reinitialized.
    #[error("UMED device details changed after reinitialization")]
    DetailsChanged,
    /// The UMED requires hardware, but the partition cannot provide it.
    #[error("UMED requires hardware, which this partition does not support")]
    HardwareUnavailable,
    /// The UMED requested hardware in a way that is not supported.
    #[error("unsupported UMED hardware request: {0}")]
    UnsupportedHardwareRequest(&'static str),
    /// Hardware could not be attached.
    #[error("failed to attach hardware")]
    Hardware(#[source] anyhow::Error),
}

/// Host hardware attached to the UMED.
struct Hardware {
    device: Box<dyn VpciHardwareDevice>,
    luids: HardwareLuids,
    /// The physical function, opened for the UMED.
    physical_function: File,
}

/// Opens the physical function device interface, as Hyper-V does for the
/// UMED.
fn open_physical_function(path: &str) -> std::io::Result<File> {
    const FILE_ALL_ACCESS: u32 = 0x1f01ff;
    const FILE_SHARE_READ_WRITE: u32 = 3;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .access_mode(FILE_ALL_ACCESS)
        .share_mode(FILE_SHARE_READ_WRITE)
        .custom_flags(FILE_FLAG_OVERLAPPED)
        .open(path)
}

/// Allocates the UMED's requested hardware and adds it to the UMED.
fn add_hardware(
    umed: &UmedDevice,
    capabilities: Option<FiovDeviceCapabilities>,
    backing: Option<&dyn VpciHardwareBacking>,
) -> Result<(Box<dyn VpciHardwareAllocation>, HardwareLuids, File), NewDeviceError> {
    let backing = backing.ok_or(NewDeviceError::HardwareUnavailable)?;
    if capabilities.is_some_and(|c| c.sriov_provider()) {
        return Err(NewDeviceError::UnsupportedHardwareRequest(
            "SR-IOV provider",
        ));
    }
    let request = umed
        .requested_hardware(0)?
        .ok_or(NewDeviceError::UnsupportedHardwareRequest("no request"))?;
    if umed.requested_hardware(1)?.is_some() {
        return Err(NewDeviceError::UnsupportedHardwareRequest(
            "multiple requests",
        ));
    }
    tracing::info!(
        provider = %request.provider,
        resources = request.resources,
        "allocating UMED hardware"
    );
    let allocation = backing
        .allocate(request.provider, &request.config)
        .map_err(NewDeviceError::Hardware)?;
    let info = allocation.info();
    let luids = HardwareLuids {
        pf: info.physical_function_id,
        vf: info.virtual_function_id,
    };
    let physical_function = open_physical_function(&info.physical_function_path)
        .with_context(|| format!("failed to open {}", info.physical_function_path))
        .map_err(NewDeviceError::Hardware)?;
    tracing::info!(
        pf = luids.pf,
        vf = luids.vf,
        vf_index = info.virtual_function_index,
        "adding hardware to UMED"
    );
    umed.add_hardware(physical_function.as_handle(), luids)?;
    Ok((allocation, luids, physical_function))
}

/// Tells the UMED that its hardware is being removed and waits for it to
/// stop using the hardware.
fn begin_remove_hardware(umed: &UmedDevice, luids: HardwareLuids) {
    if let Err(err) = umed.notify_begin_remove(luids) {
        tracing::warn!(
            error = &err as &dyn std::error::Error,
            "UMED hardware removal notification failed"
        );
    }
    if let Err(err) = umed.wait_for_remove(luids) {
        tracing::warn!(
            error = &err as &dyn std::error::Error,
            "UMED failed to release hardware"
        );
    }
}

/// Tells the UMED that its hardware has been removed.
fn end_remove_hardware(umed: &UmedDevice, luids: HardwareLuids) {
    if let Err(err) = umed.notify_removed(luids) {
        tracing::warn!(
            error = &err as &dyn std::error::Error,
            "UMED hardware removed notification failed"
        );
    }
}

/// A PCI device emulated by a FlexIOV UMED.
#[derive(InspectMut)]
pub struct FlexIovPciDevice {
    cfg_space: ConfigSpaceType0Emulator,
    #[inspect(skip)]
    umed: UmedDevice,
    #[inspect(with = "|p| p.display().to_string()")]
    dll_path: PathBuf,
    #[inspect(display)]
    clsid: guid::Guid,
    /// False if the UMED failed to reinitialize after a reset.
    umed_ready: bool,
    running: bool,
    #[inspect(debug)]
    details: DeviceDetails,
    #[inspect(debug)]
    capabilities: Option<FiovDeviceCapabilities>,
    reset_count: u64,
    range_changes: u64,
    #[inspect(flatten, with = "|p| &p.stats")]
    platform: Arc<Platform>,
    #[inspect(skip)]
    vm_info: VmInformation,
    #[inspect(skip)]
    configuration: Vec<String>,
    #[inspect(with = "|h| h.as_ref().map(|h| format!(\"{:?}\", h.luids))")]
    hardware: Option<Hardware>,
}

#[derive(Default, Inspect)]
struct PlatformStats {
    critical_errors: AtomicU64,
    machine_checks: AtomicU64,
    apertures_created: AtomicU64,
    apertures_failed: AtomicU64,
}

struct Platform {
    guest_memory: GuestMemory,
    msi: MsiTarget,
    power_request: PowerRequestClient,
    /// Cleared when the UMED reports `RestrictedMemoryAccess`, which, as in
    /// Hyper-V, disallows RAM apertures.
    apertures_allowed: AtomicBool,
    stats: PlatformStats,
}

impl Platform {
    fn map_ram(&self, gpa: u64, len: u64, access: AccessType) -> anyhow::Result<RamMapping> {
        anyhow::ensure!(
            self.apertures_allowed.load(Ordering::Relaxed),
            "UMED reported restricted memory access"
        );
        let (base, size) = self
            .guest_memory
            .full_mapping()
            .context("guest memory has no linear mapping")?;
        let end = gpa
            .checked_add(len)
            .filter(|&end| end <= size as u64)
            .context("range is outside guest memory")?;
        let gpns: Vec<u64> = (gpa / PAGE_SIZE..end.div_ceil(PAGE_SIZE)).collect();
        let locked = self.guest_memory.lock_user_gpns(access, &gpns)?;
        // SAFETY: `gpa + len` is within the linear mapping of `size` bytes at
        // `base`, and the pages are locked, so they stay mapped until
        // `locked` is dropped.
        Ok(unsafe { RamMapping::new(base.add(gpa as usize), Box::new(locked)) })
    }
}

impl FiovPlatform for Platform {
    fn read_guest_memory(&self, gpa: u64, data: &mut [u8]) -> anyhow::Result<()> {
        Ok(self.guest_memory.read_at(gpa, data)?)
    }

    fn write_guest_memory(&self, gpa: u64, data: &[u8]) -> anyhow::Result<()> {
        Ok(self.guest_memory.write_at(gpa, data)?)
    }

    fn map_guest_ram(&self, gpa: u64, len: u64, access: AccessType) -> anyhow::Result<RamMapping> {
        let r = self.map_ram(gpa, len, access);
        let counter = if r.is_ok() {
            &self.stats.apertures_created
        } else {
            &self.stats.apertures_failed
        };
        if counter.fetch_add(1, Ordering::Relaxed) == 0 && r.is_ok() {
            tracing::info!(gpa, len, ?access, "UMED created first RAM aperture");
        }
        r
    }

    fn deliver_msi(&self, address: u64, data: u32) {
        self.msi.signal_msi(address, data);
    }

    fn signal_critical_error(&self, kind: CriticalErrorKind) {
        tracelimit::error_ratelimited!(?kind, "UMED critical error");
        self.stats.critical_errors.fetch_add(1, Ordering::Relaxed);
        // Hyper-V powers off the VM for unrecoverable errors and pauses it
        // for recoverable ones. OpenVMM has no critical pause state, so a
        // recoverable error leaves the VM running.
        if kind == CriticalErrorKind::Unrecoverable {
            self.power_request.power_request(PowerRequest::PowerOff);
        }
    }

    fn clear_critical_error(&self, kind: CriticalErrorKind) {
        tracelimit::info_ratelimited!(?kind, "UMED critical error cleared");
    }

    fn initiate_machine_check(&self, reason: &str) {
        tracelimit::error_ratelimited!(reason, "UMED requested a machine check");
        self.stats.machine_checks.fetch_add(1, Ordering::Relaxed);
        // Hyper-V injects a machine check so the guest bugchecks. OpenVMM
        // cannot inject one, so crash the VM instead.
        self.power_request
            .power_request(PowerRequest::TripleFault { vp: 0 });
    }
}

fn bar_len(mask: u64) -> u64 {
    (!mask).wrapping_add(1)
}

/// Initializes and configures a loaded or torn-down UMED, then queries its
/// capabilities, as Hyper-V does. Returns whether the UMED requires hardware.
fn initialize_umed(
    umed: &mut UmedDevice,
    platform: &Arc<Platform>,
    vm_info: &VmInformation,
    configuration: &[String],
) -> Result<(Option<FiovDeviceCapabilities>, bool), NewDeviceError> {
    umed.initialize(platform.clone(), vm_info.clone())?;
    umed.set_configuration(configuration)?;
    let hardware_required = umed.is_hardware_required()?;
    let capabilities = umed.capabilities()?;
    platform.apertures_allowed.store(
        !capabilities.is_some_and(|c| c.restricted_memory_access()),
        Ordering::Relaxed,
    );
    Ok((capabilities, hardware_required))
}

/// Builds the BAR layout from the UMED's probed BAR values.
fn device_bars(
    probed: &[u32; BAR_COUNT],
    register_mmio: &mut dyn RegisterMmioIntercept,
) -> Result<DeviceBars, NewDeviceError> {
    let mut bars = DeviceBars::new();
    let mut index = 0;
    while index < BAR_COUNT {
        let value = probed[index];
        if value == 0 {
            index += 1;
            continue;
        }
        let unsupported = NewDeviceError::UnsupportedBar {
            index,
            probed: value,
        };
        // I/O BARs are not supported.
        if value & 1 != 0 {
            return Err(unsupported);
        }
        let bar = index as u8;
        let name = format!("bar{index}");
        match (value >> 1) & 3 {
            0 => {
                let len = bar_len(u64::from(value & !0xf) | !0xffff_ffff);
                let len = u32::try_from(len).map_err(|_| unsupported)?;
                let prefetchability = if value & 8 != 0 {
                    Prefetchability::Prefetchable
                } else {
                    Prefetchability::NonPrefetchable
                };
                let region = register_mmio.new_io_region(&name, len.into());
                bars = bars.bar32(bar, len, prefetchability, BarMemoryKind::Intercept(region));
                index += 1;
            }
            2 => {
                let high = *probed.get(index + 1).ok_or(unsupported)?;
                let len = bar_len(u64::from(high) << 32 | u64::from(value & !0xf));
                // OpenVMM's 64-bit BARs are always reported as prefetchable.
                let region = register_mmio.new_io_region(&name, len);
                bars = bars.bar64(bar, len, BarMemoryKind::Intercept(region));
                index += 2;
            }
            _ => return Err(unsupported),
        }
    }
    Ok(bars)
}

impl FlexIovPciDevice {
    /// Loads and initializes the UMED and creates the PCI device.
    pub fn new(
        config: FlexIovPciDeviceConfig<'_>,
        dma_target: &DmaTarget,
        register_mmio: &mut dyn RegisterMmioIntercept,
    ) -> Result<Self, NewDeviceError> {
        let platform = Arc::new(Platform {
            guest_memory: dma_target.guest_memory().clone(),
            msi: dma_target.msi_target().clone(),
            power_request: config.power_request,
            apertures_allowed: AtomicBool::new(true),
            stats: PlatformStats::default(),
        });
        let mut vm_info = config.vm_info;
        let mut umed = UmedDevice::load(config.dll_path, config.clsid)?;
        let (mut capabilities, hardware_required) =
            initialize_umed(&mut umed, &platform, &vm_info, config.configuration)?;
        // WHP partition memory is not in VID's memory-block GPA range list,
        // so kernel-mode FlexIOV drivers cannot lock it (LockChildRange fails
        // with STATUS_VID_INVALID_CHILD_GPA_PAGE_SET). Have hardware-backed
        // UMEDs use restricted memory access, which goes through the
        // hypervisor instead. Whether hardware is needed is only known after
        // initialization, so reinitialize with the new setting.
        if hardware_required && !vm_info.restricted_memory_access {
            vm_info.restricted_memory_access = true;
            umed.teardown()?;
            let (new_capabilities, still_required) =
                initialize_umed(&mut umed, &platform, &vm_info, config.configuration)?;
            if !still_required {
                return Err(NewDeviceError::UnsupportedHardwareRequest(
                    "hardware requirement changed with restricted memory access",
                ));
            }
            capabilities = new_capabilities;
        }
        // A UMED that requires hardware must have it before reporting its
        // device details.
        let allocation = hardware_required
            .then(|| add_hardware(&umed, capabilities, config.vpci_hardware))
            .transpose()?;
        let layout = umed
            .device_details()
            .map_err(NewDeviceError::from)
            .and_then(|details| {
                tracing::info!(
                    ?details,
                    ?capabilities,
                    hardware_required,
                    restricted_memory_access = vm_info.restricted_memory_access,
                    "UMED device details"
                );
                let bars = device_bars(&details.probed_bars, register_mmio)?;
                Ok((details, bars))
            });
        let (layout, hardware) = match allocation {
            None => (layout?, None),
            Some((allocation, luids, physical_function)) => {
                let r = layout.and_then(|(details, bars)| {
                    let device = allocation
                        .create_device(&details.probed_bars)
                        .map_err(NewDeviceError::Hardware)?;
                    Ok((
                        (details, bars),
                        Some(Hardware {
                            device,
                            luids,
                            physical_function,
                        }),
                    ))
                });
                if r.is_err() {
                    begin_remove_hardware(&umed, luids);
                    end_remove_hardware(&umed, luids);
                }
                r?
            }
        };
        let (details, bars) = layout;
        let pnp = details.pnp_id;
        let cfg_space = ConfigSpaceType0Emulator::new(
            HardwareIds {
                vendor_id: pnp.vendor_id,
                device_id: pnp.device_id,
                revision_id: pnp.revision_id,
                prog_if: ProgrammingInterface(pnp.prog_if),
                sub_class: Subclass(pnp.sub_class),
                base_class: ClassCode(pnp.base_class),
                type0_sub_vendor_id: pnp.sub_vendor_id,
                type0_sub_system_id: pnp.sub_system_id,
            },
            Vec::new(),
            Vec::new(),
            bars,
        );
        Ok(Self {
            cfg_space,
            umed,
            dll_path: config.dll_path.to_owned(),
            clsid: config.clsid,
            umed_ready: true,
            running: false,
            details,
            capabilities,
            reset_count: 0,
            range_changes: 0,
            platform,
            vm_info,
            configuration: config.configuration.to_vec(),
            hardware,
        })
    }

    /// Tears down and reinitializes the UMED, as Hyper-V does on VM reset.
    /// Attached hardware is kept and added to the reinitialized UMED.
    fn reinitialize_umed(&mut self) -> Result<(), NewDeviceError> {
        self.umed_ready = false;
        self.reset_count += 1;
        if let Some(hw) = &mut self.hardware {
            begin_remove_hardware(&self.umed, hw.luids);
            hw.device.disable_mmio();
            end_remove_hardware(&self.umed, hw.luids);
        }
        if let Err(err) = self.umed.teardown() {
            tracing::warn!(
                error = &err as &dyn std::error::Error,
                "UMED teardown failed during reset"
            );
        }
        let (capabilities, hardware_required) = initialize_umed(
            &mut self.umed,
            &self.platform,
            &self.vm_info,
            &self.configuration,
        )?;
        if hardware_required != self.hardware.is_some() {
            return Err(NewDeviceError::UnsupportedHardwareRequest(
                "hardware requirement changed after reset",
            ));
        }
        if let Some(hw) = &self.hardware {
            self.umed
                .add_hardware(hw.physical_function.as_handle(), hw.luids)?;
        }
        let details = self.umed.device_details()?;
        self.capabilities = capabilities;
        // The BARs and PCI identity are fixed when the device is created.
        if details != self.details {
            tracing::error!(old = ?self.details, new = ?details, "UMED details changed");
            return Err(NewDeviceError::DetailsChanged);
        }
        self.umed_ready = true;
        tracing::info!("UMED reinitialized after reset");
        Ok(())
    }

    fn read_umed_config(&self, offset: u16) -> u32 {
        if !self.umed_ready {
            return !0;
        }
        self.umed.read_config(offset).unwrap_or_else(|err| {
            tracelimit::warn_ratelimited!(
                offset,
                error = &err as &dyn std::error::Error,
                "UMED config read failed"
            );
            !0
        })
    }

    fn write_umed_config(&self, offset: u16, value: ByteEnabledDwordWrite) {
        if !self.umed_ready {
            return;
        }
        let value = if value.is_full() {
            value.merge(0)
        } else {
            value.merge(self.read_umed_config(offset))
        };
        if let Err(err) = self.umed.write_config(offset, value) {
            tracelimit::warn_ratelimited!(
                offset,
                value,
                error = &err as &dyn std::error::Error,
                "UMED config write failed"
            );
        }
    }

    /// Maps or unmaps directly accessible hardware BAR ranges to match the
    /// command register's memory space enable.
    fn update_hardware_mmio(&mut self) {
        if self.hardware.is_none() {
            return;
        }
        let enabled = self
            .read_header(COMMAND_STATUS)
            .is_ok_and(|v| v & COMMAND_MEMORY != 0);
        let bars: Vec<_> = (0..BAR_COUNT as u8)
            .filter_map(|bar| Some((bar, self.cfg_space.bar_address(bar)?)))
            .collect();
        let Some(hw) = &mut self.hardware else {
            return;
        };
        if enabled {
            if let Err(err) = hw.device.enable_mmio(&bars) {
                tracelimit::error_ratelimited!(
                    error = err.as_ref() as &dyn std::error::Error,
                    "failed to map hardware BARs, accesses will be emulated"
                );
            }
        } else {
            hw.device.disable_mmio();
        }
    }

    fn read_header(&self, offset: u16) -> Result<u32, IoError> {
        let mut value = 0;
        match self.cfg_space.read_byte_enabled(
            offset,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
        ) {
            IoResult::Ok => Ok(value),
            IoResult::Err(err) => Err(err),
            IoResult::Defer(_) => unreachable!("config space emulator does not defer"),
        }
    }
}

impl ChangeDeviceState for FlexIovPciDevice {
    fn start(&mut self) {
        if self.running || !self.umed_ready {
            return;
        }
        match self.umed.start() {
            Ok(()) => self.running = true,
            Err(err) => tracing::error!(
                error = &err as &dyn std::error::Error,
                "failed to start UMED"
            ),
        }
    }

    async fn stop(&mut self) {
        if !std::mem::take(&mut self.running) {
            return;
        }
        if let Err(err) = self.umed.stop() {
            tracing::error!(
                error = &err as &dyn std::error::Error,
                "failed to stop UMED"
            );
        }
    }

    async fn reset(&mut self) {
        assert!(!self.running, "reset while running");
        self.cfg_space.reset();
        // Like Hyper-V, re-create the emulator state rather than relying on
        // the UMED to reset itself. If that fails the device is unusable, so
        // power off the VM, as a failed Hyper-V device reset would.
        if let Err(err) = self.reinitialize_umed() {
            tracing::error!(
                error = &err as &dyn std::error::Error,
                "failed to reinitialize UMED after reset, powering off"
            );
            self.platform
                .power_request
                .power_request(PowerRequest::PowerOff);
        }
    }

    async fn teardown(mut self) {
        self.stop().await;
        if let Some(hw) = self.hardware.take() {
            begin_remove_hardware(&self.umed, hw.luids);
            // Unmaps, powers down, and releases the hardware.
            drop(hw.device);
            end_remove_hardware(&self.umed, hw.luids);
        }
        if let Err(err) = self.umed.teardown() {
            tracing::error!(
                error = &err as &dyn std::error::Error,
                "UMED teardown failed"
            );
        }
    }
}

impl ChipsetDevice for FlexIovPciDevice {
    fn supports_mmio(&mut self) -> Option<&mut dyn MmioIntercept> {
        Some(self)
    }

    fn supports_pci(&mut self) -> Option<&mut dyn PciConfigSpace> {
        Some(self)
    }
}

impl MmioIntercept for FlexIovPciDevice {
    fn mmio_read(&mut self, addr: u64, data: &mut [u8]) -> IoResult {
        let Some((bar, offset)) = self.cfg_space.find_bar(addr) else {
            return IoResult::Err(IoError::InvalidRegister);
        };
        if !self.umed_ready {
            data.fill(!0);
            return IoResult::Ok;
        }
        if let Some(hw) = &mut self.hardware {
            if hw.device.mmio_read(bar, offset, data) {
                return IoResult::Ok;
            }
        }
        if let Err(err) = self.umed.read_bar(BarSelector::Bar(bar), offset, data) {
            tracelimit::warn_ratelimited!(
                bar,
                offset,
                error = &err as &dyn std::error::Error,
                "UMED BAR read failed"
            );
            data.fill(!0);
        }
        IoResult::Ok
    }

    fn mmio_write(&mut self, addr: u64, data: &[u8]) -> IoResult {
        let Some((bar, offset)) = self.cfg_space.find_bar(addr) else {
            return IoResult::Err(IoError::InvalidRegister);
        };
        if !self.umed_ready {
            return IoResult::Ok;
        }
        if let Some(hw) = &mut self.hardware {
            if hw.device.mmio_write(bar, offset, data) {
                return IoResult::Ok;
            }
        }
        if let Err(err) = self.umed.write_bar(BarSelector::Bar(bar), offset, data) {
            tracelimit::warn_ratelimited!(
                bar,
                offset,
                error = &err as &dyn std::error::Error,
                "UMED BAR write failed"
            );
        }
        IoResult::Ok
    }
}

impl PciConfigSpace for FlexIovPciDevice {
    fn pci_cfg_read(&mut self, offset: u16, mut value: ByteEnabledDwordRead<'_>) -> IoResult {
        let v = match offset {
            COMMAND_STATUS => {
                let header = match self.read_header(offset) {
                    Ok(v) => v,
                    Err(err) => return IoResult::Err(err),
                };
                // Command from the local emulator, status from the UMED.
                (header & 0xffff) | (self.read_umed_config(offset) & 0xffff_0000)
            }
            CAPABILITIES_PTR => self.read_umed_config(offset) & 0xff,
            HEADER_END.. => self.read_umed_config(offset),
            _ => match self.read_header(offset) {
                Ok(v) => v,
                Err(err) => return IoResult::Err(err),
            },
        };
        value.set(v);
        IoResult::Ok
    }

    fn pci_cfg_write(&mut self, offset: u16, value: ByteEnabledDwordWrite) -> IoResult {
        match offset {
            COMMAND_STATUS => {
                // Toggling memory space enable maps or unmaps the BARs. Tell
                // the UMED, as Hyper-V does when it pauses VPs for an MMIO
                // range change.
                let range_change = self.umed_ready
                    && match self.read_header(offset) {
                        Ok(current) => (current ^ value.merge(current)) & COMMAND_MEMORY != 0,
                        Err(_) => false,
                    };
                if range_change {
                    self.range_changes += 1;
                    if let Err(err) = self.umed.begin_range_change() {
                        tracelimit::warn_ratelimited!(
                            error = &err as &dyn std::error::Error,
                            "UMED range change begin failed"
                        );
                    }
                }
                // The UMED tracks the command register (memory decode, bus
                // master) and owns the status register.
                self.write_umed_config(offset, value);
                let r = self.cfg_space.write_byte_enabled(offset, value);
                if range_change {
                    self.update_hardware_mmio();
                    if let Err(err) = self.umed.end_range_change() {
                        tracelimit::warn_ratelimited!(
                            error = &err as &dyn std::error::Error,
                            "UMED range change end failed"
                        );
                    }
                }
                r
            }
            HEADER_END.. => {
                self.write_umed_config(offset, value);
                IoResult::Ok
            }
            _ => self.cfg_space.write_byte_enabled(offset, value),
        }
    }
}

impl SaveRestore for FlexIovPciDevice {
    type SavedState = SavedStateNotSupported;

    fn save(&mut self) -> Result<Self::SavedState, SaveError> {
        Err(SaveError::NotSupported)
    }

    fn restore(&mut self, state: Self::SavedState) -> Result<(), RestoreError> {
        match state {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use test_with_tracing::test;

    fn platform() -> (Platform, Arc<Mutex<Vec<PowerRequest>>>) {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let platform = Platform {
            guest_memory: GuestMemory::empty(),
            msi: MsiTarget::disconnected(),
            power_request: {
                let requests = requests.clone();
                (move |req| requests.lock().push(req)).into()
            },
            apertures_allowed: AtomicBool::new(true),
            stats: PlatformStats::default(),
        };
        (platform, requests)
    }

    #[test]
    fn critical_errors_drive_power_requests() {
        let (platform, requests) = platform();
        platform.signal_critical_error(CriticalErrorKind::Recoverable);
        platform.clear_critical_error(CriticalErrorKind::Recoverable);
        platform.signal_critical_error(CriticalErrorKind::Unknown(7));
        assert!(requests.lock().is_empty());

        platform.signal_critical_error(CriticalErrorKind::Unrecoverable);
        platform.initiate_machine_check("test");
        assert_eq!(
            *requests.lock(),
            [PowerRequest::PowerOff, PowerRequest::TripleFault { vp: 0 }]
        );
        let stats = &platform.stats;
        assert_eq!(stats.critical_errors.load(Ordering::Relaxed), 3);
        assert_eq!(stats.machine_checks.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn restricted_umed_gets_no_apertures() {
        let (platform, _) = platform();
        platform.apertures_allowed.store(false, Ordering::Relaxed);
        let err = platform
            .map_guest_ram(0, 0x1000, AccessType::Write)
            .err()
            .unwrap();
        assert!(err.to_string().contains("restricted"), "{err:#}");
        assert_eq!(platform.stats.apertures_failed.load(Ordering::Relaxed), 1);
    }
}
