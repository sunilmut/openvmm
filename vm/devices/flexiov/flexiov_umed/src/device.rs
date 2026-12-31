// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Loading and driving a UMED through `IFiovDevice`.

// UNSAFETY: Loading the UMED DLL and calling its COM interfaces.
#![expect(unsafe_code)]

use crate::FiovPlatform;
use crate::VmInformation;
use crate::bindings::IFiovDevice;
use crate::bindings::IFiovDevice2;
use crate::bindings::IFiovDevice3;
use crate::bindings::VPCI_PNP_ID;
use crate::platform::new_platform_services;
use guid::Guid;
use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::BorrowedHandle;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use thiserror::Error;
use windows::Win32::Foundation::E_NOTIMPL;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Foundation::LUID;
use windows::Win32::System::Com::IClassFactory;
use windows::Win32::System::Com::SAFEARRAY;
use windows::Win32::System::LibraryLoader::GetProcAddress;
use windows::Win32::System::LibraryLoader::LOAD_LIBRARY_SEARCH_DEFAULT_DIRS;
use windows::Win32::System::LibraryLoader::LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR;
use windows::Win32::System::LibraryLoader::LoadLibraryExW;
use windows::Win32::System::Ole::SafeArrayCreateVector;
use windows::Win32::System::Ole::SafeArrayDestroy;
use windows::Win32::System::Ole::SafeArrayGetElement;
use windows::Win32::System::Ole::SafeArrayGetUBound;
use windows::Win32::System::Ole::SafeArrayPutElement;
use windows::Win32::System::Variant::VARENUM;
use windows::Win32::System::Variant::VT_BSTR;
use windows::Win32::System::Variant::VT_UI4;
use windows_core::BOOL;
use windows_core::BSTR;
use windows_core::GUID;
use windows_core::HRESULT;
use windows_core::HSTRING;
use windows_core::Interface;
use windows_core::PCSTR;

/// Number of BARs in a type 0 PCI header.
pub const BAR_COUNT: usize = 6;

/// Maximum length of a single intercepted BAR access.
const MAX_BAR_ACCESS: usize = 8;

/// Maximum size of a hardware request's configuration, as in Hyper-V.
const MAX_HARDWARE_CONFIG: usize = 0x1000;

/// An error from a UMED operation.
#[derive(Debug, Error)]
pub enum UmedError {
    /// The UMED DLL could not be loaded.
    #[error("failed to load UMED module {}", path.display())]
    Load {
        /// The DLL path.
        path: PathBuf,
        /// The underlying error.
        #[source]
        err: windows_core::Error,
    },
    /// The UMED DLL does not export `DllGetClassObject`.
    #[error("UMED module does not export DllGetClassObject")]
    MissingEntryPoint,
    /// The UMED class could not be instantiated.
    #[error("failed to create UMED instance")]
    Create(#[source] windows_core::Error),
    /// A UMED method returned a failure.
    #[error("UMED {method} failed")]
    Call {
        /// The `IFiovDevice` method name.
        method: &'static str,
        /// The underlying error.
        #[source]
        err: windows_core::Error,
    },
    /// The UMED returned malformed output.
    #[error("UMED {method} returned malformed output")]
    MalformedOutput {
        /// The `IFiovDevice` method name.
        method: &'static str,
    },
    /// A BAR access length was not between 1 and 8 bytes.
    #[error("invalid BAR access length {0}")]
    InvalidAccessLength(usize),
}

fn call(method: &'static str, hr: HRESULT) -> Result<(), UmedError> {
    hr.ok().map_err(|err| UmedError::Call { method, err })
}

/// Like [`call`], but treats `E_NOTIMPL` as success for notifications that
/// a UMED may ignore.
fn optional_call(method: &'static str, hr: HRESULT) -> Result<(), UmedError> {
    if hr == E_NOTIMPL {
        return Ok(());
    }
    call(method, hr)
}

/// The PCI identity reported by `GetVirtualDeviceDetails`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct PnpId {
    /// Vendor ID.
    pub vendor_id: u16,
    /// Device ID.
    pub device_id: u16,
    /// Revision ID.
    pub revision_id: u8,
    /// Programming interface.
    pub prog_if: u8,
    /// Subclass code.
    pub sub_class: u8,
    /// Base class code.
    pub base_class: u8,
    /// Subsystem vendor ID.
    pub sub_vendor_id: u16,
    /// Subsystem ID.
    pub sub_system_id: u16,
}

/// The virtual device layout reported by `GetVirtualDeviceDetails`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct DeviceDetails {
    /// The PCI identity.
    pub pnp_id: PnpId,
    /// The value read back from each BAR after writing all ones, encoding
    /// each BAR's size and type.
    pub probed_bars: [u32; BAR_COUNT],
}

/// `FIOV_DEVICE_CAPABILITIES`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct FiovDeviceCapabilities(pub u32);

impl FiovDeviceCapabilities {
    /// The kernel mode provider exposes SR-IOV rather than FlexIOV.
    pub fn sriov_provider(&self) -> bool {
        self.0 & (1 << 2) != 0
    }

    /// The UMED can run without arbitrary-duration guest memory apertures.
    pub fn restricted_memory_access(&self) -> bool {
        self.0 & (1 << 14) != 0
    }
}

/// Hardware requested by a UMED through `GetRequestedHardware`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareRequest {
    /// The FlexIOV provider (PF driver interface) to allocate from.
    pub provider: Guid,
    /// The maximum number of resources the UMED can use.
    pub max_resources: u32,
    /// The number of resources the UMED requests.
    pub resources: u32,
    /// Provider-specific allocation configuration.
    pub config: Vec<u8>,
}

/// The physical function and virtual function backing a device, identified
/// by the LUIDs that the VPCI stack assigned to them.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct HardwareLuids {
    /// The physical function LUID.
    pub pf: u64,
    /// The virtual function LUID.
    pub vf: u64,
}

fn luid(value: u64) -> LUID {
    LUID {
        LowPart: value as u32,
        HighPart: (value >> 32) as i32,
    }
}

impl HardwareLuids {
    fn pf_luid(&self) -> LUID {
        luid(self.pf)
    }

    fn vf_luid(&self) -> LUID {
        luid(self.vf)
    }
}

/// A BAR selected for an intercepted access.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum BarSelector {
    /// A BAR, by index (0 through 5).
    Bar(u8),
    /// The expansion ROM BAR.
    Rom,
}

impl BarSelector {
    fn raw(self) -> u32 {
        match self {
            Self::Bar(n) => n.into(),
            Self::Rom => 6,
        }
    }
}

/// An owned `SAFEARRAY` destroyed on drop.
struct SafeArray(*mut SAFEARRAY);

impl SafeArray {
    fn new_vector(vt: VARENUM, len: usize) -> Self {
        let len = u32::try_from(len).expect("SAFEARRAY length overflow");
        // SAFETY: creating a new vector has no preconditions.
        let psa = unsafe { SafeArrayCreateVector(vt, 0, len) };
        assert!(!psa.is_null(), "SAFEARRAY allocation failed");
        Self(psa)
    }

    fn of_strings(strings: &[impl AsRef<str>]) -> Self {
        let array = Self::new_vector(VT_BSTR, strings.len());
        for (i, s) in strings.iter().enumerate() {
            let bstr = BSTR::from(s.as_ref());
            let index = i32::try_from(i).unwrap();
            // SAFETY: `array` is a VT_BSTR vector containing `index`. For
            // VT_BSTR the element pointer is the BSTR itself, which is copied.
            unsafe { SafeArrayPutElement(array.0, &index, bstr.as_ptr().cast()) }
                .expect("SAFEARRAY element allocation failed");
        }
        array
    }

    fn read_u32s<const N: usize>(&self) -> Option<[u32; N]> {
        if self.0.is_null() {
            return None;
        }
        // SAFETY: `self.0` is a valid SAFEARRAY.
        let ubound = unsafe { SafeArrayGetUBound(self.0, 1) }.ok()?;
        if usize::try_from(ubound).ok()? + 1 < N {
            return None;
        }
        let mut out = [0u32; N];
        for (i, v) in out.iter_mut().enumerate() {
            let index = i32::try_from(i).unwrap();
            // SAFETY: `index` is in bounds and `v` is a valid u32 out
            // pointer. Element type mismatches fail with an error.
            unsafe { SafeArrayGetElement(self.0, &index, std::ptr::from_mut(v).cast()) }.ok()?;
        }
        Some(out)
    }
}

impl Drop for SafeArray {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the array is owned and not used after this.
            let _ = unsafe { SafeArrayDestroy(self.0) };
        }
    }
}

type DllGetClassObjectFn =
    unsafe extern "system" fn(*const GUID, *const GUID, *mut *mut c_void) -> HRESULT;

/// A loaded FlexIOV user mode emulator (UMED) instance.
pub struct UmedDevice {
    device: IFiovDevice,
    device3: Option<IFiovDevice3>,
    initialized: bool,
}

// SAFETY: UMEDs are free-threaded in-process COM servers; vmwp calls them
// from arbitrary threads, so their interface pointers may move across
// threads.
unsafe impl Send for UmedDevice {}

impl UmedDevice {
    /// Loads the UMED DLL at `path` and creates an instance of `clsid`.
    ///
    /// The DLL does not need to be COM registered. It is never unloaded,
    /// since UMEDs may leave worker threads running inside it.
    pub fn load(path: &Path, clsid: Guid) -> Result<Self, UmedError> {
        let wide = HSTRING::from(path.as_os_str());
        // SAFETY: loading a DLL runs its initialization code; the caller
        // trusts the UMED.
        let module = unsafe {
            LoadLibraryExW(
                &wide,
                None,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
            )
        }
        .map_err(|err| UmedError::Load {
            path: path.to_owned(),
            err,
        })?;

        // SAFETY: `module` is a valid module handle.
        let proc = unsafe { GetProcAddress(module, PCSTR(c"DllGetClassObject".as_ptr().cast())) }
            .ok_or(UmedError::MissingEntryPoint)?;
        // SAFETY: `DllGetClassObject` has this signature by COM contract.
        let get_class_object: DllGetClassObjectFn = unsafe { std::mem::transmute(proc) };

        let clsid_raw = GUID::from(clsid);
        let mut factory: Option<IClassFactory> = None;
        // SAFETY: the out pointer receives an `IClassFactory` reference,
        // matching the requested IID.
        unsafe {
            get_class_object(
                &clsid_raw,
                &IClassFactory::IID,
                std::ptr::from_mut(&mut factory).cast(),
            )
        }
        .ok()
        .map_err(UmedError::Create)?;
        let factory = factory.ok_or(UmedError::Create(windows_core::Error::empty()))?;
        // SAFETY: no aggregation.
        let device: IFiovDevice =
            unsafe { factory.CreateInstance(None) }.map_err(UmedError::Create)?;
        let device3 = device.cast::<IFiovDevice3>().ok();
        tracing::info!(
            path = %path.display(),
            %clsid,
            device3 = device3.is_some(),
            "loaded UMED"
        );
        Ok(Self {
            device,
            device3,
            initialized: false,
        })
    }

    /// Initializes the UMED with the VM platform services.
    pub fn initialize(
        &mut self,
        platform: Arc<dyn FiovPlatform>,
        info: VmInformation,
    ) -> Result<(), UmedError> {
        let services = new_platform_services(platform, info);
        // SAFETY: `services` is a valid IUnknown; the UMED takes its own
        // references.
        call("Initialize", unsafe {
            self.device.Initialize(services.as_raw())
        })?;
        self.initialized = true;
        Ok(())
    }

    /// Sets the UMED configuration strings.
    pub fn set_configuration(&self, configuration: &[impl AsRef<str>]) -> Result<(), UmedError> {
        let array = SafeArray::of_strings(configuration);
        // SAFETY: `array` is a valid VT_BSTR SAFEARRAY that outlives the call.
        call("SetConfiguration", unsafe {
            self.device.SetConfiguration(array.0)
        })
    }

    /// Returns whether the UMED requires hardware to be allocated.
    pub fn is_hardware_required(&self) -> Result<bool, UmedError> {
        let mut required = BOOL(0);
        // SAFETY: `required` is a valid out pointer.
        call("IsHardwareRequired", unsafe {
            self.device.IsHardwareRequired(&mut required)
        })?;
        Ok(required.as_bool())
    }

    /// Returns the UMED capabilities, if it implements `IFiovDevice2`.
    pub fn capabilities(&self) -> Result<Option<FiovDeviceCapabilities>, UmedError> {
        let Ok(device2) = self.device.cast::<IFiovDevice2>() else {
            return Ok(None);
        };
        let mut caps = 0;
        // SAFETY: `caps` is a valid out pointer for the 32-bit bitfield.
        call("GetVirtualDeviceCapabilities", unsafe {
            device2.GetVirtualDeviceCapabilities(&mut caps)
        })?;
        Ok(Some(FiovDeviceCapabilities(caps)))
    }

    /// Returns the PCI identity and BAR layout of the virtual device.
    pub fn device_details(&self) -> Result<DeviceDetails, UmedError> {
        const METHOD: &str = "GetVirtualDeviceDetails";
        let mut pnp = VPCI_PNP_ID::default();
        let mut bars = SafeArray::new_vector(VT_UI4, BAR_COUNT);
        // SAFETY: `pnp` is a valid out pointer and `bars` holds a VT_UI4
        // vector of `BAR_COUNT` elements that the callee may fill in or
        // replace.
        call(METHOD, unsafe {
            self.device.GetVirtualDeviceDetails(&mut pnp, &mut bars.0)
        })?;
        let probed_bars = bars
            .read_u32s()
            .ok_or(UmedError::MalformedOutput { method: METHOD })?;
        Ok(DeviceDetails {
            pnp_id: PnpId {
                vendor_id: pnp.VendorID,
                device_id: pnp.DeviceID,
                revision_id: pnp.RevisionID,
                prog_if: pnp.ProgIf,
                sub_class: pnp.SubClass,
                base_class: pnp.BaseClass,
                sub_vendor_id: pnp.SubVendorID,
                sub_system_id: pnp.SubSystemID,
            },
            probed_bars,
        })
    }

    /// Returns the `index`th hardware request, or `None` once the UMED has
    /// no more requests.
    pub fn requested_hardware(&self, index: u32) -> Result<Option<HardwareRequest>, UmedError> {
        let mut config = vec![0u8; MAX_HARDWARE_CONFIG];
        let mut config_len = MAX_HARDWARE_CONFIG as u32;
        let mut provider = GUID::zeroed();
        let mut max_resources = 0;
        let mut resources = 0;
        // SAFETY: all out pointers are valid, and `config` holds
        // `config_len` bytes.
        call("GetRequestedHardware", unsafe {
            self.device.GetRequestedHardware(
                index,
                &mut config_len,
                &mut provider,
                &mut max_resources,
                &mut resources,
                config.as_mut_ptr().cast(),
            )
        })?;
        if provider == GUID::zeroed() {
            return Ok(None);
        }
        let config_len = config_len as usize;
        if config_len > config.len() {
            return Err(UmedError::MalformedOutput {
                method: "GetRequestedHardware",
            });
        }
        config.truncate(config_len);
        Ok(Some(HardwareRequest {
            provider: provider.into(),
            max_resources,
            resources,
            config,
        }))
    }

    /// Gives the UMED a handle to the physical device that owns the
    /// allocated virtual function.
    pub fn add_hardware(
        &self,
        device: BorrowedHandle<'_>,
        hardware: HardwareLuids,
    ) -> Result<(), UmedError> {
        let mut pf = hardware.pf_luid();
        let mut vf = hardware.vf_luid();
        // SAFETY: `device` is a valid handle for the duration of the call,
        // and the LUID pointers are valid. The UMED duplicates the handle
        // if it needs to keep it.
        call("AddHardwareToDevice", unsafe {
            self.device
                .AddHardwareToDevice(HANDLE(device.as_raw_handle()), &mut pf, &mut vf)
        })
    }

    /// Notifies the UMED that the hardware is about to be removed.
    pub fn notify_begin_remove(&self, hardware: HardwareLuids) -> Result<(), UmedError> {
        // SAFETY: no pointer arguments.
        optional_call("NotifyBeginDeviceRemove", unsafe {
            self.device
                .NotifyBeginDeviceRemove(hardware.pf_luid(), hardware.vf_luid())
        })
    }

    /// Waits for the UMED to stop using the hardware.
    pub fn wait_for_remove(&self, hardware: HardwareLuids) -> Result<(), UmedError> {
        // SAFETY: no pointer arguments.
        optional_call("WaitForDeviceToRemove", unsafe {
            self.device
                .WaitForDeviceToRemove(hardware.pf_luid(), hardware.vf_luid())
        })
    }

    /// Notifies the UMED that the hardware has been removed.
    pub fn notify_removed(&self, hardware: HardwareLuids) -> Result<(), UmedError> {
        // SAFETY: no pointer arguments.
        optional_call("NotifyDeviceRemoved", unsafe {
            self.device
                .NotifyDeviceRemoved(hardware.pf_luid(), hardware.vf_luid())
        })
    }

    /// Starts device emulation.
    pub fn start(&self) -> Result<(), UmedError> {
        match &self.device3 {
            // SAFETY: no pointer arguments.
            Some(d) => call("StartEx", unsafe { d.StartEx(0) }),
            // SAFETY: no pointer arguments.
            None => call("Start", unsafe { self.device.Start() }),
        }
    }

    /// Stops device emulation.
    pub fn stop(&self) -> Result<(), UmedError> {
        match &self.device3 {
            // SAFETY: no pointer arguments.
            Some(d) => call("StopEx", unsafe { d.StopEx(0) }),
            // SAFETY: no pointer arguments.
            None => call("Stop", unsafe { self.device.Stop() }),
        }
    }

    /// Reads from an intercepted BAR. `data` must be 1 to 8 bytes long.
    pub fn read_bar(
        &self,
        bar: BarSelector,
        offset: u64,
        data: &mut [u8],
    ) -> Result<(), UmedError> {
        if data.is_empty() || data.len() > MAX_BAR_ACCESS {
            return Err(UmedError::InvalidAccessLength(data.len()));
        }
        // SAFETY: `data` is valid for writes of its length.
        call("ReadInterceptedBar", unsafe {
            self.device
                .ReadInterceptedBar(bar.raw(), offset, data.len() as u64, data.as_mut_ptr())
        })
    }

    /// Writes to an intercepted BAR. `data` must be 1 to 8 bytes long.
    pub fn write_bar(&self, bar: BarSelector, offset: u64, data: &[u8]) -> Result<(), UmedError> {
        if data.is_empty() || data.len() > MAX_BAR_ACCESS {
            return Err(UmedError::InvalidAccessLength(data.len()));
        }
        // SAFETY: `data` is valid for reads of its length.
        call("WriteInterceptedBar", unsafe {
            self.device
                .WriteInterceptedBar(bar.raw(), offset, data.len() as u64, data.as_ptr())
        })
    }

    /// Reads a dword of configuration space.
    pub fn read_config(&self, offset: u16) -> Result<u32, UmedError> {
        let mut value = 0;
        // SAFETY: `value` is a valid out pointer.
        call("ReadConfigSpace", unsafe {
            self.device.ReadConfigSpace(offset.into(), &mut value)
        })?;
        Ok(value)
    }

    /// Writes a dword of configuration space.
    pub fn write_config(&self, offset: u16, value: u32) -> Result<(), UmedError> {
        // SAFETY: no pointer arguments.
        call("WriteConfigSpace", unsafe {
            self.device.WriteConfigSpace(offset.into(), value)
        })
    }

    /// Notifies the UMED that the device's BAR mappings are about to change.
    /// Guest MMIO to the device is blocked until [`Self::end_range_change`].
    pub fn begin_range_change(&self) -> Result<(), UmedError> {
        // SAFETY: no pointer arguments.
        optional_call("VpsPausedForRangeChangeBegin", unsafe {
            self.device.VpsPausedForRangeChangeBegin()
        })
    }

    /// Notifies the UMED that the device's BAR mappings finished changing.
    pub fn end_range_change(&self) -> Result<(), UmedError> {
        // SAFETY: no pointer arguments.
        optional_call("VpsPausedForRangeChangeEnd", unsafe {
            self.device.VpsPausedForRangeChangeEnd()
        })
    }

    /// Tears down the UMED, releasing its resources.
    pub fn teardown(&mut self) -> Result<(), UmedError> {
        if !std::mem::take(&mut self.initialized) {
            return Ok(());
        }
        // SAFETY: no pointer arguments.
        call("Teardown", unsafe { self.device.Teardown() })
    }
}

impl Drop for UmedDevice {
    fn drop(&mut self) {
        if let Err(err) = self.teardown() {
            tracing::warn!(
                error = &err as &dyn std::error::Error,
                "UMED teardown failed"
            );
        }
    }
}
