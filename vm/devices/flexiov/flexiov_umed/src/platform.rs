// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The VM platform services object passed to `IFiovDevice::Initialize`.

// UNSAFETY: Implementing COM interfaces that write through caller pointers.
#![expect(unsafe_code)]
// The `#[implement]` expansion casts references to raw pointers.
#![expect(clippy::ref_as_ptr)]

use crate::bindings::IVmFiovGuestMemoryAccess;
use crate::bindings::IVmFiovGuestMemoryAccess_Impl;
use crate::bindings::IVmFiovGuestMsiAccess;
use crate::bindings::IVmFiovGuestMsiAccess_Impl;
use crate::bindings::IVmFiovPowerServices;
use crate::bindings::IVmFiovPowerServices_Impl;
use crate::bindings::IVmFiovVirtualMachineInformation;
use crate::bindings::IVmFiovVirtualMachineInformation_Impl;
use crate::bindings::vm_property;
use guestmem::AccessType;
use guid::Guid;
use std::ffi::c_void;
use std::sync::Arc;
use windows::Win32::Foundation::E_INVALIDARG;
use windows::Win32::Foundation::E_NOTIMPL;
use windows::Win32::Foundation::E_POINTER;
use windows::Win32::Foundation::S_OK;
use windows_core::BOOL;
use windows_core::BSTR;
use windows_core::GUID;
use windows_core::HRESULT;
use windows_core::IUnknown;
use windows_core::Interface;
use windows_core::implement;

/// Severity of a critical error reported by a UMED.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum CriticalErrorKind {
    /// `FiovNoError`.
    None,
    /// `FiovRecoverableError`.
    Recoverable,
    /// `FiovUnrecoverableError`.
    Unrecoverable,
    /// A value not defined by the interface.
    Unknown(u32),
}

impl From<u32> for CriticalErrorKind {
    fn from(value: u32) -> Self {
        match value {
            0 => Self::None,
            1 => Self::Recoverable,
            2 => Self::Unrecoverable,
            n => Self::Unknown(n),
        }
    }
}

/// A host mapping of a guest RAM range, returned by
/// [`FiovPlatform::map_guest_ram`]. The range stays mapped and pinned until
/// this is dropped.
pub struct RamMapping {
    ptr: *mut u8,
    _owner: Box<dyn Send + Sync>,
}

// SAFETY: the pointer refers to guest RAM that may be accessed from any
// thread; `owner` keeps it mapped.
unsafe impl Send for RamMapping {}
// SAFETY: see above.
unsafe impl Sync for RamMapping {}

impl RamMapping {
    /// Creates a mapping for `ptr`, which stays valid while `owner` is alive.
    ///
    /// # Safety
    ///
    /// `ptr` must be valid for reads (and writes, if write access was
    /// requested) of the mapped length, from any thread, until `owner` is
    /// dropped.
    pub unsafe fn new(ptr: *mut u8, owner: Box<dyn Send + Sync>) -> Self {
        Self { ptr, _owner: owner }
    }

    /// Returns the host address of the start of the range.
    pub fn as_ptr(&self) -> *mut u8 {
        self.ptr
    }
}

/// VM services a UMED calls back into.
///
/// Methods may be called concurrently from arbitrary UMED threads.
pub trait FiovPlatform: Send + Sync {
    /// Reads guest physical memory.
    fn read_guest_memory(&self, gpa: u64, data: &mut [u8]) -> anyhow::Result<()>;
    /// Writes guest physical memory.
    fn write_guest_memory(&self, gpa: u64, data: &[u8]) -> anyhow::Result<()>;
    /// Maps and pins `len` bytes of guest RAM at `gpa` for direct access, for
    /// `CreateRamApertureFromByteRange`.
    ///
    /// `access` is advisory: a read-only mapping is not guaranteed to fault
    /// on writes, since the UMED is trusted in-process code.
    fn map_guest_ram(&self, gpa: u64, len: u64, access: AccessType) -> anyhow::Result<RamMapping> {
        let _ = (gpa, len, access);
        anyhow::bail!("RAM apertures are not supported")
    }
    /// Delivers an MSI to the guest.
    fn deliver_msi(&self, address: u64, data: u32);
    /// Returns whether the VM handles critical errors reported by the UMED.
    fn critical_error_handling_enabled(&self) -> bool {
        false
    }
    /// Reports that the device entered a critical error state.
    fn signal_critical_error(&self, kind: CriticalErrorKind);
    /// Reports that a previously signaled critical error was cleared.
    fn clear_critical_error(&self, kind: CriticalErrorKind);
    /// Requests that a machine check be injected into the guest.
    fn initiate_machine_check(&self, reason: &str);
}

/// VM metadata exposed through `IVmFiovVirtualMachineInformation`.
#[derive(Debug, Clone)]
pub struct VmInformation {
    /// The VM name. Azure sets this to the container ID.
    pub name: String,
    /// The VM ID.
    pub vm_id: Guid,
    /// The number of virtual processors.
    pub processor_count: u32,
    /// The device instance ID (VSID) of this FlexIOV device.
    pub device_instance_id: Guid,
    /// Whether the device is assigned to VTL2.
    pub assigned_to_hcl: bool,
    /// Whether the UMED must access guest memory only through
    /// `ReadRamBytes`/`WriteRamBytes` rather than apertures.
    pub restricted_memory_access: bool,
    /// The VM configuration version (bits 8-15 major, bits 0-7 minor).
    pub vm_version: Option<u64>,
}

/// Creates the platform services object for `IFiovDevice::Initialize`.
pub(crate) fn new_platform_services(
    platform: Arc<dyn FiovPlatform>,
    info: VmInformation,
) -> IUnknown {
    PlatformServices { platform, info }.into()
}

#[implement(
    IVmFiovGuestMemoryAccess,
    IVmFiovGuestMsiAccess,
    IVmFiovPowerServices,
    IVmFiovVirtualMachineInformation
)]
struct PlatformServices {
    platform: Arc<dyn FiovPlatform>,
    info: VmInformation,
}

/// The COM object returned for a RAM aperture. Releasing the last reference
/// unmaps the range.
#[implement]
struct RamAperture {
    _mapping: RamMapping,
}

fn buffer_len(byte_count: u64) -> Result<usize, HRESULT> {
    usize::try_from(byte_count).map_err(|_| E_INVALIDARG)
}

impl IVmFiovGuestMemoryAccess_Impl for PlatformServices_Impl {
    unsafe fn CreateRamApertureFromByteRange(
        &self,
        gpa: u64,
        byte_count: u64,
        write_protected: BOOL,
        map_address: *mut *mut c_void,
        aperture: *mut *mut c_void,
    ) -> HRESULT {
        if map_address.is_null() || aperture.is_null() {
            return E_POINTER;
        }
        if byte_count == 0 {
            return E_INVALIDARG;
        }
        let access = if write_protected.as_bool() {
            AccessType::Read
        } else {
            AccessType::Write
        };
        let mapping = match self.platform.map_guest_ram(gpa, byte_count, access) {
            Ok(mapping) => mapping,
            Err(err) => {
                tracelimit::warn_ratelimited!(
                    gpa,
                    byte_count,
                    error = err.as_ref() as &dyn std::error::Error,
                    "UMED RAM aperture failed"
                );
                return E_INVALIDARG;
            }
        };
        let ptr = mapping.as_ptr();
        let token: IUnknown = RamAperture { _mapping: mapping }.into();
        // SAFETY: both out pointers are non-null and provided by the caller,
        // which takes ownership of the aperture reference.
        unsafe {
            map_address.write(ptr.cast());
            aperture.write(token.into_raw());
        }
        S_OK
    }

    unsafe fn ReadRamBytes(&self, gpa: u64, byte_count: u64, buffer: *mut u8) -> HRESULT {
        let len = match buffer_len(byte_count) {
            Ok(len) => len,
            Err(hr) => return hr,
        };
        if len == 0 {
            return S_OK;
        }
        if buffer.is_null() {
            return E_POINTER;
        }
        // SAFETY: the caller guarantees `buffer` is valid for writes of
        // `byte_count` bytes for the duration of the call.
        let data = unsafe { std::slice::from_raw_parts_mut(buffer, len) };
        match self.platform.read_guest_memory(gpa, data) {
            Ok(()) => S_OK,
            Err(err) => {
                tracing::warn!(
                    gpa,
                    byte_count,
                    error = err.as_ref() as &dyn std::error::Error,
                    "UMED guest memory read failed"
                );
                E_INVALIDARG
            }
        }
    }

    unsafe fn WriteRamBytes(&self, gpa: u64, byte_count: u64, buffer: *const u8) -> HRESULT {
        let len = match buffer_len(byte_count) {
            Ok(len) => len,
            Err(hr) => return hr,
        };
        if len == 0 {
            return S_OK;
        }
        if buffer.is_null() {
            return E_POINTER;
        }
        // SAFETY: the caller guarantees `buffer` is valid for reads of
        // `byte_count` bytes for the duration of the call.
        let data = unsafe { std::slice::from_raw_parts(buffer, len) };
        match self.platform.write_guest_memory(gpa, data) {
            Ok(()) => S_OK,
            Err(err) => {
                tracing::warn!(
                    gpa,
                    byte_count,
                    error = err.as_ref() as &dyn std::error::Error,
                    "UMED guest memory write failed"
                );
                E_INVALIDARG
            }
        }
    }

    unsafe fn CreateRamNotification(
        &self,
        gpa: u64,
        page_count: u32,
        _notify_reads: BOOL,
        _notify_writes: BOOL,
    ) -> HRESULT {
        tracing::warn!(
            gpa,
            page_count,
            "UMED requested unsupported RAM notification"
        );
        E_NOTIMPL
    }

    unsafe fn ClearRamNotification(&self, _gpa: u64) -> HRESULT {
        E_NOTIMPL
    }
}

impl IVmFiovGuestMsiAccess_Impl for PlatformServices_Impl {
    unsafe fn DeliverInterrupt(&self, address: u64, data: u32) -> HRESULT {
        self.platform.deliver_msi(address, data);
        S_OK
    }
}

impl IVmFiovPowerServices_Impl for PlatformServices_Impl {
    unsafe fn IsCriticalErrorHandlingEnabled(&self, enabled: *mut BOOL) -> HRESULT {
        if enabled.is_null() {
            return E_POINTER;
        }
        // SAFETY: `enabled` is a non-null out pointer provided by the caller.
        unsafe { enabled.write(self.platform.critical_error_handling_enabled().into()) };
        S_OK
    }

    unsafe fn SignalCriticalError(&self, error_type: u32) -> HRESULT {
        let kind = CriticalErrorKind::from(error_type);
        tracing::error!(?kind, "UMED signaled critical error");
        self.platform.signal_critical_error(kind);
        S_OK
    }

    unsafe fn ClearCriticalError(&self, error_type: u32) -> HRESULT {
        let kind = CriticalErrorKind::from(error_type);
        tracing::info!(?kind, "UMED cleared critical error");
        self.platform.clear_critical_error(kind);
        S_OK
    }

    unsafe fn InitiateMachineCheck(&self, reason: *const u16) -> HRESULT {
        let reason = if reason.is_null() {
            String::new()
        } else {
            // SAFETY: the caller provides a valid null-terminated wide string.
            unsafe { windows_core::PCWSTR(reason).to_string() }.unwrap_or_default()
        };
        tracing::error!(reason, "UMED requested machine check");
        self.platform.initiate_machine_check(&reason);
        S_OK
    }
}

impl IVmFiovVirtualMachineInformation_Impl for PlatformServices_Impl {
    unsafe fn GetStringProperty(&self, property: u32, value: *mut BSTR) -> HRESULT {
        tracing::debug!(property, "UMED queried string property");
        if value.is_null() {
            return E_POINTER;
        }
        let s = match property {
            vm_property::NAME => BSTR::from(self.info.name.as_str()),
            _ => return E_INVALIDARG,
        };
        // SAFETY: `value` is a non-null out pointer provided by the caller,
        // which takes ownership of the BSTR.
        unsafe { value.write(s) };
        S_OK
    }

    unsafe fn GetIntegerProperty(&self, property: u32, value: *mut u64) -> HRESULT {
        tracing::debug!(property, "UMED queried integer property");
        if value.is_null() {
            return E_POINTER;
        }
        let v = match property {
            vm_property::VIRTUAL_PROCESSOR_COUNT => self.info.processor_count.into(),
            vm_property::VM_VERSION => match self.info.vm_version {
                Some(v) => v,
                None => return E_NOTIMPL,
            },
            _ => return E_INVALIDARG,
        };
        // SAFETY: `value` is a non-null out pointer provided by the caller.
        unsafe { value.write(v) };
        S_OK
    }

    unsafe fn GetGUIDProperty(&self, property: u32, value: *mut GUID) -> HRESULT {
        tracing::debug!(property, "UMED queried GUID property");
        if value.is_null() {
            return E_POINTER;
        }
        let v = match property {
            vm_property::VM_ID => self.info.vm_id,
            vm_property::DEVICE_INSTANCE_GUID => self.info.device_instance_id,
            _ => return E_INVALIDARG,
        };
        // SAFETY: `value` is a non-null out pointer provided by the caller.
        unsafe { value.write(v.into()) };
        S_OK
    }

    unsafe fn GetBooleanProperty(&self, property: u32, value: *mut BOOL) -> HRESULT {
        tracing::debug!(property, "UMED queried boolean property");
        if value.is_null() {
            return E_POINTER;
        }
        let v = match property {
            vm_property::ASSIGNED_TO_HCL => self.info.assigned_to_hcl,
            vm_property::RESTRICTED_MEMORY_ACCESS => self.info.restricted_memory_access,
            _ => return E_INVALIDARG,
        };
        // SAFETY: `value` is a non-null out pointer provided by the caller.
        unsafe { value.write(v.into()) };
        S_OK
    }
}
