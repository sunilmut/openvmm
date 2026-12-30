// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Raw COM interface definitions from `IFiovVdev.idl`.
//!
//! Method order defines the vtable layout and must match the IDL exactly.

#![expect(non_snake_case)]

use std::ffi::c_void;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Foundation::LUID;
use windows::Win32::System::Com::SAFEARRAY;
use windows_core::BOOL;
use windows_core::BSTR;
use windows_core::GUID;
use windows_core::HRESULT;
use windows_core::IUnknown;
use windows_core::IUnknown_Vtbl;
use windows_core::interface;

/// `VPCI_PNP_ID`.
#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct VPCI_PNP_ID {
    pub VendorID: u16,
    pub DeviceID: u16,
    pub RevisionID: u8,
    pub ProgIf: u8,
    pub SubClass: u8,
    pub BaseClass: u8,
    pub SubVendorID: u16,
    pub SubSystemID: u16,
}

#[interface("856ea734-5804-4171-bab8-d31d5bb74efd")]
pub unsafe trait IFiovDevice: IUnknown {
    pub fn Initialize(&self, services: *mut c_void) -> HRESULT;
    pub fn SetConfiguration(&self, configuration: *const SAFEARRAY) -> HRESULT;
    pub fn IsHardwareRequired(&self, required: *mut BOOL) -> HRESULT;
    pub fn Start(&self) -> HRESULT;
    pub fn Stop(&self) -> HRESULT;
    pub fn Teardown(&self) -> HRESULT;
    pub fn SaveState(&self, version: *mut u64, state: *mut *mut SAFEARRAY) -> HRESULT;
    pub fn RestoreState(&self, version: u64, state: *const SAFEARRAY) -> HRESULT;
    pub fn GetVirtualDeviceDetails(
        &self,
        pnp_id: *mut VPCI_PNP_ID,
        probed_bars: *mut *mut SAFEARRAY,
    ) -> HRESULT;
    pub fn NotifyBeginDeviceRemove(&self, device: LUID, vf: LUID) -> HRESULT;
    pub fn WaitForDeviceToRemove(&self, device: LUID, vf: LUID) -> HRESULT;
    pub fn NotifyDeviceRemoved(&self, device: LUID, vf: LUID) -> HRESULT;
    pub fn GetRequestedHardware(
        &self,
        index: u32,
        config_size: *mut u32,
        provider: *mut GUID,
        max_resources: *mut u32,
        resources: *mut u32,
        config: *mut c_void,
    ) -> HRESULT;
    pub fn AddHardwareToDevice(&self, handle: HANDLE, device: *mut LUID, vf: *mut LUID) -> HRESULT;
    pub fn ReadInterceptedBar(&self, bar: u32, offset: u64, length: u64, value: *mut u8)
    -> HRESULT;
    pub fn WriteInterceptedBar(
        &self,
        bar: u32,
        offset: u64,
        length: u64,
        value: *const u8,
    ) -> HRESULT;
    pub fn ReadConfigSpace(&self, offset: u32, value: *mut u32) -> HRESULT;
    pub fn WriteConfigSpace(&self, offset: u32, value: u32) -> HRESULT;
    pub fn InterceptedMemoryNotification(&self, gpa: u64, is_write: BOOL) -> HRESULT;
    pub fn VpsPausedForRangeChangeBegin(&self) -> HRESULT;
    pub fn VpsPausedForRangeChangeEnd(&self) -> HRESULT;
}

#[interface("e5efca6b-d0ef-4604-b6ad-ceb438379d00")]
pub unsafe trait IFiovDevice2: IUnknown {
    pub fn GetVirtualDeviceCapabilities(&self, capabilities: *mut u32) -> HRESULT;
}

#[interface("7ac80f3c-70d5-47be-b126-6a69de0bcf67")]
pub unsafe trait IFiovDevice3: IUnknown {
    pub fn StartEx(&self, flags: u32) -> HRESULT;
    pub fn StopEx(&self, flags: u32) -> HRESULT;
    pub fn SaveStateEx(&self, flags: u32, version: *mut u64, state: *mut *mut SAFEARRAY)
    -> HRESULT;
    pub fn RestoreStateEx(&self, flags: u32, version: u64, state: *const SAFEARRAY) -> HRESULT;
}

#[interface("caf4d1eb-f7aa-440c-8b60-4907d7837677")]
pub unsafe trait IVmFiovGuestMemoryAccess: IUnknown {
    pub fn CreateRamApertureFromByteRange(
        &self,
        gpa: u64,
        byte_count: u64,
        write_protected: BOOL,
        map_address: *mut *mut c_void,
        aperture: *mut *mut c_void,
    ) -> HRESULT;
    pub fn ReadRamBytes(&self, gpa: u64, byte_count: u64, buffer: *mut u8) -> HRESULT;
    pub fn WriteRamBytes(&self, gpa: u64, byte_count: u64, buffer: *const u8) -> HRESULT;
    pub fn CreateRamNotification(
        &self,
        gpa: u64,
        page_count: u32,
        notify_reads: BOOL,
        notify_writes: BOOL,
    ) -> HRESULT;
    pub fn ClearRamNotification(&self, gpa: u64) -> HRESULT;
}

#[interface("9ab28cd4-e403-4fc7-b59a-a2def445cd85")]
pub unsafe trait IVmFiovGuestMsiAccess: IUnknown {
    pub fn DeliverInterrupt(&self, address: u64, data: u32) -> HRESULT;
}

#[interface("7c7c2536-15f2-41f1-9333-caa5e918729d")]
pub unsafe trait IVmFiovPowerServices: IUnknown {
    pub fn IsCriticalErrorHandlingEnabled(&self, enabled: *mut BOOL) -> HRESULT;
    pub fn SignalCriticalError(&self, error_type: u32) -> HRESULT;
    pub fn ClearCriticalError(&self, error_type: u32) -> HRESULT;
    pub fn InitiateMachineCheck(&self, reason: *const u16) -> HRESULT;
}

#[interface("7a5b1efb-9a91-4ddb-a234-22825128afaf")]
pub unsafe trait IVmFiovVirtualMachineInformation: IUnknown {
    pub fn GetStringProperty(&self, property: u32, value: *mut BSTR) -> HRESULT;
    pub fn GetIntegerProperty(&self, property: u32, value: *mut u64) -> HRESULT;
    pub fn GetGUIDProperty(&self, property: u32, value: *mut GUID) -> HRESULT;
    pub fn GetBooleanProperty(&self, property: u32, value: *mut BOOL) -> HRESULT;
}

/// `FiovVirtualMachineProperty` values.
pub mod vm_property {
    pub const NAME: u32 = 0;
    pub const VM_ID: u32 = 1;
    pub const VIRTUAL_PROCESSOR_COUNT: u32 = 2;
    pub const ASSIGNED_TO_HCL: u32 = 3;
    pub const DEVICE_INSTANCE_GUID: u32 = 4;
    pub const RESTRICTED_MEMORY_ACCESS: u32 = 5;
    pub const VM_VERSION: u32 = 6;
}
