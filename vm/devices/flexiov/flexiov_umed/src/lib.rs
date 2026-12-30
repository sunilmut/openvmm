// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Host for Hyper-V FlexIOV user mode emulators (UMEDs).
//!
//! A UMED is an in-process COM server implementing `IFiovDevice` (see
//! `IFiovVdev.idl`). It emulates a PCI device's config space and intercepted
//! BARs, and calls back into the VM through the platform services passed to
//! `IFiovDevice::Initialize`: guest memory access, MSI delivery, power
//! services, and VM information.
//!
//! Only the restricted-memory-access model is supported: guest memory is
//! accessed through `ReadRamBytes`/`WriteRamBytes`, and RAM apertures and RAM
//! notifications are not implemented.

#![cfg(windows)]

mod bindings;
mod device;
mod platform;

pub use device::BAR_COUNT;
pub use device::BarSelector;
pub use device::DeviceDetails;
pub use device::FiovDeviceCapabilities;
pub use device::PnpId;
pub use device::UmedDevice;
pub use device::UmedError;
pub use platform::CriticalErrorKind;
pub use platform::FiovPlatform;
pub use platform::VmInformation;

#[cfg(test)]
mod tests {
    // UNSAFETY: Calling the platform services COM interfaces directly.
    #![expect(unsafe_code)]

    use super::*;
    use crate::bindings::IVmFiovGuestMemoryAccess;
    use crate::bindings::IVmFiovGuestMsiAccess;
    use crate::bindings::IVmFiovPowerServices;
    use crate::bindings::IVmFiovVirtualMachineInformation;
    use crate::bindings::vm_property;
    use crate::platform::new_platform_services;
    use guid::Guid;
    use parking_lot::Mutex;
    use std::sync::Arc;
    use test_with_tracing::test;
    use windows::Win32::Foundation::E_INVALIDARG;
    use windows::Win32::Foundation::E_NOTIMPL;
    use windows_core::BOOL;
    use windows_core::BSTR;
    use windows_core::GUID;
    use windows_core::Interface;

    const MEMORY_SIZE: usize = 0x1000;

    #[derive(Default)]
    struct TestPlatform {
        memory: Mutex<Vec<u8>>,
        msis: Mutex<Vec<(u64, u32)>>,
        errors: Mutex<Vec<(bool, CriticalErrorKind)>>,
    }

    impl TestPlatform {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                memory: Mutex::new(vec![0; MEMORY_SIZE]),
                ..Default::default()
            })
        }

        fn range(gpa: u64, len: usize) -> anyhow::Result<std::ops::Range<usize>> {
            let start = usize::try_from(gpa)?;
            let end = start
                .checked_add(len)
                .filter(|&end| end <= MEMORY_SIZE)
                .ok_or_else(|| anyhow::anyhow!("out of range"))?;
            Ok(start..end)
        }
    }

    impl FiovPlatform for TestPlatform {
        fn read_guest_memory(&self, gpa: u64, data: &mut [u8]) -> anyhow::Result<()> {
            data.copy_from_slice(&self.memory.lock()[Self::range(gpa, data.len())?]);
            Ok(())
        }

        fn write_guest_memory(&self, gpa: u64, data: &[u8]) -> anyhow::Result<()> {
            self.memory.lock()[Self::range(gpa, data.len())?].copy_from_slice(data);
            Ok(())
        }

        fn deliver_msi(&self, address: u64, data: u32) {
            self.msis.lock().push((address, data));
        }

        fn signal_critical_error(&self, kind: CriticalErrorKind) {
            self.errors.lock().push((true, kind));
        }

        fn clear_critical_error(&self, kind: CriticalErrorKind) {
            self.errors.lock().push((false, kind));
        }

        fn initiate_machine_check(&self, _reason: &str) {}
    }

    fn vm_info() -> VmInformation {
        VmInformation {
            name: "test-vm".into(),
            vm_id: guid::guid!("11111111-2222-3333-4444-555555555555"),
            processor_count: 4,
            device_instance_id: guid::guid!("66666666-7777-8888-9999-aaaaaaaaaaaa"),
            assigned_to_hcl: false,
            restricted_memory_access: true,
            vm_version: None,
        }
    }

    #[test]
    fn guest_memory_round_trips_through_com() {
        let platform = TestPlatform::new();
        let services = new_platform_services(platform.clone(), vm_info());
        let memory: IVmFiovGuestMemoryAccess = services.cast().unwrap();

        let data = [1u8, 2, 3, 4, 5];
        // SAFETY: buffers are valid for the given lengths.
        unsafe {
            memory
                .WriteRamBytes(0x100, data.len() as u64, data.as_ptr())
                .unwrap();
        }
        assert_eq!(&platform.memory.lock()[0x100..0x105], &data);

        let mut read = [0u8; 5];
        // SAFETY: buffers are valid for the given lengths.
        unsafe {
            memory
                .ReadRamBytes(0x100, read.len() as u64, read.as_mut_ptr())
                .unwrap();
        }
        assert_eq!(read, data);

        // A backend failure is reported as an error, not a panic.
        let mut buf = [0u8; 8];
        // SAFETY: buffers are valid for the given lengths.
        let hr = unsafe { memory.ReadRamBytes(MEMORY_SIZE as u64 - 4, 8, buf.as_mut_ptr()) };
        assert_eq!(hr, E_INVALIDARG);

        // Apertures are unsupported in the restricted memory model.
        let mut map = std::ptr::null_mut();
        let mut aperture = std::ptr::null_mut();
        // SAFETY: out pointers are valid.
        let hr = unsafe {
            memory.CreateRamApertureFromByteRange(0, 0x1000, BOOL(0), &mut map, &mut aperture)
        };
        assert_eq!(hr, E_NOTIMPL);
    }

    #[test]
    fn msi_and_power_services_reach_platform() {
        let platform = TestPlatform::new();
        let services = new_platform_services(platform.clone(), vm_info());

        let msi: IVmFiovGuestMsiAccess = services.cast().unwrap();
        // SAFETY: no pointer arguments.
        unsafe { msi.DeliverInterrupt(0xfee0_0000, 0x41).unwrap() };
        assert_eq!(*platform.msis.lock(), [(0xfee0_0000, 0x41)]);

        let power: IVmFiovPowerServices = services.cast().unwrap();
        // SAFETY: no pointer arguments.
        unsafe {
            power.SignalCriticalError(2).unwrap();
            power.ClearCriticalError(7).unwrap();
        }
        assert_eq!(
            *platform.errors.lock(),
            [
                (true, CriticalErrorKind::Unrecoverable),
                (false, CriticalErrorKind::Unknown(7))
            ]
        );
    }

    #[test]
    fn vm_information_properties() {
        let info = vm_info();
        let services = new_platform_services(TestPlatform::new(), info.clone());
        let vmi: IVmFiovVirtualMachineInformation = services.cast().unwrap();

        // SAFETY: all out pointers are valid.
        unsafe {
            let mut name = BSTR::new();
            vmi.GetStringProperty(vm_property::NAME, &mut name).unwrap();
            assert_eq!(name, "test-vm");

            let mut id = GUID::zeroed();
            vmi.GetGUIDProperty(vm_property::VM_ID, &mut id).unwrap();
            assert_eq!(Guid::from(id), info.vm_id);
            vmi.GetGUIDProperty(vm_property::DEVICE_INSTANCE_GUID, &mut id)
                .unwrap();
            assert_eq!(Guid::from(id), info.device_instance_id);

            let mut count = 0;
            vmi.GetIntegerProperty(vm_property::VIRTUAL_PROCESSOR_COUNT, &mut count)
                .unwrap();
            assert_eq!(count, 4);
            assert_eq!(
                vmi.GetIntegerProperty(vm_property::VM_VERSION, &mut count),
                E_NOTIMPL
            );

            let mut b = BOOL(0);
            vmi.GetBooleanProperty(vm_property::RESTRICTED_MEMORY_ACCESS, &mut b)
                .unwrap();
            assert!(b.as_bool());

            // Type mismatches are rejected.
            assert_eq!(
                vmi.GetBooleanProperty(vm_property::NAME, &mut b),
                E_INVALIDARG
            );
        }
    }

    /// Loads a real UMED and drives it through the vmwp initialization
    /// sequence. Set `FLEXIOV_UMED_PATH`, `FLEXIOV_UMED_CLSID`, and optionally
    /// `FLEXIOV_UMED_CONFIG` (newline-separated entries).
    #[test]
    #[ignore = "requires a UMED DLL and its kernel components"]
    fn load_umed() -> anyhow::Result<()> {
        let path = std::env::var("FLEXIOV_UMED_PATH")?;
        let clsid: Guid = std::env::var("FLEXIOV_UMED_CLSID")?.parse()?;
        let config = std::env::var("FLEXIOV_UMED_CONFIG").unwrap_or_default();
        let config: Vec<&str> = config.lines().filter(|l| !l.is_empty()).collect();

        let mut device = UmedDevice::load(path.as_ref(), clsid)?;
        device.initialize(TestPlatform::new(), vm_info())?;
        device.set_configuration(&config)?;
        tracing::info!(required = device.is_hardware_required()?, "hardware");
        tracing::info!(caps = ?device.capabilities()?, "capabilities");
        let details = device.device_details()?;
        tracing::info!(?details, "device details");
        device.teardown()?;
        Ok(())
    }
}
