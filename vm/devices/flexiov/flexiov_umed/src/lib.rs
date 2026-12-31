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
//! Guest memory is accessed through `ReadRamBytes`/`WriteRamBytes`, or
//! through RAM apertures that pin a range of the guest memory mapping. As in
//! Hyper-V, apertures are refused for UMEDs that report
//! `RestrictedMemoryAccess`. RAM notifications are not implemented.
//!
//! UMEDs that require hardware are always given restricted memory access:
//! kernel-mode FlexIOV drivers cannot lock WHP partition memory, so they must
//! access guest memory through the hypervisor.

#![cfg(windows)]

mod bindings;
mod device;
pub mod pci;
mod platform;
pub mod resolver;

pub use device::BAR_COUNT;
pub use device::BarSelector;
pub use device::DeviceDetails;
pub use device::FiovDeviceCapabilities;
pub use device::HardwareLuids;
pub use device::HardwareRequest;
pub use device::PnpId;
pub use device::UmedDevice;
pub use device::UmedError;
pub use platform::CriticalErrorKind;
pub use platform::FiovPlatform;
pub use platform::RamMapping;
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
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use test_with_tracing::test;
    use windows::Win32::Foundation::E_INVALIDARG;
    use windows::Win32::Foundation::E_NOTIMPL;
    use windows_core::BOOL;
    use windows_core::BSTR;
    use windows_core::GUID;
    use windows_core::IUnknown;
    use windows_core::Interface;

    const MEMORY_SIZE: usize = 0x1000;

    #[derive(Default)]
    struct TestPlatform {
        memory: Mutex<Vec<u8>>,
        msis: Mutex<Vec<(u64, u32)>>,
        errors: Mutex<Vec<(bool, CriticalErrorKind)>>,
        live_apertures: Arc<AtomicUsize>,
    }

    impl TestPlatform {
        fn new() -> Arc<Self> {
            Self::with_memory(MEMORY_SIZE)
        }

        fn with_memory(size: usize) -> Arc<Self> {
            Arc::new(Self {
                memory: Mutex::new(vec![0; size]),
                ..Default::default()
            })
        }

        fn range(len: usize, gpa: u64, n: usize) -> anyhow::Result<std::ops::Range<usize>> {
            let start = usize::try_from(gpa)?;
            let end = start
                .checked_add(n)
                .filter(|&end| end <= len)
                .ok_or_else(|| anyhow::anyhow!("out of range"))?;
            Ok(start..end)
        }
    }

    impl FiovPlatform for TestPlatform {
        fn read_guest_memory(&self, gpa: u64, data: &mut [u8]) -> anyhow::Result<()> {
            let memory = self.memory.lock();
            data.copy_from_slice(&memory[Self::range(memory.len(), gpa, data.len())?]);
            Ok(())
        }

        fn write_guest_memory(&self, gpa: u64, data: &[u8]) -> anyhow::Result<()> {
            let mut memory = self.memory.lock();
            let range = Self::range(memory.len(), gpa, data.len())?;
            memory[range].copy_from_slice(data);
            Ok(())
        }

        fn map_guest_ram(
            &self,
            gpa: u64,
            len: u64,
            _access: guestmem::AccessType,
        ) -> anyhow::Result<RamMapping> {
            let mut memory = self.memory.lock();
            let range = Self::range(memory.len(), gpa, len.try_into()?)?;
            let ptr = memory[range].as_mut_ptr();
            self.live_apertures.fetch_add(1, Ordering::SeqCst);
            struct Release(Arc<AtomicUsize>);
            impl Drop for Release {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                }
            }
            // SAFETY: the test memory is never resized, so `ptr` stays valid
            // for the life of the platform, which outlives the aperture.
            Ok(unsafe { RamMapping::new(ptr, Box::new(Release(self.live_apertures.clone()))) })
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

        // Apertures map the platform memory directly and stay pinned until
        // released.
        let mut map = std::ptr::null_mut();
        let mut aperture = std::ptr::null_mut();
        // SAFETY: out pointers are valid.
        unsafe {
            memory
                .CreateRamApertureFromByteRange(0x100, 5, BOOL(0), &mut map, &mut aperture)
                .unwrap();
        }
        assert_eq!(
            map.cast::<u8>(),
            platform.memory.lock()[0x100..].as_mut_ptr()
        );
        assert_eq!(platform.live_apertures.load(Ordering::SeqCst), 1);
        // SAFETY: the aperture returned an owned IUnknown reference.
        drop(unsafe { IUnknown::from_raw(aperture) });
        assert_eq!(platform.live_apertures.load(Ordering::SeqCst), 0);

        // Out-of-range and empty apertures are rejected.
        for (gpa, len) in [(MEMORY_SIZE as u64 - 4, 8), (0, 0)] {
            // SAFETY: out pointers are valid.
            let hr = unsafe {
                memory.CreateRamApertureFromByteRange(gpa, len, BOOL(1), &mut map, &mut aperture)
            };
            assert_eq!(hr, E_INVALIDARG);
        }
        assert_eq!(platform.live_apertures.load(Ordering::SeqCst), 0);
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

    /// Loads the UMED named by `FLEXIOV_UMED_PATH` and `FLEXIOV_UMED_CLSID`,
    /// then initializes and configures it with `FLEXIOV_UMED_CONFIG`
    /// (newline-separated entries).
    fn umed_from_env(platform: Arc<TestPlatform>) -> anyhow::Result<UmedDevice> {
        let path = std::env::var("FLEXIOV_UMED_PATH")?;
        let clsid: Guid = std::env::var("FLEXIOV_UMED_CLSID")?.parse()?;
        let config = std::env::var("FLEXIOV_UMED_CONFIG").unwrap_or_default();
        let config: Vec<&str> = config.lines().filter(|l| !l.is_empty()).collect();

        let mut device = UmedDevice::load(path.as_ref(), clsid)?;
        device.initialize(platform, vm_info())?;
        device.set_configuration(&config)?;
        Ok(device)
    }

    /// Loads a real UMED and drives it through the vmwp initialization
    /// sequence. See [`umed_from_env`] for the environment variables; set
    /// `FLEXIOV_UMED_START` to also start the device and read registers.
    #[test]
    #[ignore = "requires a UMED DLL and its kernel components"]
    fn load_umed() -> anyhow::Result<()> {
        let mut device = umed_from_env(TestPlatform::new())?;
        tracing::info!(required = device.is_hardware_required()?, "hardware");
        tracing::info!(caps = ?device.capabilities()?, "capabilities");
        let details = device.device_details()?;
        tracing::info!(?details, "device details");

        if std::env::var_os("FLEXIOV_UMED_START").is_some() {
            device.start()?;
            tracing::info!("started");
            for offset in [0, 4, 8, 0x10] {
                tracing::info!(offset, value = ?device.read_config(offset), "config");
            }
            // NVMe CAP (offset 0) and VS (offset 8) registers.
            for (offset, len) in [(0u64, 8usize), (8, 4)] {
                let mut data = [0u8; 8];
                let r = device.read_bar(BarSelector::Bar(0), offset, &mut data[..len]);
                tracing::info!(offset, ?r, value = u64::from_le_bytes(data), "bar0");
            }
            device.stop()?;
            tracing::info!("stopped");
        }

        device.teardown()?;
        Ok(())
    }

    /// The ASAP KMS only accepts 256-entry queues (its default PF dimensions).
    const QUEUE_ENTRIES: u16 = 256;

    struct NvmeQueue {
        qid: u16,
        sq: u64,
        cq: u64,
        tail: u16,
        head: u16,
        phase: bool,
    }

    impl NvmeQueue {
        fn new(qid: u16, sq: u64, cq: u64) -> Self {
            Self {
                qid,
                sq,
                cq,
                tail: 0,
                head: 0,
                phase: true,
            }
        }
    }

    /// A minimal polled NVMe host driver that accesses the controller
    /// through UMED BAR0 intercepts and test platform memory.
    struct NvmeHost<'a> {
        device: &'a UmedDevice,
        platform: &'a TestPlatform,
        doorbell_stride: u64,
        next_cid: u16,
    }

    impl NvmeHost<'_> {
        fn read(&self, offset: u64, len: usize) -> anyhow::Result<u64> {
            let mut data = [0u8; 8];
            self.device
                .read_bar(BarSelector::Bar(0), offset, &mut data[..len])?;
            Ok(u64::from_le_bytes(data))
        }

        fn write(&self, offset: u64, value: u64, len: usize) -> anyhow::Result<()> {
            self.device
                .write_bar(BarSelector::Bar(0), offset, &value.to_le_bytes()[..len])?;
            Ok(())
        }

        fn wait(&self, what: &str, f: impl Fn() -> anyhow::Result<bool>) -> anyhow::Result<()> {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !f()? {
                if std::time::Instant::now() > deadline {
                    anyhow::bail!("timed out waiting for {what}");
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Ok(())
        }

        fn doorbell(&self, index: u16) -> u64 {
            0x1000 + u64::from(index) * self.doorbell_stride
        }

        /// Submits `cmd` (CDW0's CID is filled in) and polls for completion.
        fn submit(&mut self, q: &mut NvmeQueue, mut cmd: [u32; 16]) -> anyhow::Result<u32> {
            let cid = self.next_cid;
            self.next_cid = self.next_cid.wrapping_add(1);
            cmd[0] |= u32::from(cid) << 16;
            let bytes: Vec<u8> = cmd.iter().flat_map(|d| d.to_le_bytes()).collect();
            self.platform
                .write_guest_memory(q.sq + u64::from(q.tail) * 64, &bytes)?;
            q.tail = (q.tail + 1) % QUEUE_ENTRIES;
            self.write(self.doorbell(2 * q.qid), q.tail.into(), 4)?;

            let cqe_gpa = q.cq + u64::from(q.head) * 16;
            let mut cqe = [0u8; 16];
            let phase = q.phase;
            self.wait("completion", || {
                let mut dw3 = [0u8; 4];
                self.platform.read_guest_memory(cqe_gpa + 12, &mut dw3)?;
                Ok((u32::from_le_bytes(dw3) >> 16) & 1 == u32::from(phase))
            })?;
            self.platform.read_guest_memory(cqe_gpa, &mut cqe)?;
            q.head = (q.head + 1) % QUEUE_ENTRIES;
            if q.head == 0 {
                q.phase = !q.phase;
            }
            self.write(self.doorbell(2 * q.qid + 1), q.head.into(), 4)?;

            let dw0 = u32::from_le_bytes(cqe[0..4].try_into().unwrap());
            let dw3 = u32::from_le_bytes(cqe[12..16].try_into().unwrap());
            let status = (dw3 >> 17) & 0x7fff;
            anyhow::ensure!(
                dw3 & 0xffff == u32::from(cid),
                "unexpected cid in completion: {dw3:#x}"
            );
            anyhow::ensure!(
                status == 0,
                "opcode {:#x} failed: status {status:#x}",
                cmd[0] & 0xff
            );
            Ok(dw0)
        }
    }

    fn nvme_cmd(opcode: u8, nsid: u32, prp1: u64, cdw10_15: &[u32]) -> [u32; 16] {
        let mut cmd = [0u32; 16];
        cmd[0] = opcode.into();
        cmd[1] = nsid;
        cmd[6] = prp1 as u32;
        cmd[7] = (prp1 >> 32) as u32;
        cmd[10..10 + cdw10_15.len()].copy_from_slice(cdw10_15);
        cmd
    }

    /// Drives a real UMED as a guest NVMe driver would: enables the
    /// controller, identifies it, creates an I/O queue pair, then writes and
    /// reads back a 4KiB pattern at LBA 0 of namespace 1. Configure the UMED
    /// as for [`load_umed`], with a namespace whose LBA 0 may be overwritten.
    #[test]
    #[ignore = "requires a UMED DLL, its kernel components, and a namespace"]
    fn umed_nvme_io() -> anyhow::Result<()> {
        const ASQ: u64 = 0x10000;
        const ACQ: u64 = 0x14000;
        const IDENTIFY: u64 = 0x15000;
        const IOSQ: u64 = 0x18000;
        const IOCQ: u64 = 0x1c000;
        const WRITE_BUF: u64 = 0x20000;
        const READ_BUF: u64 = 0x21000;

        let platform = TestPlatform::with_memory(0x100000);
        let mut device = umed_from_env(platform.clone())?;
        device.start()?;

        let command = device.read_config(4)?;
        tracing::info!(
            result = ?device.write_config(4, command | 0x6),
            "enable memory space and bus mastering"
        );

        let result = (|| {
            let mut host = NvmeHost {
                device: &device,
                platform: &platform,
                doorbell_stride: 4,
                next_cid: 1,
            };
            let cap = host.read(0, 8)?;
            host.doorbell_stride = 4 << ((cap >> 32) & 0xf);
            tracing::info!(
                cap = format_args!("{cap:#x}"),
                stride = host.doorbell_stride,
                "CAP"
            );

            let entries = u64::from(QUEUE_ENTRIES - 1);
            host.write(0x24, (entries << 16) | entries, 4)?;
            host.write(0x28, ASQ, 8)?;
            host.write(0x30, ACQ, 8)?;
            // CC: EN, IOSQES = 6 (64 bytes), IOCQES = 4 (16 bytes).
            host.write(0x14, 0x0046_0001, 4)?;
            host.wait("CSTS.RDY", || {
                let csts = host.read(0x1c, 4)?;
                anyhow::ensure!(csts & 2 == 0, "controller fatal status");
                Ok(csts & 1 == 1)
            })?;
            tracing::info!("controller ready");

            let mut admin = NvmeQueue::new(0, ASQ, ACQ);
            host.submit(&mut admin, nvme_cmd(0x06, 0, IDENTIFY, &[1]))?;
            let mut id = vec![0u8; 4096];
            platform.read_guest_memory(IDENTIFY, &mut id)?;
            tracing::info!(
                vid = format_args!("{:#x}", u16::from_le_bytes([id[0], id[1]])),
                serial = String::from_utf8_lossy(&id[4..24]).trim(),
                model = String::from_utf8_lossy(&id[24..64]).trim(),
                firmware = String::from_utf8_lossy(&id[64..72]).trim(),
                "identify controller"
            );

            host.submit(&mut admin, nvme_cmd(0x06, 1, IDENTIFY, &[0]))?;
            platform.read_guest_memory(IDENTIFY, &mut id)?;
            let nsze = u64::from_le_bytes(id[0..8].try_into().unwrap());
            let flbas = usize::from(id[26] & 0xf);
            let lba_shift = id[128 + 4 * flbas + 2];
            tracing::info!(nsze, lba_shift, "identify namespace 1");
            anyhow::ensure!((9..=12).contains(&lba_shift), "unexpected LBA size");

            // Number of queues: one I/O SQ and CQ.
            host.submit(&mut admin, nvme_cmd(0x09, 0, 0, &[0x7, 0]))?;
            // Create I/O CQ 1 (physically contiguous, polled) and SQ 1.
            host.submit(
                &mut admin,
                nvme_cmd(0x05, 0, IOCQ, &[((entries as u32) << 16) | 1, 1]),
            )?;
            host.submit(
                &mut admin,
                nvme_cmd(
                    0x01,
                    0,
                    IOSQ,
                    &[((entries as u32) << 16) | 1, (1 << 16) | 1],
                ),
            )?;
            let mut io = NvmeQueue::new(1, IOSQ, IOCQ);

            let mut pattern = vec![0u8; 4096];
            for (i, b) in pattern.iter_mut().enumerate() {
                *b = (i as u8) ^ 0x5a;
            }
            let tag = b"OPENVMM-FLEXIOV-UMED-SPIKE";
            pattern[..tag.len()].copy_from_slice(tag);
            platform.write_guest_memory(WRITE_BUF, &pattern)?;
            let nlb = (4096u32 >> lba_shift) - 1;
            host.submit(&mut io, nvme_cmd(0x01, 1, WRITE_BUF, &[0, 0, nlb]))?;
            tracing::info!("write complete");
            host.submit(&mut io, nvme_cmd(0x02, 1, READ_BUF, &[0, 0, nlb]))?;
            let mut read = vec![0u8; 4096];
            platform.read_guest_memory(READ_BUF, &mut read)?;
            anyhow::ensure!(read == pattern, "read data does not match written data");
            tracing::info!("read back matches");

            host.write(0x14, 0, 4)?;
            host.wait("CSTS.RDY clear", || Ok(host.read(0x1c, 4)? & 1 == 0))?;
            anyhow::Ok(())
        })();

        tracing::info!(msis = platform.msis.lock().len(), errors = ?platform.errors.lock(), "platform");
        device.stop()?;
        device.teardown()?;
        result
    }
}
