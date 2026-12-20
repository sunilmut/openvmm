// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Exports [`MissingDev`]: a "no-op" device that silently swallows all MMIO,
//! PIO, and PCI accesses that come its way.
//!
//! Useful for claiming known-unimplemented machine resources, in order to cut
//! down on missing-device logging.

#![forbid(unsafe_code)]

use chipset_device::ChipsetDevice;
use chipset_device::io::IoResult;
use chipset_device::mmio::ControlMmioIntercept;
use chipset_device::mmio::MmioIntercept;
use chipset_device::mmio::RegisterMmioIntercept;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use chipset_device::pci::PciConfigSpace;
use chipset_device::pio::ControlPortIoIntercept;
use chipset_device::pio::PortIoIntercept;
use chipset_device::pio::RegisterPortIoIntercept;
use inspect::Inspect;
use inspect::InspectMut;
use pci_core::spec::hwid::ProgrammingInterface;
use std::ops::RangeInclusive;
use vmcore::device_state::ChangeDeviceState;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SaveRestore;
use vmcore::save_restore::SavedStateNotSupported;

#[derive(Default, Inspect)]
struct MissingDevPciMetadata {
    #[inspect(debug)]
    bdf: (u8, u8, u8),
    #[inspect(hex)]
    vendor_id: u16,
    #[inspect(hex)]
    device_id: u16,
}

/// A device that swallows all MMIO, PIO, and PCI accesses that come its way.
#[derive(Default, InspectMut)]
pub struct MissingDev {
    #[inspect(with = "inspect_helpers::io_ranges")]
    pio: Vec<(Box<str>, RangeInclusive<u16>)>,
    #[inspect(with = "inspect_helpers::io_ranges")]
    mmio: Vec<(Box<str>, RangeInclusive<u64>)>,
    pci: Option<MissingDevPciMetadata>,

    #[inspect(skip)]
    _mmio_control: Box<[Box<dyn ControlMmioIntercept>]>,
    #[inspect(skip)]
    _pio_control: Box<[Box<dyn ControlPortIoIntercept>]>,
}

impl MissingDev {
    /// Convert a [`MissingDevManifest`] into a fully instantiated
    /// [`MissingDev`].
    pub fn from_manifest(
        manifest: MissingDevManifest,
        register_mmio: &mut dyn RegisterMmioIntercept,
        register_pio: &mut dyn RegisterPortIoIntercept,
    ) -> MissingDev {
        let MissingDevManifest { pio, mmio, pci } = manifest;

        let pio_control = pio
            .iter()
            .map(|(name, range)| {
                let mut control = register_pio.new_io_region(name, range.end() - range.start() + 1);
                control.map(*range.start());
                control
            })
            .collect();

        let mmio_control = mmio
            .iter()
            .map(|(name, range)| {
                let mut control =
                    register_mmio.new_io_region(name, range.end() - range.start() + 1);
                control.map(*range.start());
                control
            })
            .collect();

        MissingDev {
            pio,
            mmio,
            pci,

            _pio_control: pio_control,
            _mmio_control: mmio_control,
        }
    }
}

mod inspect_helpers {
    use super::*;

    pub(crate) fn io_ranges<T>(ranges: &[(Box<str>, RangeInclusive<T>)]) -> impl Inspect + '_
    where
        T: std::fmt::LowerHex,
    {
        inspect::adhoc(|req| {
            let mut res = req.respond();
            for (label, range) in ranges.iter() {
                let width = size_of::<T>() * 2 + 2;
                res.field(
                    &format!("{:#0width$x}-{:#0width$x}", range.start(), range.end()),
                    label,
                );
            }
        })
    }
}

impl ChangeDeviceState for MissingDev {
    fn start(&mut self) {}

    async fn stop(&mut self) {}

    async fn reset(&mut self) {}
}

impl ChipsetDevice for MissingDev {
    fn supports_pio(&mut self) -> Option<&mut dyn PortIoIntercept> {
        Some(self)
    }

    fn supports_mmio(&mut self) -> Option<&mut dyn MmioIntercept> {
        Some(self)
    }

    fn supports_pci(&mut self) -> Option<&mut dyn PciConfigSpace> {
        // this is technically IDET abuse...
        if self.pci.is_some() { Some(self) } else { None }
    }
}

impl SaveRestore for MissingDev {
    // This device should be constructed with `omit_saved_state`.
    type SavedState = SavedStateNotSupported;

    fn save(&mut self) -> Result<Self::SavedState, SaveError> {
        Err(SaveError::NotSupported)
    }

    fn restore(&mut self, state: Self::SavedState) -> Result<(), RestoreError> {
        match state {}
    }
}

impl MmioIntercept for MissingDev {
    fn mmio_read(&mut self, _addr: u64, data: &mut [u8]) -> IoResult {
        data.fill(!0);
        IoResult::Ok
    }

    fn mmio_write(&mut self, _addr: u64, _data: &[u8]) -> IoResult {
        IoResult::Ok
    }
}

impl PortIoIntercept for MissingDev {
    fn io_read(&mut self, _addr: u16, data: &mut [u8]) -> IoResult {
        data.fill(!0);
        IoResult::Ok
    }

    fn io_write(&mut self, _addr: u16, _data: &[u8]) -> IoResult {
        IoResult::Ok
    }
}

impl PciConfigSpace for MissingDev {
    fn pci_cfg_read(&mut self, offset: u16, value: ByteEnabledDwordRead<'_>) -> IoResult {
        let pci = self.pci.as_ref().unwrap();

        pci_core::cfg_space_emu::ConfigSpaceType0Emulator::new(
            pci_core::spec::hwid::HardwareIds {
                vendor_id: pci.vendor_id,
                device_id: pci.device_id,
                revision_id: 0,
                prog_if: ProgrammingInterface::NONE,
                sub_class: pci_core::spec::hwid::Subclass::NONE,
                base_class: pci_core::spec::hwid::ClassCode::UNCLASSIFIED,
                type0_sub_vendor_id: 0,
                type0_sub_system_id: 0,
            },
            vec![],
            vec![],
            pci_core::cfg_space_emu::DeviceBars::new(),
        )
        .read_byte_enabled(offset, value)
    }

    fn pci_cfg_write(&mut self, _offset: u16, _value: ByteEnabledDwordWrite) -> IoResult {
        IoResult::Ok
    }

    fn suggested_bdf(&mut self) -> Option<(u8, u8, u8)> {
        let pci = self.pci.as_ref().unwrap();
        Some(pci.bdf)
    }
}

/// A [`MissingDev`] builder.
#[derive(Default)]
pub struct MissingDevManifest {
    pio: Vec<(Box<str>, RangeInclusive<u16>)>,
    mmio: Vec<(Box<str>, RangeInclusive<u64>)>,
    pci: Option<MissingDevPciMetadata>,
}

impl MissingDevManifest {
    /// Create a new [`MissingDevManifest`].
    pub fn new() -> Self {
        Default::default()
    }

    /// Claim the specified Port IO region.
    pub fn claim_pio(mut self, region_name: &str, range: RangeInclusive<u16>) -> Self {
        self.pio.push((region_name.into(), range));
        self
    }

    /// Claim the specified MMIO region.
    pub fn claim_mmio(mut self, region_name: &str, range: RangeInclusive<u64>) -> Self {
        self.mmio.push((region_name.into(), range));
        self
    }

    /// Claim the specified PCI slot.
    pub fn claim_pci(mut self, bdf: (u8, u8, u8), vendor_id: u16, device_id: u16) -> Self {
        self.pci = Some(MissingDevPciMetadata {
            bdf,
            vendor_id,
            device_id,
        });
        self
    }
}

pub mod resolver {
    //! A resolver for [`MissingDevHandle`] resources.

    use crate::MissingDev;
    use crate::MissingDevManifest;
    use chipset_device_resources::ResolveChipsetDeviceHandleParams;
    use chipset_device_resources::ResolvedChipsetDevice;
    use missing_dev_resources::MissingDevHandle;
    use std::convert::Infallible;
    use vm_resource::ResolveResource;
    use vm_resource::declare_static_resolver;
    use vm_resource::kind::ChipsetDeviceHandleKind;

    /// A resolver for [`MissingDevHandle`] resources.
    pub struct MissingDevResolver;

    declare_static_resolver!(
        MissingDevResolver,
        (ChipsetDeviceHandleKind, MissingDevHandle)
    );

    impl ResolveResource<ChipsetDeviceHandleKind, MissingDevHandle> for MissingDevResolver {
        type Output = ResolvedChipsetDevice;
        type Error = Infallible;

        fn resolve(
            &self,
            resource: MissingDevHandle,
            input: ResolveChipsetDeviceHandleParams<'_>,
        ) -> Result<Self::Output, Self::Error> {
            input.configure.omit_saved_state();
            let dev = MissingDev::from_manifest(
                MissingDevManifest {
                    pio: resource
                        .pio
                        .into_iter()
                        .map(|(name, start, end)| (name.into(), start..=end))
                        .collect(),
                    mmio: resource
                        .mmio
                        .into_iter()
                        .map(|(name, start, end)| (name.into(), start..=end))
                        .collect(),
                    pci: None,
                },
                input.register_mmio,
                input.register_pio,
            );
            Ok(dev.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chipset_device::io::IoError;
    use chipset_device::mmio::ExternallyManagedMmioIntercepts;
    use chipset_device::pci::PciConfigByteEnable;
    use chipset_device::pio::ExternallyManagedPortIoIntercepts;
    use chipset_device_resources::ConfigureChipsetDevice;
    use chipset_device_resources::LineSetId;
    use chipset_device_resources::ResolveChipsetDeviceHandleParams;
    use guestmem::GuestMemory;
    use missing_dev_resources::MissingDevHandle;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use parking_lot::Mutex;
    use std::sync::Arc;
    use test_with_tracing::test;
    use vm_resource::ResolveResource;
    use vmcore::line_interrupt::LineInterrupt;
    use vmcore::vm_task::SingleDriverBackend;
    use vmcore::vm_task::VmTaskDriverSource;
    use vmcore::vmtime::VmTime;
    use vmcore::vmtime::VmTimeKeeper;

    const TEST_VENDOR_ID: u16 = 0x1234;
    const TEST_DEVICE_ID: u16 = 0xabcd;
    const TEST_ID_DWORD: u32 = ((TEST_DEVICE_ID as u32) << 16) | TEST_VENDOR_ID as u32;
    const SENTINEL_DWORD: u32 = 0x1234_5678;
    const ALT_SENTINEL_DWORD: u32 = 0x7654_3210;
    const ALL_ONES_BYTE: u8 = 0xff;
    const TEST_BDF: (u8, u8, u8) = (7, 21, 3);
    const ERROR_BDF: (u8, u8, u8) = (2, 3, 1);
    const LIFECYCLE_BDF: (u8, u8, u8) = (1, 2, 3);
    const GUEST_MEM_SIZE: usize = 4096;
    const PCI_CONFIG_EXPECTATIONS: [(u16, u32); 7] = [
        (0, TEST_ID_DWORD),
        (4, 0),
        (8, 0),
        (0xc, 0),
        (0x10, 0),
        (0x2c, 0),
        (0x3c, 0),
    ];

    #[derive(Debug, PartialEq, Eq)]
    enum Registration {
        Created(&'static str, String, u64),
        Mapped(&'static str, String, u64),
        Dropped(&'static str, String),
    }

    #[derive(Default)]
    struct Registrar(Arc<Mutex<Vec<Registration>>>);

    struct Control<Address> {
        kind: &'static str,
        name: String,
        length: Address,
        address: Option<Address>,
        log: Arc<Mutex<Vec<Registration>>>,
    }

    impl<Address> Drop for Control<Address> {
        fn drop(&mut self) {
            self.log
                .lock()
                .push(Registration::Dropped(self.kind, self.name.clone()));
        }
    }

    macro_rules! recording_registrar {
        ($register:ident, $control:ident, $address:ty, $kind:literal) => {
            impl $register for Registrar {
                fn new_io_region(&mut self, name: &str, length: $address) -> Box<dyn $control> {
                    self.0
                        .lock()
                        .push(Registration::Created($kind, name.into(), length.into()));
                    Box::new(Control::<$address> {
                        kind: $kind,
                        name: name.into(),
                        length,
                        address: None,
                        log: self.0.clone(),
                    })
                }
            }
            impl $control for Control<$address> {
                fn region_name(&self) -> &str {
                    &self.name
                }
                fn map(&mut self, address: $address) {
                    self.address = Some(address);
                    self.log.lock().push(Registration::Mapped(
                        $kind,
                        self.name.clone(),
                        address.into(),
                    ));
                }
                fn unmap(&mut self) {
                    self.address = None;
                }
                fn addr(&self) -> Option<$address> {
                    self.address
                }
                fn len(&self) -> $address {
                    self.length
                }
                fn offset_of(&self, address: $address) -> Option<$address> {
                    address
                        .checked_sub(self.address?)
                        .filter(|&offset| offset < self.length)
                }
            }
        };
    }
    recording_registrar!(RegisterMmioIntercept, ControlMmioIntercept, u64, "mmio");
    recording_registrar!(RegisterPortIoIntercept, ControlPortIoIntercept, u16, "pio");

    #[derive(Default)]
    struct TestConfiguration {
        omitted_saved_state_calls: usize,
    }

    impl ConfigureChipsetDevice for TestConfiguration {
        fn new_line(&mut self, _id: LineSetId, _name: &str, _vector: u32) -> LineInterrupt {
            panic!("a missing device must not allocate interrupt lines");
        }
        fn add_line_target(&mut self, _id: LineSetId, _range: RangeInclusive<u32>, _start: u32) {
            panic!("a missing device must not register interrupt targets");
        }
        fn omit_saved_state(&mut self) {
            self.omitted_saved_state_calls += 1;
        }
    }

    fn pci_read(
        device: &mut MissingDev,
        offset: u16,
        enable: PciConfigByteEnable,
        initial: u32,
    ) -> u32 {
        let mut value = initial;
        assert!(matches!(
            device.pci_cfg_read(offset, ByteEnabledDwordRead::new(&mut value, enable)),
            IoResult::Ok
        ));
        value
    }

    fn poll_ready(future: impl Future<Output = ()>) {
        let mut future = std::pin::pin!(future);
        assert!(
            future
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_ready()
        );
    }

    fn expected_registrations(specs: &[(&'static str, &str, u64, u64)]) -> Vec<Registration> {
        specs
            .iter()
            .flat_map(|&(kind, name, len, addr)| {
                [
                    Registration::Created(kind, name.into(), len),
                    Registration::Mapped(kind, name.into(), addr),
                ]
            })
            .collect()
    }

    fn assert_dropped_regions(
        log: &[Registration],
        prefix_len: usize,
        expected: &[(&'static str, &str)],
    ) {
        let dropped = &log[prefix_len..];
        assert_eq!(dropped.len(), expected.len());
        for &(kind, name) in expected {
            assert!(dropped.contains(&Registration::Dropped(kind, name.into())));
        }
    }

    fn make_external_device(manifest: MissingDevManifest) -> MissingDev {
        MissingDev::from_manifest(
            manifest,
            &mut ExternallyManagedMmioIntercepts,
            &mut ExternallyManagedPortIoIntercepts,
        )
    }

    async fn resolve_handle(
        driver: DefaultDriver,
        handle: MissingDevHandle,
        mmio: &mut Registrar,
        pio: &mut Registrar,
        config: &mut TestConfiguration,
    ) -> chipset_device_resources::ErasedChipsetDevice {
        let keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
        let vmtime = keeper.builder().build(&driver).await.unwrap();
        let task_driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
        let memory = GuestMemory::allocate(GUEST_MEM_SIZE);
        resolver::MissingDevResolver
            .resolve(
                handle,
                ResolveChipsetDeviceHandleParams {
                    device_name: "missing",
                    guest_memory: &memory,
                    encrypted_guest_memory: &memory,
                    vmtime: &vmtime,
                    is_restoring: true,
                    configure: config,
                    task_driver_source: &task_driver_source,
                    register_mmio: mmio,
                    register_pio: pio,
                },
            )
            .unwrap()
            .0
    }

    // Test: Read and write the default device at low and high MMIO/PIO
    //       addresses.
    // Expected: Reads return only 0xff, writes do not affect later reads,
    //       PCI is unavailable, and save returns SaveError::NotSupported.
    #[test]
    fn missing_io_reads_all_ones_and_ignores_writes() {
        let mut device = MissingDev::default();
        assert!(device.supports_mmio().is_some());
        assert!(device.supports_pio().is_some());
        assert!(device.supports_pci().is_none());
        for length in [0, 1, 2, 4, 8, 17] {
            for address in [0, 0x1234, u64::MAX] {
                let mut bytes = vec![0x27; length];
                assert!(matches!(device.mmio_write(address, &bytes), IoResult::Ok));
                assert!(matches!(
                    device.mmio_read(address, &mut bytes),
                    IoResult::Ok
                ));
                assert_eq!(bytes, vec![ALL_ONES_BYTE; length]);
            }
            for address in [0, 0x1234, u16::MAX] {
                let mut bytes = vec![0x81; length];
                assert!(matches!(device.io_write(address, &bytes), IoResult::Ok));
                assert!(matches!(device.io_read(address, &mut bytes), IoResult::Ok));
                assert_eq!(bytes, vec![ALL_ONES_BYTE; length]);
            }
        }
        assert!(matches!(device.save(), Err(SaveError::NotSupported)));
    }

    // Test: Instantiate named inclusive PIO/MMIO ranges, including one-byte
    //       and highest-address regions.
    // Expected: Each range registers its inclusive length/base and every
    //       intercept remains alive until device drop.
    #[test]
    fn manifest_maps_inclusive_regions_and_retains_intercepts() {
        let mut registrar = Registrar::default();
        let mut pio = Registrar(registrar.0.clone());
        let device = MissingDev::from_manifest(
            MissingDevManifest::new()
                .claim_pio("single", 0x1234..=0x1234)
                .claim_pio("top ports", 0xfffe..=0xffff)
                .claim_mmio("low", 0..=0)
                .claim_mmio("top memory", (u64::MAX - 15)..=u64::MAX),
            &mut registrar,
            &mut pio,
        );
        let specs = [
            ("pio", "single", 1, 0x1234),
            ("pio", "top ports", 2, 0xfffe),
            ("mmio", "low", 1, 0),
            ("mmio", "top memory", 16, u64::MAX - 15),
        ];
        let expected = expected_registrations(&specs);
        assert_eq!(*registrar.0.lock(), expected);
        drop(device);
        let drops: Vec<_> = specs.iter().map(|&(k, n, _, _)| (k, n)).collect();
        assert_dropped_regions(&registrar.0.lock(), expected.len(), &drops);
    }

    // Test: Claim PCI twice, read partial lanes, and write identity, command,
    //       BAR, and timing config dwords.
    // Expected: The last claim supplies BDF/IDs, disabled lanes stay intact,
    //       and configuration writes leave all registers unchanged.
    #[test]
    fn pci_stub_preserves_identity_and_ignores_configuration_writes() {
        let mut device = make_external_device(
            MissingDevManifest::new()
                .claim_pci((0, 0, 0), 1, 2)
                .claim_pci(TEST_BDF, TEST_VENDOR_ID, TEST_DEVICE_ID),
        );
        assert!(device.supports_pci().is_some());
        assert_eq!(device.suggested_bdf(), Some(TEST_BDF));
        let hi = PciConfigByteEnable::HIGH_WORD;
        assert_eq!(pci_read(&mut device, 0, hi, SENTINEL_DWORD), 0xabcd_5678);
        let full = PciConfigByteEnable::FULL;
        for (offset, expected) in PCI_CONFIG_EXPECTATIONS {
            assert_eq!(
                pci_read(&mut device, offset, full, SENTINEL_DWORD),
                expected
            );
            let write = ByteEnabledDwordWrite::with_all_bytes_enabled(u32::MAX);
            assert!(matches!(device.pci_cfg_write(offset, write), IoResult::Ok));
            assert_eq!(
                pci_read(&mut device, offset, full, SENTINEL_DWORD),
                expected
            );
        }
    }

    // Test: Run start, stop, and reset on a PCI-claiming MissingDev.
    // Expected: Suggested BDF and advertised vendor/device IDs survive intact.
    #[test]
    fn pci_stub_preserves_identity_across_lifecycle() {
        let mut device = make_external_device(MissingDevManifest::new().claim_pci(
            TEST_BDF,
            TEST_VENDOR_ID,
            TEST_DEVICE_ID,
        ));
        device.start();
        poll_ready(device.stop());
        poll_ready(device.reset());
        assert_eq!(device.suggested_bdf(), Some(TEST_BDF));
        assert_eq!(
            pci_read(&mut device, 0, PciConfigByteEnable::FULL, SENTINEL_DWORD),
            TEST_ID_DWORD
        );
    }

    // Test: Resolve inclusive PIO and MMIO ranges through MissingDevResolver.
    // Expected: Resolution omits saved state once and maps exact spans.
    #[async_test]
    async fn resolver_omits_saved_state_and_maps_ranges(driver: DefaultDriver) {
        let mut config = TestConfiguration::default();
        let mut mmio = Registrar::default();
        let mut pio = Registrar(mmio.0.clone());
        let handle = MissingDevHandle::new()
            .claim_pio("ports", 0xfff0..=0xffff)
            .claim_mmio("memory", 0x2000..=0x2001);
        let _resolved = resolve_handle(driver, handle, &mut mmio, &mut pio, &mut config).await;
        assert_eq!(config.omitted_saved_state_calls, 1);
        assert_eq!(
            *mmio.0.lock(),
            [
                Registration::Created("pio", "ports".into(), 16),
                Registration::Mapped("pio", "ports".into(), 0xfff0),
                Registration::Created("mmio", "memory".into(), 2),
                Registration::Mapped("mmio", "memory".into(), 0x2000),
            ]
        );
    }

    // Test: Query PCI and perform MMIO/PIO reads on a resolved MissingDev.
    // Expected: PCI is absent and MMIO/PIO reads fill buffers with 0xff.
    #[async_test]
    async fn resolver_serves_all_ones_io_without_pci(driver: DefaultDriver) {
        let mut config = TestConfiguration::default();
        let mut mmio = Registrar::default();
        let mut pio = Registrar(mmio.0.clone());
        let handle = MissingDevHandle::new()
            .claim_pio("ports", 0xfff0..=0xffff)
            .claim_mmio("memory", 0x2000..=0x2001);
        let mut resolved = resolve_handle(driver, handle, &mut mmio, &mut pio, &mut config).await;
        assert!(resolved.supports_pci().is_none());
        let mut bytes = [0x27; 2];
        let mmio_io = resolved.supports_mmio().unwrap();
        assert!(matches!(
            mmio_io.mmio_read(0x2000, &mut bytes),
            IoResult::Ok
        ));
        assert_eq!(bytes, [ALL_ONES_BYTE; 2]);
        bytes.fill(0x81);
        let pio_io = resolved.supports_pio().unwrap();
        assert!(matches!(pio_io.io_read(0xfffe, &mut bytes), IoResult::Ok));
        assert_eq!(bytes, [ALL_ONES_BYTE; 2]);
    }

    // Test: Read and write unaligned and out-of-range PCI config offsets.
    // Expected: Reads return UnalignedAccess or InvalidRegister without
    //       modifying the destination, and writes are silently accepted.
    #[test]
    fn pci_malformed_offsets_return_errors_without_clobbering_dest() {
        let mut device = make_external_device(MissingDevManifest::new().claim_pci(
            ERROR_BDF,
            TEST_VENDOR_ID,
            TEST_DEVICE_ID,
        ));
        let pci = device.supports_pci().unwrap();
        for (offset, expected) in [
            (1, IoError::UnalignedAccess),
            (2, IoError::UnalignedAccess),
            (3, IoError::UnalignedAccess),
            (0x1000, IoError::InvalidRegister),
            (0xfffc, IoError::InvalidRegister),
        ] {
            let mut value = ALT_SENTINEL_DWORD;
            let read = ByteEnabledDwordRead::with_all_bytes_enabled(&mut value);
            let IoResult::Err(error) = pci.pci_cfg_read(offset, read) else {
                panic!("expected PCI read error at {offset:#x}");
            };
            assert_eq!(
                std::mem::discriminant(&error),
                std::mem::discriminant(&expected),
                "offset {offset:#x}"
            );
            assert_eq!(value, ALT_SENTINEL_DWORD, "offset {offset:#x}");
            let write = ByteEnabledDwordWrite::new(u32::MAX, PciConfigByteEnable::BYTE1);
            assert!(matches!(pci.pci_cfg_write(offset, write), IoResult::Ok));
        }
    }

    // Test: Read each individual byte lane and low word of PCI offset 0.
    // Expected: Only enabled lanes receive vendor/device bytes while disabled
    //       lanes retain the caller's sentinel bits.
    #[test]
    fn pci_cfg_read_updates_only_enabled_identity_byte_lanes() {
        let mut device = make_external_device(MissingDevManifest::new().claim_pci(
            ERROR_BDF,
            TEST_VENDOR_ID,
            TEST_DEVICE_ID,
        ));
        for (enable, expected) in [
            (PciConfigByteEnable::BYTE0, 0x7654_3234),
            (PciConfigByteEnable::BYTE1, 0x7654_1210),
            (PciConfigByteEnable::BYTE2, 0x76cd_3210),
            (PciConfigByteEnable::BYTE3, 0xab54_3210),
            (PciConfigByteEnable::LOW_WORD, 0x7654_1234),
        ] {
            assert_eq!(
                pci_read(&mut device, 0, enable, ALT_SENTINEL_DWORD),
                expected,
                "byte enable {enable:?}"
            );
        }
    }

    // Test: Start, stop, reset, and restart a mapped device, then drop it.
    // Expected: Lifecycle transitions keep intercepts without remapping, and
    //       dropping the device releases both PIO and MMIO intercepts.
    #[test]
    fn lifecycle_transitions_retain_mappings_until_drop() {
        let mut mmio = Registrar::default();
        let mut pio = Registrar(mmio.0.clone());
        let mut device = MissingDev::from_manifest(
            MissingDevManifest::new()
                .claim_pio("ports", 0x80..=0x83)
                .claim_mmio("memory", 0x1_0000_0000..=0x1_0000_0007)
                .claim_pci(LIFECYCLE_BDF, TEST_VENDOR_ID, TEST_DEVICE_ID),
            &mut mmio,
            &mut pio,
        );
        let mappings = [
            Registration::Created("pio", "ports".into(), 4),
            Registration::Mapped("pio", "ports".into(), 0x80),
            Registration::Created("mmio", "memory".into(), 8),
            Registration::Mapped("mmio", "memory".into(), 0x1_0000_0000),
        ];
        device.start();
        poll_ready(device.stop());
        poll_ready(device.reset());
        device.start();
        assert_eq!(*mmio.0.lock(), mappings);
        assert_eq!(device.suggested_bdf(), Some(LIFECYCLE_BDF));
        drop(device);
        let log = mmio.0.lock();
        assert_eq!(&log[..4], mappings);
        assert_dropped_regions(&log, 4, &[("pio", "ports"), ("mmio", "memory")]);
    }

    // Test: Instantiate a fresh default MissingDevManifest with recording
    //       registrars and perform an MMIO read.
    // Expected: No intercepts are registered or dropped, PCI is absent, and
    //       MMIO reads still return all-ones bytes.
    #[test]
    fn fresh_empty_manifest_inherits_no_claims_or_pci() {
        let mut mmio = Registrar::default();
        let mut pio = Registrar(mmio.0.clone());
        let mut empty =
            MissingDev::from_manifest(MissingDevManifest::default(), &mut mmio, &mut pio);
        assert!(mmio.0.lock().is_empty());
        assert!(empty.supports_pci().is_none());
        let mut bytes = [0x12, 0x34];
        assert!(matches!(
            empty
                .supports_mmio()
                .unwrap()
                .mmio_read(0x1_0000_0000, &mut bytes),
            IoResult::Ok
        ));
        assert_eq!(bytes, [ALL_ONES_BYTE; 2]);
        drop(empty);
        assert!(mmio.0.lock().is_empty());
    }
}
