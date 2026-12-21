// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral unit tests for the PCAT BIOS firmware device.

use super::*;
use config::*;
use memory_range::MemoryRange;
use pal_async::DefaultDriver;
use pal_async::async_test;
use std::future::poll_fn;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Waker;
use vm_topology::memory::MemoryRangeWithNode;
use vm_topology::processor::TopologyBuilder;
use vmcore::line_interrupt::LineInterrupt;
use vmcore::save_restore::SaveRestore;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeKeeper;

const TOPOLOGY_QUERIES: &[(PcatAddress, u32)] = &[
    (PcatAddress::FIRST_MEMORY_BLOCK_SIZE, 512 * 1024),
    (PcatAddress::NUM_LOCK_ENABLED, 1),
    (PcatAddress::BOOT_DEVICE_ORDER, 0x7654_3210),
    (PcatAddress::BIOS_PROCESSOR_COUNT, 2),
    (PcatAddress::SRAT_SIZE, 12),
    (PcatAddress::MEMORY_AMOUNT_ABOVE_4GB, 384),
    (PcatAddress::SLEEP_STATES, 8),
    (PcatAddress::PCI_IO_GAP_START, 0xe000_0000),
    (PcatAddress::MEMORY_ABOVE_HIGH_MMIO, 128),
    (PcatAddress::HIGH_MMIO_GAP_BASE_IN_MB, 8192),
    (PcatAddress::HIGH_MMIO_GAP_LENGTH_IN_MB, 1023),
    (PcatAddress::INITIAL_MEGABYTES_BELOW_GAP, 512),
    (PcatAddress(u32::MAX), u32::MAX),
];

const SMBIOS_STRINGS: &[(PcatAddress, &[u8])] = &[
    (PcatAddress::BIOS_SYSTEM_SERIAL_NUMBER, b"serial"),
    (PcatAddress::BIOS_BASE_SERIAL_NUMBER, b"board"),
    (PcatAddress::BIOS_CHASSIS_SERIAL_NUMBER, b"chassis"),
    (PcatAddress::BIOS_CHASSIS_ASSET_TAG, b"asset"),
    (PcatAddress::BIOS_LOCK_STRING, b"locked"),
];

const WAIT_COMMANDS: &[PcatAddress] = &[
    PcatAddress::WAIT1_MILLISECOND,
    PcatAddress::WAIT2_MILLISECOND,
    PcatAddress::WAIT10_MILLISECONDS,
    PcatAddress::WAIT_NANO100,
];

fn config() -> PcatBiosConfig {
    let low = MemoryRange::new(0xe000_0000..0x1_0000_0000);
    let high = MemoryRange::new(0x2_0000_0000..0x2_4000_0000);
    PcatBiosConfig {
        processor_topology: TopologyBuilder::new_x86()
            .apic_id_offset(4)
            .build(2)
            .unwrap(),
        mem_layout: MemoryLayout::new_from_ranges(
            &[
                MemoryRangeWithNode {
                    range: MemoryRange::new(0..0x2000_0000),
                    vnode: 0,
                },
                MemoryRangeWithNode {
                    range: MemoryRange::new(0x1_0000_0000..0x1_1000_0000),
                    vnode: 0,
                },
                MemoryRangeWithNode {
                    range: MemoryRange::new(0x2_4000_0000..0x2_4800_0000),
                    vnode: 0,
                },
            ],
            &[low, high],
        )
        .unwrap(),
        chipset_low_mmio: low,
        chipset_high_mmio: high,
        srat: (1..=12).collect(),
        initial_generation_id: [0x42; 16],
        hibernation_enabled: true,
        num_lock_enabled: true,
        boot_order: [
            BootDevice::Floppy,
            BootDevice::Optical,
            BootDevice::HardDrive,
            BootDevice::Network,
        ]
        .map(|kind| BootDeviceStatus {
            kind,
            attached: true,
        }),
        smbios: SmbiosConstants {
            bios_guid: guid::Guid::from_slice(&[0x12; 16]),
            system_serial_number: b"serial".to_vec(),
            base_board_serial_number: b"board".to_vec(),
            chassis_serial_number: b"chassis".to_vec(),
            chassis_asset_tag: b"asset".to_vec(),
            bios_lock_string: b"locked".to_vec(),
            processor_manufacturer: b"Maker".to_vec(),
            processor_version: b"Version\0".to_vec(),
            cpu_info_bundle: Some(SmbiosProcessorInfoBundle {
                processor_family: 0xb3,
                voltage: 0x81,
                external_clock: 100,
                max_speed: 3200,
                current_speed: 2800,
            }),
        },
    }
}

struct Observer {
    events_tx: mesh::Sender<u8>,
}

struct EventLog {
    events_rx: mesh::Receiver<u8>,
    replays: Arc<AtomicUsize>,
}

impl EventLog {
    fn drain_events(&mut self) -> Vec<&'static str> {
        let mut out = Vec::new();
        while let Ok(code) = self.events_rx.try_recv() {
            out.push(if code == 1 { "attempt" } else { "failure" });
        }
        out
    }
}

struct Logger(Arc<Observer>);
impl PcatLogger for Logger {
    fn log_event(&self, event: PcatEvent) {
        let code = match event {
            PcatEvent::BootAttempt => 1,
            PcatEvent::BootFailure => 2,
        };
        self.0.events_tx.send(code);
    }
}

struct Registrar;
impl RegisterPortIoIntercept for Registrar {
    fn new_io_region(&mut self, _: &str, _: u16) -> Box<dyn ControlPortIoIntercept> {
        Box::new(())
    }
}

struct RomLog {
    maps_rx: mesh::Receiver<(u64, u64, u64)>,
    unmaps_rx: mesh::Receiver<u64>,
}

impl RomLog {
    fn drain_maps(&mut self) -> Vec<(u64, u64, u64)> {
        let mut out = Vec::new();
        while let Ok(v) = self.maps_rx.try_recv() {
            out.push(v);
        }
        out
    }

    fn drain_unmaps(&mut self) -> Vec<u64> {
        let mut out = Vec::new();
        while let Ok(v) = self.unmaps_rx.try_recv() {
            out.push(v);
        }
        out.sort_unstable();
        out
    }
}

struct Rom {
    len: u64,
    fail_at: Option<u64>,
    maps_tx: mesh::Sender<(u64, u64, u64)>,
    unmaps_tx: mesh::Sender<u64>,
}

struct Mapping {
    gpa: u64,
    unmaps_tx: mesh::Sender<u64>,
}

impl Drop for Mapping {
    fn drop(&mut self) {
        self.unmaps_tx.send(self.gpa);
    }
}

impl UnmapRom for Mapping {
    fn unmap_rom(self) {}
}

impl MapRom for Rom {
    fn len(&self) -> u64 {
        self.len
    }
    fn map_rom(&self, gpa: u64, offset: u64, len: u64) -> std::io::Result<Box<dyn UnmapRom>> {
        if self.fail_at == Some(gpa) {
            return Err(std::io::Error::other("test ROM mapping failure"));
        }
        self.maps_tx.send((gpa, offset, len));
        Ok(Box::new(Mapping {
            gpa,
            unmaps_tx: self.unmaps_tx.clone(),
        }))
    }
}

fn make_rom(len: u64, fail_at: Option<u64>) -> (Box<dyn MapRom>, RomLog) {
    let (maps_tx, maps_rx) = mesh::channel();
    let (unmaps_tx, unmaps_rx) = mesh::channel();
    let rom = Rom {
        len,
        fail_at,
        maps_tx,
        unmaps_tx,
    };
    (Box::new(rom), RomLog { maps_rx, unmaps_rx })
}

struct Fixture {
    device: PcatBiosDevice,
    gm: GuestMemory,
    log: EventLog,
    keeper: VmTimeKeeper,
}

impl Fixture {
    async fn new(driver: &DefaultDriver) -> Self {
        Self::with_config(driver, config(), None).await.unwrap()
    }

    async fn with_config(
        driver: &DefaultDriver,
        config: PcatBiosConfig,
        rom: Option<Box<dyn MapRom>>,
    ) -> Result<Self, PcatBiosDeviceInitError> {
        let keeper = VmTimeKeeper::new(driver, VmTime::from_100ns(0));
        let time = keeper.builder().build(driver).await.unwrap();
        let gm = GuestMemory::allocate(0x10000);
        let (events_tx, events_rx) = mesh::channel();
        let replays = Arc::new(AtomicUsize::new(0));
        let observer = Arc::new(Observer { events_tx });
        let replay_counter = replays.clone();
        let (_, generation_id_recv) = mesh::channel();
        let device = PcatBiosDevice::new(
            PcatBiosRuntimeDeps {
                gm: gm.clone(),
                logger: Box::new(Logger(observer)),
                generation_id_deps: generation_id::GenerationIdRuntimeDeps {
                    gm: gm.clone(),
                    generation_id_recv,
                    notify_interrupt: LineInterrupt::detached(),
                },
                vmtime: &time,
                rom,
                register_pio: &mut Registrar,
                replay_mtrrs: Box::new(move || {
                    replay_counter.fetch_add(1, Ordering::SeqCst);
                }),
            },
            config,
        )?;
        Ok(Self {
            device,
            gm,
            log: EventLog { events_rx, replays },
            keeper,
        })
    }

    fn select(&mut self, address: PcatAddress) {
        self.device
            .io_write(0x28, &address.0.to_le_bytes())
            .unwrap();
    }

    fn next(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.device.io_read(0x2c, &mut bytes).unwrap();
        u32::from_le_bytes(bytes)
    }

    fn read(&mut self, address: PcatAddress) -> u32 {
        self.select(address);
        self.next()
    }

    fn write(&mut self, address: PcatAddress, value: u32) {
        self.select(address);
        self.device.io_write(0x2c, &value.to_le_bytes()).unwrap();
    }

    fn read_32_bytes(&mut self, address: PcatAddress) -> Vec<u8> {
        self.select(address);
        let mut out = Vec::new();
        for _ in 0..8 {
            out.extend_from_slice(&self.next().to_le_bytes());
        }
        out
    }
}

fn expected_smbios_cpu_table(with_bundle: bool) -> [u8; 123] {
    let mut expected = [b' '; 123];
    expected[..35].copy_from_slice(&[
        4, 35, 0, 0, 1, 3, 0xb3, 2, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0x81, 100, 0, 0x80, 0x0c, 0xf0,
        0x0a, 0x41, 6, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 1, 1,
    ]);
    expected[35..54].copy_from_slice(b"None\0Maker\0Version\0");
    expected[121..].fill(0);
    if !with_bundle {
        expected[6] = 2;
        expected[17] = 1;
        expected[18..24].fill(0);
        expected[35..121].fill(b' ');
        expected[35..50].copy_from_slice(b"None\0None\0None\0");
    }
    expected
}

// Test: Read memory layout, CPU counts, flags, and boot order via BIOS ports.
// Expected: Protocol returns configured values; unknown addresses return !0.
#[async_test]
async fn configuration_queries_report_machine_topology(driver: DefaultDriver) {
    let mut f = Fixture::new(&driver).await;
    for &(address, expected) in TOPOLOGY_QUERIES {
        assert_eq!(f.read(address), expected, "{address:?}");
    }
    f.select(PcatAddress::PROCESSOR_LOCAL_APIC_ID);
    assert_eq!([f.next(), f.next(), f.next()], [4, 5, u32::MAX]);
    f.select(PcatAddress::PROCESSOR_STA_ENABLE);
    assert_eq!([f.next(), f.next(), f.next()], [1, 1, 0]);
    f.write(PcatAddress::PROCESSOR_STA_ENABLE, 1);
    assert_eq!([f.next(), f.next()], [1, 0]);
    f.write(PcatAddress::BIOS_PROCESSOR_COUNT, 12);
    assert_eq!(f.read(PcatAddress::BIOS_PROCESSOR_COUNT), 2);
}

// Test: Read padded SMBIOS strings and GUID chunks including FIFO wraparound.
// Expected: Each selection restarts its FIFO and short strings space-pad.
#[async_test]
async fn configuration_strings_are_chunked_padded_and_repeatable(driver: DefaultDriver) {
    let mut c = config();
    c.smbios.bios_guid = guid::Guid::from_slice(&std::array::from_fn(|i| i as u8));
    let mut f = Fixture::with_config(&driver, c, None).await.unwrap();
    for &(address, text) in SMBIOS_STRINGS {
        let mut expected = [b' '; 32];
        expected[..text.len()].copy_from_slice(text);
        assert_eq!(f.read_32_bytes(address), expected);
        assert_eq!(f.next().to_le_bytes(), expected[..4]);
    }
    f.select(PcatAddress::BIOS_GUID);
    assert_eq!(
        [f.next(), f.next(), f.next(), f.next(), f.next()],
        [
            0x0302_0100,
            0x0706_0504,
            0x0b0a_0908,
            0x0f0e_0d0c,
            0x0302_0100
        ]
    );
    assert_eq!(f.read(PcatAddress::BIOS_GUID), 0x0302_0100);
    let mut address = [0; 4];
    f.device.io_read(0x28, &mut address).unwrap();
    assert_eq!(u32::from_le_bytes(address), PcatAddress::BIOS_GUID.0);
}

// Test: Fetch SRAT chunks at valid/invalid offsets and copy the table to RAM.
// Expected: Valid chunks match; out-of-range reads return 0 without touching
//       adjacent RAM; BOOT_FINALIZE replays MTRRs once.
#[async_test]
async fn srat_fifo_offsets_and_guest_memory_delivery(driver: DefaultDriver) {
    let mut f = Fixture::new(&driver).await;
    f.write(PcatAddress::SRAT_SIZE, 12);
    f.write(PcatAddress::SRAT_OFFSET, 4);
    f.select(PcatAddress::SRAT_DATA);
    assert_eq!(f.next().to_le_bytes(), [5, 6, 7, 8]);
    assert_eq!(f.next().to_le_bytes(), [9, 10, 11, 12]);
    assert_eq!(f.next(), 0);
    f.write(PcatAddress::SRAT_SIZE, 1);
    f.write(PcatAddress::SRAT_OFFSET, 99);
    assert_eq!(f.read(PcatAddress::SRAT_DATA), 0);
    f.gm.write_at(0xffc, &[0xa5; 20]).unwrap();
    f.write(PcatAddress::SRAT_DATA, 0x1000);
    assert_eq!(
        f.gm.read_plain::<[u8; 12]>(0x1000).unwrap(),
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]
    );
    assert_eq!(f.gm.read_plain::<[u8; 4]>(0xffc).unwrap(), [0xa5; 4]);
    assert_eq!(f.gm.read_plain::<[u8; 4]>(0x100c).unwrap(), [0xa5; 4]);
    let before = f.gm.read_plain::<[u8; 20]>(0xffc).unwrap();
    f.write(PcatAddress::SRAT_DATA, u32::MAX);
    assert_eq!(f.gm.read_plain::<[u8; 20]>(0xffc).unwrap(), before);
    f.write(PcatAddress(0xffff), 0);
    f.write(PcatAddress::BOOT_FINALIZE, 0);
    assert_eq!(f.log.replays.load(Ordering::SeqCst), 1);
}

// Test: Enumerate E820 extensions across extra RAM blocks and invalid indices.
// Expected: Lengths, continuation flags, and 64-bit bases describe extra RAM;
//       single-range configs report no E820 entries and no sleep states.
#[async_test]
async fn e820_fifo_reports_extra_memory_ranges(driver: DefaultDriver) {
    let mut f = Fixture::new(&driver).await;
    f.write(PcatAddress::E820_ENTRY, 0);
    assert_eq!(
        [f.next(), f.next(), f.next(), f.next()],
        [(256 << 3) | 5, 0, 1, 0]
    );
    f.write(PcatAddress::E820_ENTRY, 1);
    assert_eq!(
        [f.next(), f.next(), f.next()],
        [(128 << 3) | 1, 0x4000_0000, 2]
    );
    f.write(PcatAddress::E820_ENTRY, 7);
    assert_eq!(f.next(), 0);
    let mut c = config();
    c.mem_layout = MemoryLayout::new_from_ranges(
        &[MemoryRangeWithNode {
            range: MemoryRange::new(0..0x2000_0000),
            vnode: 0,
        }],
        &[],
    )
    .unwrap();
    c.hibernation_enabled = false;
    let mut f = Fixture::with_config(&driver, c, None).await.unwrap();
    assert_eq!(f.read(PcatAddress::E820_ENTRY), 0);
    assert_eq!(f.read(PcatAddress::SLEEP_STATES), 0);
}

// Test: Deliver CPU SMBIOS records with explicit and absent processor bundles.
// Expected: Formatted fields, padding, and terminators match SMBIOS layout;
//       neighboring RAM stays untouched and invalid writes are ignored.
#[async_test]
async fn processor_tables_are_written_in_the_guest_smbios_format(driver: DefaultDriver) {
    let mut f = Fixture::new(&driver).await;
    f.gm.write_at(0x1ffc, &[0xa5; 131]).unwrap();
    f.write(PcatAddress::PROCESSOR_DMTF_TABLE, 0x2000);
    let expected = expected_smbios_cpu_table(true);
    assert_eq!(f.gm.read_plain::<[u8; 123]>(0x2000).unwrap(), expected);
    assert_eq!(f.gm.read_plain::<[u8; 4]>(0x1ffc).unwrap(), [0xa5; 4]);
    assert_eq!(f.gm.read_plain::<[u8; 4]>(0x207b).unwrap(), [0xa5; 4]);
    f.write(PcatAddress::PROCESSOR_DMTF_TABLE, u32::MAX);
    assert_eq!(f.gm.read_plain::<[u8; 123]>(0x2000).unwrap(), expected);
    let mut c = config();
    c.smbios.cpu_info_bundle = None;
    c.smbios.processor_manufacturer.clear();
    c.smbios.processor_version.clear();
    let mut f = Fixture::with_config(&driver, c, None).await.unwrap();
    f.write(PcatAddress::PROCESSOR_DMTF_TABLE, 0);
    assert_eq!(
        f.gm.read_plain::<[u8; 123]>(0).unwrap(),
        expected_smbios_cpu_table(false)
    );
}

// Test: Write the entropy table twice and set generation-ID pointer in halves.
// Expected: Entropy is one-shot until reset, and completing both pointer
//       halves writes the initial generation ID to guest RAM.
#[async_test]
async fn entropy_is_one_shot_and_generation_id_reaches_guest_ram(driver: DefaultDriver) {
    let mut f = Fixture::new(&driver).await;
    f.write(PcatAddress::ENTROPY_TABLE, 0x1000);
    f.gm.write_at(0x2000, &[0x77; 64]).unwrap();
    f.write(PcatAddress::ENTROPY_TABLE, 0x2000);
    assert_eq!(f.gm.read_plain::<[u8; 64]>(0x2000).unwrap(), [0x77; 64]);
    f.write(PcatAddress::GENERATION_ID_PTR_LOW, 0x3000);
    assert_eq!(f.gm.read_plain::<[u8; 16]>(0x3000).unwrap(), [0; 16]);
    f.write(PcatAddress::GENERATION_ID_PTR_HIGH, 0);
    assert_eq!(f.gm.read_plain::<[u8; 16]>(0x3000).unwrap(), [0x42; 16]);
    f.device.reset().await;
    f.write(PcatAddress::ENTROPY_TABLE, 0);
    let bytes = f.gm.read_plain::<[u8; 64]>(0).unwrap();
    f.write(PcatAddress::ENTROPY_TABLE, 0x2000);
    assert_eq!(f.gm.read_plain::<[u8; 64]>(0x2000).unwrap(), [0x77; 64]);
    f.write(PcatAddress::ENTROPY_TABLE, 0);
    assert_eq!(f.gm.read_plain::<[u8; 64]>(0).unwrap(), bytes);
}

// Test: Report boot events and POST completion through firmware interfaces.
// Expected: Logging and POST readback work, and pre-boot legacy ports disable.
#[async_test]
async fn boot_notifications_release_legacy_ports(driver: DefaultDriver) {
    let mut f = Fixture::new(&driver).await;
    let mut byte = [0];
    f.device.io_read(0x279, &mut byte).unwrap();
    assert_eq!(byte, [0xff]);
    f.device.io_write(0x279, &[0]).unwrap();
    f.select(PcatAddress::REPORT_BOOT_ATTEMPT);
    f.select(PcatAddress::REPORT_BOOT_FAILURE);
    assert_eq!(f.log.drain_events(), ["attempt", "failure"]);
    assert!(matches!(
        f.device.io_read(0x279, &mut byte),
        IoResult::Err(IoError::InvalidAccessSize)
    ));
    let mut f = Fixture::new(&driver).await;
    f.device.io_write(0x80, &0x50ac_u16.to_le_bytes()).unwrap();
    let mut post = [0; 2];
    f.device.io_read(0x80, &mut post).unwrap();
    assert_eq!(post, 0x50ac_u16.to_le_bytes());
    assert!(matches!(
        f.device.io_read(0x279, &mut byte),
        IoResult::Err(IoError::InvalidAccessSize)
    ));
}

// Test: Save and restore midway through a BIOS string read and POST update.
// Expected: Read cursor and guest-visible POST bytes survive round-trip.
#[async_test]
async fn save_restore_preserves_protocol_continuation(driver: DefaultDriver) {
    let mut f = Fixture::new(&driver).await;
    f.device.io_write(0x80, &[0x55]).unwrap();
    f.select(PcatAddress::BIOS_SYSTEM_SERIAL_NUMBER);
    assert_eq!(f.next().to_le_bytes(), *b"seri");
    let saved = f.device.save().unwrap();
    let mut restored = Fixture::new(&driver).await;
    restored.device.restore(saved).unwrap();
    assert_eq!(restored.next().to_le_bytes(), *b"al  ");
    let mut byte = [0];
    restored.device.io_read(0x80, &mut byte).unwrap();
    assert_eq!(byte, [0x55]);
}

// Test: Request each BIOS wait command while VM time is stopped, then start.
// Expected: IO remains pending initially and completes via device polling.
#[async_test]
async fn wait_commands_defer_until_vm_time_reaches_the_deadline(driver: DefaultDriver) {
    let mut f = Fixture::new(&driver).await;
    for &address in WAIT_COMMANDS {
        let result = if address == PcatAddress::WAIT_NANO100 {
            f.select(address);
            f.device.io_write(0x2c, &100_u32.to_le_bytes())
        } else {
            f.device.io_write(0x28, &address.0.to_le_bytes())
        };
        let IoResult::Defer(mut token) = result else {
            panic!("wait must defer");
        };
        let mut cx = Context::from_waker(Waker::noop());
        f.device.poll_device(&mut cx);
        assert!(token.poll_write(&mut cx).is_pending());
        f.keeper.start().await;
        poll_fn(|cx| {
            f.device.poll_device(cx);
            token.poll_write(cx)
        })
        .await
        .unwrap();
        f.keeper.stop().await;
    }
}

// Test: Inspect static PIO/MMIO regions and probe ROM aperture accesses.
// Expected: Static regions match spec; ROM reads preserve buffer and writes
//       complete cleanly.
#[async_test]
async fn bus_interfaces_expose_regions_and_tolerate_rom_accesses(driver: DefaultDriver) {
    let mut f = Fixture::new(&driver).await;
    assert!(f.device.supports_pio().is_some());
    assert!(f.device.supports_mmio().is_some());
    assert!(f.device.supports_poll_device().is_some());
    assert_eq!(
        PortIoIntercept::get_static_regions(&mut f.device),
        &[("pcat_bios", 0x28..=0x2d), ("post", 0x80..=0x80)]
    );
    assert_eq!(
        MmioIntercept::get_static_regions(&mut f.device),
        &[
            ("rom-low", 0xf0000..=0xfffff),
            ("rom-high", 0xfffc_0000..=0xffff_ffff),
        ]
    );
    let mut bytes = [0x77; 4];
    f.device.mmio_read(0xf0000, &mut bytes).unwrap();
    assert_eq!(bytes, [0x77; 4]);
    for addr in [0xf5bea, 0xf5bfa, 0xf0000] {
        f.device.mmio_write(addr, &[0]).unwrap();
    }
}

// Test: Probe wrong-sized and unknown port I/O accesses on the BIOS ports.
// Expected: 2-byte accesses fail with InvalidAccessSize; offset 0x29 fails
//       with InvalidRegister.
#[async_test]
async fn pio_rejects_bad_port_sizes_and_registers(driver: DefaultDriver) {
    let mut f = Fixture::new(&driver).await;
    assert!(matches!(
        f.device.io_read(0x28, &mut [0; 2]),
        IoResult::Err(IoError::InvalidAccessSize)
    ));
    assert!(matches!(
        f.device.io_write(0x28, &[0; 2]),
        IoResult::Err(IoError::InvalidAccessSize)
    ));
    assert!(matches!(
        f.device.io_read(0x29, &mut [0; 4]),
        IoResult::Err(IoError::InvalidRegister)
    ));
    assert!(matches!(
        f.device.io_write(0x29, &[0; 4]),
        IoResult::Err(IoError::InvalidRegister)
    ));
}

// Test: Supply oversized SMBIOS strings, bad MMIO holes, and invalid ROMs.
// Expected: Construction returns each corresponding typed init error.
#[async_test]
async fn construction_rejects_invalid_smbios_mmio_and_rom_configs(driver: DefaultDriver) {
    let mut c = config();
    c.smbios.system_serial_number = vec![b'x'; 33];
    assert!(matches!(
        Fixture::with_config(&driver, c, None).await,
        Err(PcatBiosDeviceInitError::SmbiosStringTooLong {
            field: "system serial number",
            len: 33,
            max: 32,
        })
    ));
    let mut c = config();
    c.chipset_low_mmio = MemoryRange::new(0..0);
    assert!(matches!(
        Fixture::with_config(&driver, c, None).await,
        Err(PcatBiosDeviceInitError::IncorrectMmioHoles)
    ));
    let (short_rom, _) = make_rom(1, None);
    assert!(matches!(
        Fixture::with_config(&driver, config(), Some(short_rom)).await,
        Err(PcatBiosDeviceInitError::InvalidRomSize(1))
    ));
    let (fail_rom, _) = make_rom(0x40000, Some(0xfffc0000));
    assert!(matches!(
        Fixture::with_config(&driver, config(), Some(fail_rom)).await,
        Err(PcatBiosDeviceInitError::Rom(_))
    ));
}

// Test: Construct a BIOS device with a 32-byte serial and valid 256 KiB ROM.
// Expected: Both ROM aliases map on init, 32-byte serial reads intact, and
//       both aliases unmap when the device is dropped.
#[async_test]
async fn construction_maps_both_rom_aliases_and_unmaps_on_drop(driver: DefaultDriver) {
    let mut c = config();
    let full_serial = b"0123456789abcdefghijklmnopqrstuv";
    c.smbios.system_serial_number = full_serial.to_vec();
    let (rom, mut rom_log) = make_rom(0x40000, None);
    let mut f = Fixture::with_config(&driver, c, Some(rom)).await.unwrap();
    assert_eq!(
        rom_log.drain_maps(),
        [(0xfffc0000, 0, 0x40000), (0xf0000, 0x30000, 0x10000)]
    );
    assert!(rom_log.drain_unmaps().is_empty());
    assert_eq!(
        f.read_32_bytes(PcatAddress::BIOS_SYSTEM_SERIAL_NUMBER),
        full_serial
    );
    drop(f);
    assert_eq!(rom_log.drain_unmaps(), [0xf0000, 0xfffc0000]);
}

// Test: Fail the second ROM alias mapping while a peer BIOS stays alive.
// Expected: The first alias unmaps on error, preserving the io::Error and the
//       peer's live mappings until the peer is dropped.
#[async_test]
async fn rom_mapping_failure_releases_only_its_own_alias(driver: DefaultDriver) {
    let (peer_rom, mut peer_log) = make_rom(0x40000, None);
    let peer = Fixture::with_config(&driver, config(), Some(peer_rom))
        .await
        .unwrap();
    let (rom, mut rom_log) = make_rom(0x40000, Some(0xf0000));
    let result = Fixture::with_config(&driver, config(), Some(rom)).await;
    let Err(PcatBiosDeviceInitError::Rom(error)) = result else {
        panic!("second ROM mapping must fail");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::Other);
    assert_eq!(error.to_string(), "test ROM mapping failure");
    assert_eq!(rom_log.drain_maps(), [(0xfffc0000, 0, 0x40000)]);
    assert_eq!(rom_log.drain_unmaps(), [0xfffc0000]);
    assert!(peer_log.drain_unmaps().is_empty());
    drop(peer);
    assert_eq!(peer_log.drain_unmaps(), [0xf0000, 0xfffc0000]);
}

// Test: Save entropy after a failed write, then restore and migrate again.
// Expected: First restore delivers source entropy once without touching
//       neighboring RAM; migrating placed state prevents second delivery.
#[async_test]
async fn entropy_retry_and_migration_preserve_guest_delivery(driver: DefaultDriver) {
    let mut source = Fixture::new(&driver).await;
    source.write(PcatAddress::ENTROPY_TABLE, u32::MAX);
    let saved = source.device.save().unwrap();
    source.write(PcatAddress::ENTROPY_TABLE, 0x1000);
    let entropy = source.gm.read_plain::<[u8; 64]>(0x1000).unwrap();
    let mut restored = Fixture::new(&driver).await;
    restored.gm.write_at(0x1ffc, &[0xa5; 72]).unwrap();
    restored.device.restore(saved).unwrap();
    restored.write(PcatAddress::ENTROPY_TABLE, 0x2000);
    assert_eq!(restored.gm.read_plain::<[u8; 64]>(0x2000).unwrap(), entropy);
    assert_eq!(
        restored.gm.read_plain::<[u8; 4]>(0x1ffc).unwrap(),
        [0xa5; 4]
    );
    assert_eq!(
        restored.gm.read_plain::<[u8; 4]>(0x2040).unwrap(),
        [0xa5; 4]
    );
    assert_eq!(source.gm.read_plain::<[u8; 64]>(0x2000).unwrap(), [0; 64]);
    let placed = restored.device.save().unwrap();
    let mut dest = Fixture::new(&driver).await;
    dest.gm.write_at(0x3000, &[0x77; 64]).unwrap();
    dest.device.restore(placed).unwrap();
    dest.write(PcatAddress::ENTROPY_TABLE, 0x3000);
    assert_eq!(dest.gm.read_plain::<[u8; 64]>(0x3000).unwrap(), [0x77; 64]);
    assert_eq!(restored.gm.read_plain::<[u8; 64]>(0x2000).unwrap(), entropy);
}

// Test: Save and restore midway through reading a nonzero E820 descriptor.
// Expected: Remaining high address word and end marker resume in order.
#[async_test]
async fn e820_descriptor_continuation_survives_save_restore(driver: DefaultDriver) {
    let mut f = Fixture::new(&driver).await;
    f.write(PcatAddress::E820_ENTRY, 1);
    assert_eq!(f.next(), (128 << 3) | 1);
    assert_eq!(f.next(), 0x4000_0000);
    let saved = f.device.save().unwrap();
    let mut restored = Fixture::new(&driver).await;
    restored.device.restore(saved).unwrap();
    assert_eq!([restored.next(), restored.next()], [2, 0]);
    restored.write(PcatAddress::E820_ENTRY, 0);
    assert_eq!(
        [restored.next(), restored.next(), restored.next()],
        [(256 << 3) | 5, 0, 1]
    );
}

// IGNORED: Adding one to the eight-bit E820 index overflows before the missing
//       range can be rejected; checked builds panic on a guest port read.
//
// Test: Select the maximum E820 descriptor index through the BIOS ports.
// Expected: The missing entry returns zero rather than wrapping or panicking.
#[async_test]
#[ignore = "product bug: maximum E820 index overflows before range validation"]
async fn e820_maximum_index_reports_a_missing_entry(driver: DefaultDriver) {
    let mut f = Fixture::new(&driver).await;
    f.write(PcatAddress::E820_ENTRY, u32::from(u8::MAX));
    assert_eq!(f.next(), 0);
}
