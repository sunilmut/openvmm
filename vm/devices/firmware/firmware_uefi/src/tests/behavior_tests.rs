// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Transport, time, crypto, and boot-event behavior tests for [`UefiDevice`].

use super::*;
use pal_async::async_test;
use std::mem::offset_of;
use test_with_tracing::test;
use uefi_specs::hyperv::bios_event_log::BiosEventChannel;
use uefi_specs::hyperv::bios_event_log::EfiEventDescriptor;
use uefi_specs::hyperv::boot_bios_log::BOOT_DEVICE_EVENT_ID;
use uefi_specs::hyperv::boot_bios_log::BootDeviceStatus;
use uefi_specs::hyperv::boot_bios_log::BootEventDeviceEntry;
use uefi_specs::hyperv::crypto::CryptoCommand;
use uefi_specs::hyperv::crypto::CryptoCommandDescriptor;
use uefi_specs::hyperv::crypto::CryptoGetRandomNumberParams;
use uefi_specs::hyperv::time::VmEfiTime;
use uefi_specs::uefi::time::EFI_TIME;
use uefi_specs::uefi::time::EfiDaylight;
use uefi_specs::uefi::time::EfiTimezone;
use zerocopy::IntoBytes;

struct RecordingLogger(Arc<Mutex<Vec<UefiEvent>>>);

impl UefiLogger for RecordingLogger {
    fn log_event(&self, event: UefiEvent) {
        self.0.lock().push(event);
    }
}

async fn behavior_device(
    driver: &DefaultDriver,
    use_mmio: bool,
) -> (TestDevice, Arc<Mutex<Vec<UefiEvent>>>) {
    let mut td = test_device(driver, use_mmio).await;
    let events = Arc::new(Mutex::new(Vec::new()));
    td.dev.service.event_log =
        service::event_log::EventLogServices::new(Box::new(RecordingLogger(events.clone())));
    (td, events)
}

pub(super) fn submit(dev: &mut UefiDevice, command: UefiCommand, value: u32) {
    select(dev, command);
    assert!(matches!(
        write_register(dev, REGISTER_DATA, &value.to_ne_bytes()),
        IoResult::Ok
    ));
}

fn write_register(dev: &mut UefiDevice, offset: u16, bytes: &[u8]) -> IoResult {
    if dev.use_mmio {
        dev.mmio_write(MMIO_RANGE_BEGIN + u64::from(offset), bytes)
    } else {
        dev.io_write(IO_PORT_RANGE_BEGIN + offset, bytes)
    }
}

fn read_register(dev: &mut UefiDevice, offset: u16, bytes: &mut [u8]) -> IoResult {
    if dev.use_mmio {
        dev.mmio_read(MMIO_RANGE_BEGIN + u64::from(offset), bytes)
    } else {
        dev.io_read(IO_PORT_RANGE_BEGIN + offset, bytes)
    }
}

fn read_value(dev: &mut UefiDevice, offset: u16) -> u32 {
    let mut bytes = [0; 4];
    assert!(matches!(
        read_register(dev, offset, &mut bytes),
        IoResult::Ok
    ));
    u32::from_ne_bytes(bytes)
}

fn select(dev: &mut UefiDevice, command: UefiCommand) {
    assert!(matches!(
        write_register(dev, REGISTER_ADDRESS, &command.0.to_ne_bytes()),
        IoResult::Ok
    ));
}

fn sample_leap_time() -> EFI_TIME {
    EFI_TIME {
        year: 2024,
        month: 2,
        day: 29,
        hour: 23,
        minute: 59,
        second: 58,
        pad1: 0,
        nanosecond: 123_456_700,
        timezone: EfiTimezone(-480),
        daylight: EfiDaylight::new().with_adjust_daylight(true),
        pad2: 0,
    }
}

async fn assert_time_dispatch(driver: &DefaultDriver, command_set: UefiCommandSet, enabled: bool) {
    let TestDevice { mut dev, gm, .. } = test_device(driver, true).await;
    dev.command_set = command_set;
    let time = sample_leap_time();
    let (set_gpa, get_gpa) = (0x2008, 0x3008);
    let record_size = size_of::<VmEfiTime>() as u64;
    for gpa in [set_gpa, get_gpa] {
        gm.write_at(gpa - 8, &[0xa5; 8]).unwrap();
        gm.write_at(gpa + record_size, &[0x5a; 8]).unwrap();
    }
    let req = VmEfiTime {
        status: EfiStatus::DEVICE_ERROR.into(),
        time,
    };
    gm.write_plain(set_gpa, &req).unwrap();
    submit(&mut dev, UefiCommand::SET_TIME, set_gpa as u32);
    let set_res: VmEfiTime = gm.read_plain(set_gpa).unwrap();
    let exp_status = if enabled {
        EfiStatus::SUCCESS
    } else {
        EfiStatus::DEVICE_ERROR
    };
    assert_eq!(EfiStatus::from(set_res.status), exp_status);
    assert_eq!({ set_res.time }, time);
    submit(&mut dev, UefiCommand::GET_TIME, u32::MAX);
    submit(&mut dev, UefiCommand::SET_TIME, u32::MAX);
    let blank = VmEfiTime {
        status: EfiStatus::DEVICE_ERROR.into(),
        time: EFI_TIME::default(),
    };
    gm.write_plain(get_gpa, &blank).unwrap();
    submit(&mut dev, UefiCommand::GET_TIME, get_gpa as u32);
    let get_res: VmEfiTime = gm.read_plain(get_gpa).unwrap();
    assert_eq!(EfiStatus::from(get_res.status), exp_status);
    let exp_time = if enabled {
        EFI_TIME {
            nanosecond: 123_000_000,
            ..time
        }
    } else {
        EFI_TIME::default()
    };
    assert_eq!({ get_res.time }, exp_time);
    for gpa in [set_gpa, get_gpa] {
        let mut guard = [0; 8];
        gm.read_at(gpa - 8, &mut guard).unwrap();
        assert_eq!(guard, [0xa5; 8]);
        gm.read_at(gpa + record_size, &mut guard).unwrap();
        assert_eq!(guard, [0x5a; 8]);
    }
}

async fn assert_transport_registers(driver: &DefaultDriver, use_mmio: bool) {
    let TestDevice { mut dev, .. } = test_device(driver, use_mmio).await;
    assert_eq!(dev.supports_pio().is_some(), !use_mmio);
    assert_eq!(dev.supports_mmio().is_some(), use_mmio);
    assert!(dev.supports_poll_device().is_some());
    if use_mmio {
        assert_eq!(
            MmioIntercept::get_static_regions(&mut dev),
            &[("uefi", 0xeffed000..=0xeffedfff)]
        );
    } else {
        assert_eq!(
            PortIoIntercept::get_static_regions(&mut dev),
            &[("uefi", 0x28..=0x2d)]
        );
    }
    select(&mut dev, UefiCommand::NFIT_SIZE);
    assert_eq!(read_value(&mut dev, REGISTER_ADDRESS), 0x37);
    assert_eq!(read_value(&mut dev, REGISTER_DATA), 0);
    select(&mut dev, UefiCommand(0xfedcba98));
    assert_eq!(read_value(&mut dev, REGISTER_DATA), u32::MAX);
    assert!(matches!(
        write_register(&mut dev, REGISTER_DATA, &0x12345678_u32.to_ne_bytes()),
        IoResult::Ok
    ));
    assert_eq!(read_value(&mut dev, REGISTER_ADDRESS), 0xfedcba98);
    assert_eq!(read_value(&mut dev, REGISTER_DATA), u32::MAX);
}

fn assert_bad_register_accesses(dev: &mut UefiDevice) {
    select(dev, UefiCommand::NFIT_SIZE);
    for offset in [REGISTER_ADDRESS, REGISTER_DATA] {
        for size in [0, 1, 2, 3, 5, 8] {
            let mut bytes = vec![0xa5; size];
            assert!(matches!(
                read_register(dev, offset, &mut bytes),
                IoResult::Err(IoError::InvalidAccessSize)
            ));
            assert_eq!(bytes, vec![0xa5; size]);
            assert!(matches!(
                write_register(dev, offset, &bytes),
                IoResult::Err(IoError::InvalidAccessSize)
            ));
            assert_eq!(read_value(dev, REGISTER_ADDRESS), 0x37);
        }
    }
    for offset in [1, 2, 3, 5] {
        let mut bytes = [0xa5; 4];
        assert!(matches!(
            read_register(dev, offset, &mut bytes),
            IoResult::Err(IoError::InvalidRegister)
        ));
        assert_eq!(bytes, [0xa5; 4]);
        assert!(matches!(
            write_register(dev, offset, &bytes),
            IoResult::Err(IoError::InvalidRegister)
        ));
        assert_eq!(read_value(dev, REGISTER_ADDRESS), 0x37);
    }
}

fn assert_rejected_crypto_case(
    dev: &mut UefiDevice,
    gm: &GuestMemory,
    command: CryptoCommand,
    expected: EfiStatus,
) {
    let gpa = 0x5008;
    let desc_size = size_of::<CryptoCommandDescriptor>() as u64;
    let params = CryptoGetRandomNumberParams {
        buffer_address: 0x6000.into(),
        buffer_size: 9,
    };
    gm.write_at(gpa - 8, &[0xa5; 64]).unwrap();
    gm.write_at(0x6000, &[0x5a; 16]).unwrap();
    let req = CryptoCommandDescriptor {
        command,
        status: EfiStatus::SUCCESS.into(),
    };
    gm.write_plain(gpa, &req).unwrap();
    gm.write_plain(gpa + desc_size, &params).unwrap();
    let mut before = [0; 64];
    gm.read_at(gpa - 8, &mut before).unwrap();
    submit(dev, UefiCommand::CRYPTO, gpa as u32);
    let mut after = [0; 64];
    gm.read_at(gpa - 8, &mut after).unwrap();
    let mut expected_bytes = before;
    let updated = CryptoCommandDescriptor {
        command,
        status: expected.into(),
    };
    expected_bytes[8..8 + desc_size as usize].copy_from_slice(updated.as_bytes());
    assert_eq!(after, expected_bytes);
    let mut output = [0; 16];
    gm.read_at(0x6000, &mut output).unwrap();
    assert_eq!(output, [0x5a; 16]);
}

fn write_boot_events(gm: &GuestMemory, statuses: &[BootDeviceStatus]) -> u32 {
    let mut bytes = Vec::new();
    for &status in statuses {
        bytes.extend_from_slice(
            EfiEventDescriptor {
                producer: Guid::default(),
                correlation_id: Guid::default(),
                create_time: 0,
                commit_time: 0,
                event_id: BOOT_DEVICE_EVENT_ID,
                flags: 0,
                header_size: size_of::<EfiEventDescriptor>() as u32,
                data_size: size_of::<BootEventDeviceEntry>() as u32,
            }
            .as_bytes(),
        );
        bytes.extend_from_slice(
            BootEventDeviceEntry {
                status,
                pad: 0,
                extended_status: EfiStatus::SUCCESS.into(),
                boot_variable_number: 1,
                pad1: 0,
                device_path_size: 0,
            }
            .as_bytes(),
        );
    }
    let gpa = 0x4000;
    gm.write_plain(
        gpa,
        &BiosEventChannel {
            channel: Guid::default(),
            events_written: statuses.len() as u32,
            events_lost: 0,
            data_size: bytes.len() as u32,
        },
    )
    .unwrap();
    gm.write_at(gpa + size_of::<BiosEventChannel>() as u64, &bytes)
        .unwrap();
    gpa as u32
}

async fn assert_boot_outcome(
    driver: &DefaultDriver,
    use_mmio: bool,
    statuses: &[BootDeviceStatus],
    expected_kind: &str,
    expected_secure: bool,
) {
    let (TestDevice { mut dev, gm, .. }, events) = behavior_device(driver, use_mmio).await;
    let gpa = write_boot_events(&gm, statuses);
    let mut before = [0; 256];
    gm.read_at(u64::from(gpa), &mut before).unwrap();
    submit(&mut dev, UefiCommand::EVENT_LOG_FLUSH, gpa);
    let mut after = [0; 256];
    gm.read_at(u64::from(gpa), &mut after).unwrap();
    assert_eq!(after, before);
    let events = events.lock();
    assert_eq!(events.len(), 1);
    match (&events[0], expected_kind) {
        (UefiEvent::BootSuccess(info), "success") | (UefiEvent::BootFailure(info), "failure") => {
            assert_eq!(info.secure_boot_succeeded, expected_secure);
        }
        (UefiEvent::NoBootDevice, "no-device") => {}
        (event, _) => panic!("unexpected event: {event:?}"),
    }
}

fn assert_malformed_boot_flush(
    dev: &mut UefiDevice,
    gm: &GuestMemory,
    events: &Mutex<Vec<UefiEvent>>,
    offset: usize,
    value: u32,
) {
    let gpa = write_boot_events(gm, &[BootDeviceStatus::BOOT_DEVICE_OS_LOADED]);
    gm.write_plain(u64::from(gpa) + offset as u64, &value)
        .unwrap();
    let mut before = [0; 256];
    gm.read_at(u64::from(gpa), &mut before).unwrap();
    submit(dev, UefiCommand::EVENT_LOG_FLUSH, gpa);
    assert!(events.lock().is_empty());
    let mut after = [0; 256];
    gm.read_at(u64::from(gpa), &mut after).unwrap();
    assert_eq!(after, before);
}

// Test: Dispatch SET_TIME/GET_TIME under Aarch64 and x64 with invalid GPAs.
// Expected: Aarch64 preserves leap-day time at ms precision and guard bytes;
// x64 ignores time commands, and bad GPAs do not corrupt valid time.
#[async_test]
async fn time_command_dispatch_respects_architecture_and_guest_memory_boundaries(
    driver: DefaultDriver,
) {
    assert_time_dispatch(&driver, UefiCommandSet::Aarch64, true).await;
    assert_time_dispatch(&driver, UefiCommandSet::X64, false).await;
}

// Test: Access address/data registers over PIO and MMIO with NFIT and unknown.
// Expected: Only the configured transport registers; NFIT returns zero and
// unknown reads return u32::MAX without altering the selector.
#[async_test]
async fn register_transports_preserve_selectors_and_report_command_results(driver: DefaultDriver) {
    assert_transport_registers(&driver, false).await;
    assert_transport_registers(&driver, true).await;
}

// Test: Read and write malformed sizes and invalid offsets on PIO and MMIO.
// Expected: Exact access errors return, read buffers stay intact, and the
// selected command register remains unchanged.
#[async_test]
async fn malformed_register_accesses_leave_buffers_and_selector_unchanged(driver: DefaultDriver) {
    for use_mmio in [false, true] {
        let TestDevice { mut dev, .. } = test_device(&driver, use_mmio).await;
        assert_bad_register_accesses(&mut dev);
    }
}

// Test: Submit oversized and unknown crypto commands through both transports.
// Expected: Only descriptor status changes; params and guard bytes survive.
#[async_test]
async fn rejected_crypto_commands_preserve_guest_buffers(driver: DefaultDriver) {
    for use_mmio in [false, true] {
        let TestDevice { mut dev, gm, .. } = test_device(&driver, use_mmio).await;
        assert_rejected_crypto_case(
            &mut dev,
            &gm,
            CryptoCommand::GET_RANDOM_NUMBER,
            EfiStatus::INVALID_PARAMETER,
        );
        assert_rejected_crypto_case(
            &mut dev,
            &gm,
            CryptoCommand(u32::MAX),
            EfiStatus::DEVICE_ERROR,
        );
    }
}

// Test: Submit unreadable and parameter-truncated crypto descriptors.
// Expected: Unreadable GPA is ignored; truncated params report DEVICE_ERROR.
#[async_test]
async fn unreadable_and_truncated_crypto_descriptors_report_device_error(driver: DefaultDriver) {
    let desc_size = size_of::<CryptoCommandDescriptor>() as u32;
    for use_mmio in [false, true] {
        let TestDevice { mut dev, gm, .. } = test_device(&driver, use_mmio).await;
        submit(&mut dev, UefiCommand::CRYPTO, u32::MAX);
        let tail_gpa = 0x10000 - desc_size;
        let req = CryptoCommandDescriptor {
            command: CryptoCommand::GET_RANDOM_NUMBER,
            status: EfiStatus::SUCCESS.into(),
        };
        gm.write_plain(u64::from(tail_gpa), &req).unwrap();
        submit(&mut dev, UefiCommand::CRYPTO, tail_gpa);
        let desc: CryptoCommandDescriptor = gm.read_plain(u64::from(tail_gpa)).unwrap();
        assert_eq!(desc.command, CryptoCommand::GET_RANDOM_NUMBER);
        assert_eq!(EfiStatus::from(desc.status), EfiStatus::DEVICE_ERROR);
    }
}

const BOOT_OUTCOME_CASES: &[(&[BootDeviceStatus], &str, bool)] = &[
    (&[BootDeviceStatus::BOOT_DEVICE_OS_LOADED], "success", true),
    (&[BootDeviceStatus::BOOT_DEVICE_NO_LOADER], "failure", true),
    (
        &[
            BootDeviceStatus::SECURE_BOOT_POLICY_DENIED,
            BootDeviceStatus::BOOT_DEVICE_OS_LOADED,
        ],
        "success",
        false,
    ),
    (
        &[BootDeviceStatus::SECURE_BOOT_CERT_DENIED],
        "failure",
        false,
    ),
    (
        &[
            BootDeviceStatus::BOOT_DEVICE_OS_LOADED,
            BootDeviceStatus::BOOT_DEVICE_NO_DEVICES,
        ],
        "no-device",
        true,
    ),
];

// Test: Flush boot attempts with success, failure, secure denial, no devices.
// Expected: Both transports emit one aggregate event and preserve wire bytes.
#[async_test]
async fn boot_events_preserve_guest_bytes_and_report_aggregate_outcomes(driver: DefaultDriver) {
    for use_mmio in [false, true] {
        for &(statuses, kind, secure) in BOOT_OUTCOME_CASES {
            assert_boot_outcome(&driver, use_mmio, statuses, kind, secure).await;
        }
    }
}

const MALFORMED_BOOT_CASES: [(usize, u32); 5] = [
    (offset_of!(BiosEventChannel, data_size), 0),
    (offset_of!(BiosEventChannel, data_size), 63),
    (offset_of!(BiosEventChannel, data_size), 16 * 1024 + 1),
    (
        size_of::<BiosEventChannel>() + offset_of!(EfiEventDescriptor, header_size),
        256,
    ),
    (
        size_of::<BiosEventChannel>() + offset_of!(EfiEventDescriptor, data_size),
        23,
    ),
];

// Test: Flush malformed event channels, truncated headers, and invalid GPAs.
// Expected: No event is emitted, bytes survive, and a later valid flush works.
#[async_test]
async fn malformed_boot_events_do_not_emit_or_poison_later_flushes(driver: DefaultDriver) {
    for use_mmio in [false, true] {
        let (TestDevice { mut dev, gm, .. }, events) = behavior_device(&driver, use_mmio).await;
        for (offset, value) in MALFORMED_BOOT_CASES {
            assert_malformed_boot_flush(&mut dev, &gm, &events, offset, value);
        }
        submit(&mut dev, UefiCommand::EVENT_LOG_FLUSH, u32::MAX);
        assert!(events.lock().is_empty());
        let gpa = write_boot_events(&gm, &[BootDeviceStatus::BOOT_DEVICE_OS_LOADED]);
        submit(&mut dev, UefiCommand::EVENT_LOG_FLUSH, gpa);
        let logged = events.lock();
        assert!(
            matches!(logged.as_slice(), [UefiEvent::BootSuccess(info)] if info.secure_boot_succeeded)
        );
    }
}
