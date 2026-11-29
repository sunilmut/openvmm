// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use pal_async::async_test;
use test_with_tracing::test;
use uefi_specs::hyperv::time::VmEfiTime;
use uefi_specs::uefi::time::EFI_TIME;
use uefi_specs::uefi::time::EfiDaylight;
use uefi_specs::uefi::time::EfiTimezone;
use zerocopy::IntoBytes;

pub(super) fn submit(dev: &mut UefiDevice, command: UefiCommand, value: u32) {
    select(dev, command);
    assert!(matches!(
        write_register(dev, REGISTER_DATA, &value.to_ne_bytes()),
        IoResult::Ok
    ));
}

// Test: Set and retrieve a leap-day EFI time through the ARM command set, repeat under x64, and submit invalid guest addresses.
// Expected: ARM preserves calendar/zone/daylight at the clock's millisecond precision without touching adjacent memory; x64 leaves buffers untouched, and bad addresses cannot corrupt valid time.
#[async_test]
async fn time_command_dispatch_respects_architecture_and_guest_memory_boundaries(
    driver: DefaultDriver,
) {
    for (command_set, enabled) in [
        (UefiCommandSet::Aarch64, true),
        (UefiCommandSet::X64, false),
    ] {
        let TestDevice { mut dev, gm, .. } = test_device(&driver, true).await;
        dev.command_set = command_set;
        let time = EFI_TIME {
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
        };
        let set_gpa = 0x2008;
        let get_gpa = 0x3008;
        let record_size = size_of::<VmEfiTime>() as u64;
        for gpa in [set_gpa, get_gpa] {
            gm.write_at(gpa - 8, &[0xa5; 8]).unwrap();
            gm.write_at(gpa + record_size, &[0x5a; 8]).unwrap();
        }
        gm.write_plain(
            set_gpa,
            &VmEfiTime {
                status: EfiStatus::DEVICE_ERROR.into(),
                time,
            },
        )
        .unwrap();
        submit(&mut dev, UefiCommand::SET_TIME, set_gpa as u32);
        let set_result: VmEfiTime = gm.read_plain(set_gpa).unwrap();
        assert_eq!(
            EfiStatus::from(set_result.status),
            if enabled {
                EfiStatus::SUCCESS
            } else {
                EfiStatus::DEVICE_ERROR
            }
        );
        assert_eq!({ set_result.time }, time);
        for command in [UefiCommand::GET_TIME, UefiCommand::SET_TIME] {
            submit(&mut dev, command, u32::MAX);
        }
        gm.write_plain(
            get_gpa,
            &VmEfiTime {
                status: EfiStatus::DEVICE_ERROR.into(),
                time: EFI_TIME::default(),
            },
        )
        .unwrap();
        submit(&mut dev, UefiCommand::GET_TIME, get_gpa as u32);
        let get_result: VmEfiTime = gm.read_plain(get_gpa).unwrap();
        assert_eq!(
            EfiStatus::from(get_result.status),
            if enabled {
                EfiStatus::SUCCESS
            } else {
                EfiStatus::DEVICE_ERROR
            }
        );
        assert_eq!(
            { get_result.time },
            if enabled {
                EFI_TIME {
                    nanosecond: 123_000_000,
                    ..time
                }
            } else {
                EFI_TIME::default()
            }
        );
        for gpa in [set_gpa, get_gpa] {
            let mut guard = [0; 8];
            gm.read_at(gpa - 8, &mut guard).unwrap();
            assert_eq!(guard, [0xa5; 8]);
            gm.read_at(gpa + record_size, &mut guard).unwrap();
            assert_eq!(guard, [0x5a; 8]);
        }
    }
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

// Test: Access the address/data register pair through each supported transport and issue NFIT and unknown commands.
// Expected: Only the configured transport is registered with its exact range; selectors round-trip, NFIT reports zero, and unknown reads return all ones without changing the selector.
#[async_test]
async fn register_transports_preserve_selectors_and_report_command_results(driver: DefaultDriver) {
    for use_mmio in [false, true] {
        let TestDevice { mut dev, .. } = test_device(&driver, use_mmio).await;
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
}

// Test: Read and write malformed access sizes and unimplemented offsets on both register transports.
// Expected: The precise access error is returned, read buffers remain untouched, and failed writes cannot change a previously selected command.
#[async_test]
async fn malformed_register_accesses_leave_buffers_and_selector_unchanged(driver: DefaultDriver) {
    for use_mmio in [false, true] {
        let TestDevice { mut dev, .. } = test_device(&driver, use_mmio).await;
        select(&mut dev, UefiCommand::NFIT_SIZE);
        for offset in [REGISTER_ADDRESS, REGISTER_DATA] {
            for size in [0, 1, 2, 3, 5, 8] {
                let mut bytes = vec![0xa5; size];
                assert!(matches!(
                    read_register(&mut dev, offset, &mut bytes),
                    IoResult::Err(IoError::InvalidAccessSize)
                ));
                assert_eq!(bytes, vec![0xa5; size]);
                assert!(matches!(
                    write_register(&mut dev, offset, &bytes),
                    IoResult::Err(IoError::InvalidAccessSize)
                ));
                assert_eq!(read_value(&mut dev, REGISTER_ADDRESS), 0x37);
            }
        }
        for offset in [1, 2, 3, 5] {
            let mut bytes = [0xa5; 4];
            assert!(matches!(
                read_register(&mut dev, offset, &mut bytes),
                IoResult::Err(IoError::InvalidRegister)
            ));
            assert_eq!(bytes, [0xa5; 4]);
            assert!(matches!(
                write_register(&mut dev, offset, &bytes),
                IoResult::Err(IoError::InvalidRegister)
            ));
            assert_eq!(read_value(&mut dev, REGISTER_ADDRESS), 0x37);
        }
    }
}

// Test: Submit oversized and unknown crypto commands through both transports.
// Expected: Only descriptor status changes; parameter and neighboring bytes survive.
#[async_test]
async fn rejected_crypto_commands_preserve_guest_buffers(driver: DefaultDriver) {
    use uefi_specs::hyperv::crypto::{
        CryptoCommand, CryptoCommandDescriptor, CryptoGetRandomNumberParams,
    };

    for use_mmio in [false, true] {
        let TestDevice { mut dev, gm, .. } = test_device(&driver, use_mmio).await;
        let gpa = 0x5008;
        let desc_size = size_of::<CryptoCommandDescriptor>() as u64;
        let params = CryptoGetRandomNumberParams {
            buffer_address: 0x6000.into(),
            buffer_size: 9,
        };
        for (command, expected) in [
            (
                CryptoCommand::GET_RANDOM_NUMBER,
                EfiStatus::INVALID_PARAMETER,
            ),
            (CryptoCommand(u32::MAX), EfiStatus::DEVICE_ERROR),
        ] {
            gm.write_at(gpa - 8, &[0xa5; 64]).unwrap();
            gm.write_at(0x6000, &[0x5a; 16]).unwrap();
            gm.write_plain(
                gpa,
                &CryptoCommandDescriptor {
                    command,
                    status: EfiStatus::SUCCESS.into(),
                },
            )
            .unwrap();
            gm.write_plain(gpa + desc_size, &params).unwrap();
            let mut before = [0; 64];
            gm.read_at(gpa - 8, &mut before).unwrap();
            submit(&mut dev, UefiCommand::CRYPTO, gpa as u32);
            let mut after = [0; 64];
            gm.read_at(gpa - 8, &mut after).unwrap();
            let mut expected_bytes = before;
            expected_bytes[8..8 + desc_size as usize].copy_from_slice(
                CryptoCommandDescriptor {
                    command,
                    status: expected.into(),
                }
                .as_bytes(),
            );
            assert_eq!(after, expected_bytes);
            let mut output = [0; 16];
            gm.read_at(0x6000, &mut output).unwrap();
            assert_eq!(output, [0x5a; 16]);
        }
        // Unreadable descriptors are ignored; truncated parameters report an error.
        for gpa in [u32::MAX, 0x10000 - desc_size as u32] {
            if gpa != u32::MAX {
                gm.write_plain(
                    u64::from(gpa),
                    &CryptoCommandDescriptor {
                        command: CryptoCommand::GET_RANDOM_NUMBER,
                        status: EfiStatus::SUCCESS.into(),
                    },
                )
                .unwrap();
            }
            submit(&mut dev, UefiCommand::CRYPTO, gpa);
            if gpa != u32::MAX {
                let desc: CryptoCommandDescriptor = gm.read_plain(u64::from(gpa)).unwrap();
                assert_eq!(desc.command, CryptoCommand::GET_RANDOM_NUMBER);
                assert_eq!(EfiStatus::from(desc.status), EfiStatus::DEVICE_ERROR);
            }
        }
    }
}

fn write_boot_events(
    gm: &GuestMemory,
    statuses: &[uefi_specs::hyperv::boot_bios_log::BootDeviceStatus],
) -> u32 {
    use uefi_specs::hyperv::bios_event_log::{BiosEventChannel, EfiEventDescriptor};
    use uefi_specs::hyperv::boot_bios_log::{BOOT_DEVICE_EVENT_ID, BootEventDeviceEntry};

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

// Test: Flush boot attempts with success, failure, secure denial and no devices.
// Expected: Both transports emit one aggregate event and preserve the entire wire buffer.
#[async_test]
async fn boot_events_preserve_guest_bytes_and_report_aggregate_outcomes(driver: DefaultDriver) {
    use uefi_specs::hyperv::boot_bios_log::BootDeviceStatus as Status;

    for use_mmio in [false, true] {
        for (statuses, expected_kind, expected_secure) in [
            (vec![Status::BOOT_DEVICE_OS_LOADED], "success", true),
            (vec![Status::BOOT_DEVICE_NO_LOADER], "failure", true),
            (
                vec![
                    Status::SECURE_BOOT_POLICY_DENIED,
                    Status::BOOT_DEVICE_OS_LOADED,
                ],
                "success",
                false,
            ),
            (vec![Status::SECURE_BOOT_CERT_DENIED], "failure", false),
            (
                vec![
                    Status::BOOT_DEVICE_OS_LOADED,
                    Status::BOOT_DEVICE_NO_DEVICES,
                ],
                "no-device",
                true,
            ),
        ] {
            let TestDevice {
                mut dev,
                gm,
                events,
                ..
            } = test_device(&driver, use_mmio).await;
            let gpa = write_boot_events(&gm, &statuses);
            let mut before = [0; 256];
            gm.read_at(u64::from(gpa), &mut before).unwrap();
            submit(&mut dev, UefiCommand::EVENT_LOG_FLUSH, gpa);
            let mut after = [0; 256];
            gm.read_at(u64::from(gpa), &mut after).unwrap();
            assert_eq!(after, before);
            let events = events.lock();
            assert_eq!(events.len(), 1);
            match (&events[0], expected_kind) {
                (UefiEvent::BootSuccess(info), "success")
                | (UefiEvent::BootFailure(info), "failure") => {
                    assert_eq!(info.secure_boot_succeeded, expected_secure);
                }
                (UefiEvent::NoBootDevice, "no-device") => {}
                (event, _) => panic!("unexpected event: {event:?}"),
            }
        }
    }
}

// Test: Flush malformed channel lengths, truncated event headers/payloads and bad GPAs.
// Expected: No event is emitted, guest bytes survive, and a subsequent valid flush works.
#[async_test]
async fn malformed_boot_events_do_not_emit_or_poison_later_flushes(driver: DefaultDriver) {
    use std::mem::offset_of;
    use uefi_specs::hyperv::bios_event_log::{BiosEventChannel, EfiEventDescriptor};
    use uefi_specs::hyperv::boot_bios_log::BootDeviceStatus;

    for use_mmio in [false, true] {
        let TestDevice {
            mut dev,
            gm,
            events,
            ..
        } = test_device(&driver, use_mmio).await;
        for (offset, value) in [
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
        ] {
            let gpa = write_boot_events(&gm, &[BootDeviceStatus::BOOT_DEVICE_OS_LOADED]);
            gm.write_plain(u64::from(gpa) + offset as u64, &value)
                .unwrap();
            let mut before = [0; 256];
            gm.read_at(u64::from(gpa), &mut before).unwrap();
            submit(&mut dev, UefiCommand::EVENT_LOG_FLUSH, gpa);
            assert!(events.lock().is_empty());
            let mut after = [0; 256];
            gm.read_at(u64::from(gpa), &mut after).unwrap();
            assert_eq!(after, before);
        }
        submit(&mut dev, UefiCommand::EVENT_LOG_FLUSH, u32::MAX);
        assert!(events.lock().is_empty());
        let gpa = write_boot_events(&gm, &[BootDeviceStatus::BOOT_DEVICE_OS_LOADED]);
        submit(&mut dev, UefiCommand::EVENT_LOG_FLUSH, gpa);
        let events = events.lock();
        assert!(
            matches!(events.as_slice(), [UefiEvent::BootSuccess(info)] if info.secure_boot_succeeded)
        );
    }
}
