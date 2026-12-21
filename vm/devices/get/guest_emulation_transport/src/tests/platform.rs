// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Device platform settings decoding, error, fragmentation, and time tests.

use super::wire::Host;
use super::wire::setup;
use crate::GuestEmulationTransportClient;
use crate::api::platform_settings::*;
use crate::error::DevicePlatformSettingsError;
use futures_concurrency::future::Join;
use get_protocol as p;
use pal_async::DefaultDriver;
use pal_async::async_test;
use test_with_tracing::test;
use zerocopy::IntoBytes;

fn response(json: &[u8]) -> Vec<u8> {
    let header = p::DevicePlatformSettingsResponseV2 {
        message_header: p::HeaderGeneric::new(p::HostRequests::DEVICE_PLATFORM_SETTINGS_V2),
        size: json.len() as u32,
    };
    [header.as_bytes(), json].concat()
}

fn sample_dps_for_mode(mode: u8) -> p::dps_json::DevicePlatformSettingsV2Json {
    let mut settings = p::dps_json::DevicePlatformSettingsV2Json::default();
    settings.v1.console_mode = mode;
    settings.v1.secure_boot_enabled = true;
    settings.v1.serial_number = "serial-42".into();
    settings.v1.secure_boot_template_id = match mode {
        0 => p::dps_json::HclSecureBootTemplateId::None,
        1 => p::dps_json::HclSecureBootTemplateId::MicrosoftWindows,
        _ => p::dps_json::HclSecureBootTemplateId::MicrosoftUEFICertificateAuthority,
    };
    settings.v2.r#static.memory_protection_mode = mode;
    settings.v2.r#static.smbios.system_manufacturer = "manufacturer".into();
    settings.v2.dynamic.smbios.processor_manufacturer = vec![0x80, 0xff];
    settings.v2.dynamic.generation_id_low = 0x0102_0304_0506_0708;
    settings.v2.dynamic.generation_id_high = 0x1112_1314_1516_1718;
    settings.v2.dynamic.acpi_tables = vec![b"ACPI".to_vec()];
    settings
}

async fn exchange_dps(
    client: &GuestEmulationTransportClient,
    host: &mut Host,
    json: &[u8],
) -> Result<General, DevicePlatformSettingsError> {
    host.exchange(
        client.device_platform_settings(),
        p::DevicePlatformSettingsRequestV2::new().as_bytes(),
        &response(json),
    )
    .await
    .map(|dps| dps.general)
}

fn assert_dps_for_mode(res: DevicePlatformSettings, mode: u8) {
    assert!(res.general.secure_boot_enabled);
    assert_eq!(res.smbios.serial_number, "serial-42");
    assert_eq!(res.smbios.system_manufacturer, "manufacturer");
    assert_eq!(res.smbios.processor_manufacturer, [0x80, 0xff]);
    assert_eq!(res.acpi_tables, [b"ACPI".to_vec()]);
    let exp_gen_id = [8, 7, 6, 5, 4, 3, 2, 1, 24, 23, 22, 21, 20, 19, 18, 17];
    assert_eq!(res.general.generation_id, Some(exp_gen_id));
    assert_eq!(res.general.console_mode as u8, mode);
    assert_eq!(res.general.memory_protection_mode as u8, mode);
    assert!(matches!(
        (mode, res.general.secure_boot_template),
        (0, SecureBootTemplateType::None)
            | (1, SecureBootTemplateType::MicrosoftWindows)
            | (
                2..=3,
                SecureBootTemplateType::MicrosoftUefiCertificateAuthority
            )
    ));
}

// Test: Decode host platform settings across console and memory modes.
// Expected: Identity, ACPI, generation ID, and secure-boot templates match.
#[async_test]
async fn platform_settings_retain_host_values_and_supported_modes(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    for mode in 0..4 {
        let json = serde_json::to_vec(&sample_dps_for_mode(mode)).unwrap();
        let req = p::DevicePlatformSettingsRequestV2::new();
        let res = host
            .exchange(
                client.device_platform_settings(),
                req.as_bytes(),
                &response(&json),
            )
            .await
            .unwrap();
        assert_dps_for_mode(res, mode);
    }
}

// Test: Decode malformed JSON, invalid enums, and bad VTL2 settings bytes.
// Expected: Callers receive typed DevicePlatformSettingsError variants.
#[async_test]
async fn malformed_platform_settings_return_typed_errors(driver: DefaultDriver) {
    use DevicePlatformSettingsError as Err;
    let (client, mut host, _task) = setup(&driver).await;
    let bad_json = exchange_dps(&client, &mut host, b"invalid").await;
    assert!(matches!(bad_json, Err(Err::BadJson(_))));
    let mut s = p::dps_json::DevicePlatformSettingsV2Json::default();
    s.v1.console_mode = 255;
    let res = exchange_dps(&client, &mut host, &serde_json::to_vec(&s).unwrap()).await;
    assert!(matches!(
        res,
        Err(Err::InvalidConsoleMode(p::UefiConsoleMode(255)))
    ));
    s.v1.console_mode = 0;
    s.v2.r#static.memory_protection_mode = 255;
    let res = exchange_dps(&client, &mut host, &serde_json::to_vec(&s).unwrap()).await;
    assert!(matches!(res, Err(Err::InvalidMemoryProtectionMode(255))));
    s.v2.r#static.memory_protection_mode = 0;
    s.v2.r#static.vtl2_settings = Some(vec![0xff]);
    let res = exchange_dps(&client, &mut host, &serde_json::to_vec(&s).unwrap()).await;
    assert!(matches!(res, Err(Err::BadVtl2Settings(_))));
}

// Test: Convert Windows-epoch ticks with fractional seconds and biases.
// Expected: Keeps 100ns precision and negates Windows bias for local offset.
#[test]
fn host_time_conversion_preserves_precision_and_timezone_direction() {
    for bias in [-330, 0, 60] {
        let time = crate::api::Time {
            utc: 116_444_736_001_234_567,
            time_zone: bias,
        }
        .to_jiff();
        assert_eq!(time.timestamp().as_nanosecond(), 123_456_700);
        assert_eq!(time.offset().seconds(), -i32::from(bias) * 60);
    }
    let epoch = crate::api::Time {
        utc: 0,
        time_zone: 0,
    }
    .to_jiff();
    assert_eq!((epoch.year(), epoch.month(), epoch.day()), (1601, 1, 1));
}

async fn send_fragmented_dps(host: &mut Host, json: &[u8], chunk_size: usize) {
    host.expect(p::DevicePlatformSettingsRequestV2::new().as_bytes())
        .await;
    let chunks: Vec<_> = json.chunks(chunk_size).collect();
    for (idx, bytes) in chunks.iter().enumerate() {
        let state = if idx + 1 == chunks.len() {
            p::LargePayloadState::END
        } else {
            p::LargePayloadState::MORE
        };
        let hdr = p::DevicePlatformSettingsResponseV2Rev1 {
            message_header: p::HeaderGeneric::new(
                p::HostRequests::DEVICE_PLATFORM_SETTINGS_V2_REV1,
            ),
            size: bytes.len() as u32,
            payload_state: state,
        };
        host.send(&[hdr.as_bytes(), bytes].concat()).await;
    }
}

// Test: Split a platform settings response across revision-one packets.
// Expected: Reassembly decodes the full settings object across JSON splits.
#[async_test]
async fn fragmented_platform_settings_are_reassembled_before_decoding(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    let mut settings = p::dps_json::DevicePlatformSettingsV2Json::default();
    settings.v1.serial_number = "serial-spanning-fragments".into();
    let json = serde_json::to_vec(&settings).unwrap();
    let (result, ()) = (
        client.device_platform_settings(),
        send_fragmented_dps(&mut host, &json, 37),
    )
        .join()
        .await;
    assert_eq!(
        result.unwrap().smbios.serial_number,
        "serial-spanning-fragments"
    );
}
