// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Generation-ID, battery, save, VPCI, debug-interrupt, and settings tests.

use super::wire::Host;
use super::wire::barrier;
use super::wire::setup;
use futures::StreamExt;
use get_protocol as p;
use guid::Guid;
use pal_async::DefaultDriver;
use pal_async::async_test;
use parking_lot::Mutex;
use std::sync::Arc;
use test_with_tracing::test;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

async fn send_vpci_notif(host: &mut Host, id: Guid, code: p::VpciDeviceNotificationCode) {
    let notif = p::VpciDeviceNotification {
        message_header: p::HeaderGeneric::new(p::GuestNotifications::VPCI_DEVICE_NOTIFICATION),
        bus_instance_id: id,
        code,
    };
    host.send(notif.as_bytes()).await;
}

async fn send_settings_update(host: &mut Host, legacy: bool) {
    if legacy {
        let header = p::ModifyVtl2SettingsNotification {
            message_header: p::HeaderGeneric::new(p::GuestNotifications::MODIFY_VTL2_SETTINGS),
            size: 6,
        };
        host.send(&[header.as_bytes(), b"config"].concat()).await;
    } else {
        for (bytes, state) in [
            (b"con", p::LargePayloadState::MORE),
            (b"fig", p::LargePayloadState::END),
        ] {
            let header = p::ModifyVtl2SettingsRev1Notification {
                message_header: p::HeaderGeneric::new(
                    p::GuestNotifications::MODIFY_VTL2_SETTINGS_REV1,
                ),
                size: 3,
                payload_state: state,
            };
            host.send(&[header.as_bytes(), bytes].concat()).await;
        }
    }
}

async fn assert_settings_complete(host: &mut Host, expect_ok: bool, expect_msg: Option<&str>) {
    let message = host.receive().await;
    let (header, document) =
        p::ModifyVtl2SettingsCompleteNotification::read_from_prefix(&message).unwrap();
    assert_eq!({ header.result_document_size } as usize, document.len());
    if expect_ok {
        assert_eq!(
            { header.modify_status },
            p::ModifyVtl2SettingsStatus::SUCCESS
        );
        assert!(document.is_empty());
    } else {
        assert_eq!(
            { header.modify_status },
            p::ModifyVtl2SettingsStatus::FAILURE
        );
        let errors: serde_json::Value = serde_json::from_slice(document).unwrap();
        assert_eq!(errors.as_array().unwrap().len(), 1);
        if let Some(msg) = expect_msg {
            assert!(String::from_utf8_lossy(document).contains(msg));
        }
    }
}

// Test: Buffer generation IDs before registration, then deliver another live.
// Expected: IDs arrive in order and the receiver can only be taken once.
#[async_test]
async fn generation_ids_survive_late_registration_and_remain_ordered(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    for id in [[1; 16], [2; 16]] {
        host.send(p::UpdateGenerationId::new(id).as_bytes()).await;
    }
    barrier(&client, &mut host).await;
    let mut ids = client.take_generation_id_recv().await.unwrap();
    assert!(client.take_generation_id_recv().await.is_none());
    assert_eq!(ids.next().await.unwrap(), [1; 16]);
    assert_eq!(ids.next().await.unwrap(), [2; 16]);
    host.send(p::UpdateGenerationId::new([3; 16]).as_bytes())
        .await;
    assert_eq!(ids.next().await.unwrap(), [3; 16]);
}

// Test: Deliver battery status notifications before and after taking receiver.
// Expected: Flags and capacities survive late registration; take is one-shot.
#[async_test]
async fn battery_notifications_retain_payloads_for_late_consumers(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    let flags = p::BatteryStatusFlags::new()
        .with_ac_online(true)
        .with_battery_present(true)
        .with_charging(true);
    let initial = p::BatteryStatusNotification::new(flags, 1000, 750, 42);
    host.send(initial.as_bytes()).await;
    barrier(&client, &mut host).await;
    let mut batteries = client.take_battery_status_recv().await.unwrap();
    assert!(client.take_battery_status_recv().await.is_none());
    let b = batteries.next().await.unwrap();
    assert!(b.battery_present && b.ac_online && b.charging && !b.discharging);
    assert_eq!(
        (b.max_capacity, b.remaining_capacity, b.rate),
        (1000, 750, 42)
    );
    let discharging = p::BatteryStatusFlags::new().with_discharging(true);
    host.send(p::BatteryStatusNotification::new(discharging, 500, 300, 11).as_bytes())
        .await;
    let b = batteries.next().await.unwrap();
    assert!(b.discharging && !b.charging && !b.ac_online && !b.battery_present);
    assert_eq!(b.remaining_capacity, 300);
}

// Test: Deliver a save-state notification before taking the save receiver.
// Expected: Correlation ID, timeout, and flags survive; take is one-shot.
#[async_test]
async fn save_notifications_retain_payloads_for_late_consumers(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    let id = Guid::new_random();
    let notif = p::SaveGuestVtl2StateNotification {
        message_header: p::HeaderGeneric::new(p::GuestNotifications::SAVE_GUEST_VTL2_STATE),
        correlation_id: id,
        capabilities_flags: p::SaveGuestVtl2StateFlags::new().with_enable_nvme_keepalive(true),
        timeout_hint_secs: 17,
    };
    host.send(notif.as_bytes()).await;
    barrier(&client, &mut host).await;
    let mut saves = client.take_save_request_recv().await.unwrap();
    assert!(client.take_save_request_recv().await.is_none());
    let save = saves.next().await.unwrap();
    assert_eq!(save.correlation_id, id);
    assert_eq!(save.timeout_hint, std::time::Duration::from_secs(17));
    assert!(save.capabilities_flags.enable_nvme_keepalive());
}

// Test: Register two VPCI listeners and remove one while the other stays live.
// Expected: Each bus gets only its events; disconnect closes only its stream.
#[async_test]
async fn vpci_notifications_are_isolated_by_bus_and_deregistration(driver: DefaultDriver) {
    use p::VpciDeviceNotificationCode as Code;
    use vpci::bus_control::VpciBusEvent as Event;
    let (client, mut host, _task) = setup(&driver).await;
    let (first, second) = (Guid::new_random(), Guid::new_random());
    let mut a = client.connect_to_vpci_event_source(first).await;
    let mut b = client.connect_to_vpci_event_source(second).await;
    send_vpci_notif(&mut host, Guid::new_random(), Code::ENUMERATED).await;
    send_vpci_notif(&mut host, first, Code::ENUMERATED).await;
    send_vpci_notif(&mut host, second, Code::PREPARE_FOR_REMOVAL).await;
    assert!(matches!(a.next().await, Some(Event::DeviceEnumerated)));
    assert!(matches!(b.next().await, Some(Event::PrepareForRemoval)));
    client.disconnect_from_vpci_event_source(first);
    assert!(a.next().await.is_none());
    send_vpci_notif(&mut host, second, Code::ENUMERATED).await;
    assert!(matches!(b.next().await, Some(Event::DeviceEnumerated)));
}

// Test: Send debug interrupts without handler, for VTL1, and for VTL0.
// Expected: Only the valid VTL0 notification invokes the registered callback.
#[async_test]
async fn debug_interrupts_are_delivered_only_to_registered_vtl0_handler(driver: DefaultDriver) {
    let (mut client, mut host, _task) = setup(&driver).await;
    let notification = |vtl| p::InjectDebugInterruptNotification {
        message_header: p::HeaderGeneric::new(p::GuestNotifications::INJECT_DEBUG_INTERRUPT),
        vtl,
        _pad: 0,
    };
    host.send(notification(0).as_bytes()).await;
    barrier(&client, &mut host).await;
    let calls = Arc::new(Mutex::new(Vec::new()));
    let received = calls.clone();
    client.set_debug_interrupt_callback(Box::new(move |vtl| received.lock().push(vtl)));
    client.take_generation_id_recv().await.unwrap();
    host.send(notification(1).as_bytes()).await;
    host.send(notification(0).as_bytes()).await;
    barrier(&client, &mut host).await;
    assert_eq!(*calls.lock(), [0]);
}

// Test: Receive legacy and fragmented settings, then complete, err, or drop.
// Expected: Complete bytes arrive; host receives SUCCESS or FAILURE JSON doc.
#[async_test]
async fn settings_updates_reassemble_payloads_and_report_consumer_results(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    let mut settings = client.take_vtl2_settings_recv().await.unwrap();
    assert!(client.take_vtl2_settings_recv().await.is_none());
    for outcome in 0..3 {
        send_settings_update(&mut host, outcome == 0).await;
        let request = settings.next().await.unwrap();
        assert_eq!(request.0.input(), b"config");
        match outcome {
            0 => request.0.complete(Ok(())),
            1 => {
                let err = underhill_config::Vtl2SettingsErrorInfo::new(
                    underhill_config::Vtl2SettingsErrorCode::InternalFailure,
                    "bad settings".into(),
                );
                request.0.complete(Err(vec![err]));
            }
            _ => drop(request),
        }
        let msg = (outcome == 1).then_some("bad settings");
        assert_settings_complete(&mut host, outcome == 0, msg).await;
    }
}
