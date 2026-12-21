// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resource resolver dispatch tests for shutdown, KVP, and timesync ICs.

use super::timesync::TimeSource;
use hyperv_ic_protocol::kvp;
use hyperv_ic_protocol::shutdown;
use hyperv_ic_protocol::timesync;
use hyperv_ic_resources::kvp::KvpIcHandle;
use hyperv_ic_resources::shutdown::ShutdownIcHandle;
use hyperv_ic_resources::timesync::TimesyncIcHandle;
use pal_async::DefaultDriver;
use pal_async::async_test;
use std::sync::atomic::AtomicU64;
use test_with_tracing::test;
use vm_resource::IntoResource;
use vm_resource::ResourceResolver;
use vm_resource::kind::VmbusDeviceHandleKind;
use vmbus_channel::bus::ChannelType;
use vmbus_channel::resources::ResolveVmbusDeviceHandleParams;
use vmbus_channel::resources::ResolvedVmbusDevice;
use vmcore::reference_time::ReferenceTimeSource;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;

vm_resource::register_static_resolvers! {
    crate::resolver::ShutdownIcResolver,
    crate::resolver::KvpIcResolver,
    crate::resolver::TimesyncIcResolver,
}

fn assert_all_ic_offers(
    shutdown_dev: ResolvedVmbusDevice,
    kvp_dev: ResolvedVmbusDevice,
    timesync_dev: ResolvedVmbusDevice,
) {
    for (device, interface, instance) in [
        (shutdown_dev, shutdown::INTERFACE_ID, shutdown::INSTANCE_ID),
        (kvp_dev, kvp::INTERFACE_ID, kvp::INSTANCE_ID),
        (timesync_dev, timesync::INTERFACE_ID, timesync::INSTANCE_ID),
    ] {
        let offer = device.0.offer();
        assert_eq!(offer.interface_id, interface);
        assert_eq!(offer.instance_id, instance);
        assert!(matches!(
            offer.channel_type,
            ChannelType::Pipe {
                message_mode: true,
                ..
            }
        ));
    }
}

async fn resolve_vmbus(
    resolver: &ResourceResolver,
    handle: vm_resource::Resource<VmbusDeviceHandleKind>,
    driver_source: &VmTaskDriverSource,
) -> Result<ResolvedVmbusDevice, vm_resource::ResolveError> {
    let input = ResolveVmbusDeviceHandleParams { driver_source };
    resolver
        .resolve::<VmbusDeviceHandleKind, _>(handle, input)
        .await
}

// Test: Resolve each IC handle through resource dispatch, with/without time.
// Expected: Missing time fails explicitly; resolved offers match IC IDs.
#[async_test]
async fn resource_dispatch_selects_correct_guest_interfaces(driver: DefaultDriver) {
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let mut resolver = ResourceResolver::new();
    let missing = resolve_vmbus(&resolver, TimesyncIcHandle.into_resource(), &driver_source).await;
    let Err(error) = missing else {
        panic!("timesync resolved without a time source")
    };
    let msg = format!("{:#}", anyhow::Error::new(error));
    assert!(msg.contains("failed to resolve reference time"), "{msg}");
    resolver.add_resolver(ReferenceTimeSource::new(TimeSource {
        snapshot: None,
        counter: AtomicU64::new(0),
    }));
    let (_s_tx, s_rx) = mesh::channel();
    let s_res = ShutdownIcHandle { recv: s_rx }.into_resource();
    let shutdown_dev = resolve_vmbus(&resolver, s_res, &driver_source)
        .await
        .unwrap();
    let (_k_tx, k_rx) = mesh::channel();
    let k_res = KvpIcHandle { recv: k_rx }.into_resource();
    let kvp_dev = resolve_vmbus(&resolver, k_res, &driver_source)
        .await
        .unwrap();
    let t_res = TimesyncIcHandle.into_resource();
    let timesync_dev = resolve_vmbus(&resolver, t_res, &driver_source)
        .await
        .unwrap();
    assert_all_ic_offers(shutdown_dev, kvp_dev, timesync_dev);
}
