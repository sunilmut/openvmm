// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resource resolver dispatch and missing-dependency tests for UI devices.

use super::*;
use input_core::KeyboardData;
use input_core::MouseData;
use input_core::MultiplexedInputHandle;
use input_core::ResolvedInputSource;
use pal_async::DefaultDriver;
use pal_async::async_test;
use std::convert::Infallible;
use test_with_tracing::test;
use vm_resource::ResolveResource;
use vm_resource::Resource;
use vm_resource::kind::KeyboardInputHandleKind;
use vm_resource::kind::MouseInputHandleKind;
use vmbus_channel::bus::ChannelType;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;

struct InputResolver(mesh::Sender<(String, usize)>);

impl ResolveResource<KeyboardInputHandleKind, MultiplexedInputHandle> for InputResolver {
    type Output = ResolvedInputSource<KeyboardData>;
    type Error = Infallible;

    fn resolve(
        &self,
        resource: MultiplexedInputHandle,
        name: &str,
    ) -> Result<Self::Output, Self::Error> {
        self.0.send((name.to_owned(), resource.elevation));
        Ok(input_core::mesh_input::input_pair().0.into())
    }
}

impl ResolveResource<MouseInputHandleKind, MultiplexedInputHandle> for InputResolver {
    type Output = ResolvedInputSource<MouseData>;
    type Error = Infallible;

    fn resolve(
        &self,
        resource: MultiplexedInputHandle,
        name: &str,
    ) -> Result<Self::Output, Self::Error> {
        self.0.send((name.to_owned(), resource.elevation));
        Ok(input_core::mesh_input::input_pair().0.into())
    }
}

fn configured_input_resolver() -> (ResourceResolver, mesh::Receiver<(String, usize)>) {
    let (send, calls) = mesh::channel();
    let mut resolver = ResourceResolver::new();
    resolver
        .add_async_resolver::<VmbusDeviceHandleKind, _, SynthKeyboardHandle, _>(VmbusUiResolver);
    resolver.add_async_resolver::<VmbusDeviceHandleKind, _, SynthMouseHandle, _>(VmbusUiResolver);
    resolver.add_resolver::<KeyboardInputHandleKind, _, _, _>(InputResolver(send.clone()));
    resolver.add_resolver::<MouseInputHandleKind, _, _, _>(InputResolver(send));
    (resolver, calls)
}

fn assert_input_offers(kbd: &ResolvedVmbusDevice, mouse: &ResolvedVmbusDevice) {
    let (ko, mo) = (kbd.0.offer(), mouse.0.offer());
    assert_eq!(
        (ko.interface_name.as_str(), ko.interface_id),
        ("keyboard", hyperv_keyboard_protocol::INTERFACE_GUID)
    );
    assert_eq!(
        (mo.interface_name.as_str(), mo.interface_id),
        ("mouse", guid::guid!("cfa8b69e-5b4a-4cc0-b98b-8ba1a1f3f95a"))
    );
    assert!(matches!(
        mo.channel_type,
        ChannelType::Device { pipe_packets: true }
    ));
}

// Test: Resolve keyboard and mouse devices via registered resource dispatch.
// Expected: Input labels/elevations forward and offers keep device identity.
#[async_test]
async fn input_resolution_forwards_source_parameters_and_device_identity(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let (resolver, mut calls) = configured_input_resolver();
    let params = || ResolveVmbusDeviceHandleParams {
        driver_source: &source,
    };
    let kbd = Resource::new(SynthKeyboardHandle {
        source: Resource::new(MultiplexedInputHandle { elevation: 3 }),
    });
    let mouse = Resource::new(SynthMouseHandle {
        source: Resource::new(MultiplexedInputHandle { elevation: 7 }),
    });
    let kbd: ResolvedVmbusDevice = resolver.resolve(kbd, params()).await.unwrap();
    let mouse: ResolvedVmbusDevice = resolver.resolve(mouse, params()).await.unwrap();
    assert_eq!(calls.try_recv().unwrap(), ("synthkbd".to_owned(), 3));
    assert_eq!(calls.try_recv().unwrap(), ("synthmouse".to_owned(), 7));
    assert!(matches!(calls.try_recv(), Err(mesh::TryRecvError::Empty)));
    assert_input_offers(&kbd, &mouse);
}

// Test: Resolve UI devices without resolvers for required child resources.
// Expected: Typed UI errors preserve the missing-child-resource failure.
#[async_test]
async fn missing_child_resources_retain_typed_resolution_errors(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let resolver = ResourceResolver::new();
    let params = || ResolveVmbusDeviceHandleParams {
        driver_source: &source,
    };
    let kbd = SynthKeyboardHandle {
        source: Resource::new(MultiplexedInputHandle { elevation: 0 }),
    };
    assert!(matches!(
        VmbusUiResolver.resolve(&resolver, kbd, params()).await,
        Err(InputError::InputSource(ResolveError::NoResolver { .. }))
    ));
    let mouse = SynthMouseHandle {
        source: Resource::new(MultiplexedInputHandle { elevation: 0 }),
    };
    assert!(matches!(
        VmbusUiResolver.resolve(&resolver, mouse, params()).await,
        Err(InputError::InputSource(ResolveError::NoResolver { .. }))
    ));
    let video = SynthVideoHandle {
        framebuffer: Resource::new(video_core::SharedFramebufferHandle),
        dirt_send: None,
    };
    assert!(matches!(
        VmbusUiResolver.resolve(&resolver, video, params()).await,
        Err(VideoError::Framebuffer(ResolveError::NoResolver { .. }))
    ));
}
