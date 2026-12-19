// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Defines the resource resolver for virtio-vsock devices.

use crate::VirtioVsockDevice;
use virtio::resolve::ResolvedVirtioDevice;
use virtio::resolve::VirtioResolveInput;
use virtio_resources::vsock::VirtioVsockHandle;
use vm_resource::ResolveResource;
use vm_resource::declare_static_resolver;
use vm_resource::kind::VirtioDeviceHandle;

/// Resolver for virtio-vsock devices.
pub struct VirtioVsockResolver;

declare_static_resolver! {
    VirtioVsockResolver,
    (VirtioDeviceHandle, VirtioVsockHandle),
}

impl ResolveResource<VirtioDeviceHandle, VirtioVsockHandle> for VirtioVsockResolver {
    type Output = ResolvedVirtioDevice;
    type Error = anyhow::Error;

    fn resolve(
        &self,
        resource: VirtioVsockHandle,
        input: VirtioResolveInput<'_>,
    ) -> Result<Self::Output, Self::Error> {
        let device = VirtioVsockDevice::new(
            input.driver_source,
            resource.guest_cid,
            resource.base_path.into(),
            resource.listener,
        )?;
        Ok(device.into())
    }
}

/// Resolver for Linux kernel `vhost_vsock` devices.
#[cfg(target_os = "linux")]
pub struct VirtioVsockVhostResolver;

#[cfg(target_os = "linux")]
declare_static_resolver! {
    VirtioVsockVhostResolver,
    (VirtioDeviceHandle, virtio_resources::vsock::VirtioVsockVhostHandle),
}

#[cfg(target_os = "linux")]
impl ResolveResource<VirtioDeviceHandle, virtio_resources::vsock::VirtioVsockVhostHandle>
    for VirtioVsockVhostResolver
{
    type Output = ResolvedVirtioDevice;
    type Error = anyhow::Error;

    fn resolve(
        &self,
        resource: virtio_resources::vsock::VirtioVsockVhostHandle,
        input: VirtioResolveInput<'_>,
    ) -> Result<Self::Output, Self::Error> {
        Ok(crate::vhost::VhostVsockDevice::new(
            input.driver_source,
            resource.vhost,
            resource.guest_cid,
        )?
        .into())
    }
}

#[cfg(test)]
mod tests {
    use super::VirtioVsockResolver;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use test_with_tracing::test;
    use unix_socket::UnixListener;
    use virtio::VirtioDeviceControl;
    use virtio::resolve::VirtioResolveInput;
    use virtio::spec::VirtioDeviceType;
    use virtio_resources::vsock::VirtioVsockHandle;
    use vm_resource::ResolveResource;
    use vmcore::vm_task::SingleDriverBackend;
    use vmcore::vm_task::VmTaskDriverSource;

    // Test: Resolve a VirtioVsockHandle through VirtioVsockResolver with a real
    //       Unix listener.
    // Expected: The resolved device reports VSOCK traits and returns the
    //           configured guest CID.
    #[async_test]
    async fn resolver_constructs_vsock_device_with_requested_cid(driver: DefaultDriver) {
        const REQUESTED_CID: u64 = 42;
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("vsock.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
        let control = VirtioDeviceControl::new();
        let handle = VirtioVsockHandle {
            guest_cid: REQUESTED_CID,
            base_path: sock_path.to_string_lossy().into_owned(),
            listener,
        };
        let input = VirtioResolveInput {
            driver_source: &driver_source,
            control: &control,
        };
        let mut resolved = VirtioVsockResolver.resolve(handle, input).unwrap();
        assert_eq!(resolved.0.traits().device_id, VirtioDeviceType::VSOCK);
        let mut cid = [0u8; 8];
        resolved.0.read_config(0, &mut cid).await;
        assert_eq!(u64::from_le_bytes(cid), REQUESTED_CID);
    }
}
