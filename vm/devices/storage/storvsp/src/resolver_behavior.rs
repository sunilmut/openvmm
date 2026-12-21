// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resolver behavior tests for StorVSP SCSI and IDE accelerator resources.

use super::*;
use crate::resolver::StorvspIdeResolver;
use crate::resolver::StorvspResolver;
use scsi_core::ResolveScsiDeviceHandleParams;
use scsi_core::ResolvedScsiDevice;
use storvsp_resources::ScsiControllerHandle;
use storvsp_resources::ScsiControllerRequest;
use storvsp_resources::ScsiDeviceAndPath;
use storvsp_resources::StorvspIdeDeviceHandle;
use test_with_tracing::test;
use vm_resource::ResolveResource;
use vm_resource::Resource;
use vm_resource::ResourceId;
use vm_resource::ResourceResolver;
use vm_resource::kind::ScsiDeviceHandleKind;
use vm_resource::kind::VmbusDeviceHandleKind;
use vmbus_channel::resources::ResolveVmbusDeviceHandleParams;
use vmbus_channel::resources::ResolvedVmbusDevice;

const RUNTIME_PATH: ScsiPath = ScsiPath {
    path: 0,
    target: 3,
    lun: 5,
};

#[derive(Clone, Copy)]
enum Media {
    Working,
    Failing,
}

#[derive(mesh::MeshPayload)]
struct TestDisk {
    fail: bool,
}

impl ResourceId<ScsiDeviceHandleKind> for TestDisk {
    const ID: &'static str = "storvsp-behavior-disk";
}

struct DiskResolver;

impl ResolveResource<ScsiDeviceHandleKind, TestDisk> for DiskResolver {
    type Output = ResolvedScsiDevice;
    type Error = std::io::Error;

    fn resolve(
        &self,
        resource: TestDisk,
        _: ResolveScsiDeviceHandleParams<'_>,
    ) -> Result<Self::Output, Self::Error> {
        if resource.fail {
            return Err(std::io::Error::other("test media resolution failed"));
        }
        Ok(scsidisk::SimpleScsiDisk::new(
            disklayer_ram::ram_disk(DISK_BYTES, false).unwrap(),
            Default::default(),
        )
        .into())
    }
}

fn resolver() -> ResourceResolver {
    let mut resolver = ResourceResolver::new();
    resolver.add_resolver(DiskResolver);
    resolver.add_async_resolver(StorvspResolver);
    resolver.add_async_resolver(StorvspIdeResolver);
    resolver
}

fn device(path: ScsiPath, media: Media) -> ScsiDeviceAndPath {
    ScsiDeviceAndPath {
        path,
        device: Resource::new(TestDisk {
            fail: matches!(media, Media::Failing),
        }),
    }
}

fn config(
    devices: Vec<ScsiDeviceAndPath>,
    requests: Option<mesh::Receiver<ScsiControllerRequest>>,
) -> ScsiControllerHandle {
    ScsiControllerHandle {
        instance_id: Guid::new_random(),
        io_queue_depth: Some(IO_QUEUE_DEPTH),
        max_sub_channel_count: MAX_SUBCHANNELS,
        devices,
        requests,
        poll_mode_queue_depth: Some(0),
    }
}

/// Helper: resolve a storage-channel resource with the supplied driver source.
/// Return resolution errors to the test instead of discarding failed resources.
async fn resolve_device(
    resolver: &ResourceResolver,
    source: &VmTaskDriverSource,
    resource: Resource<VmbusDeviceHandleKind>,
) -> anyhow::Result<ResolvedVmbusDevice> {
    Ok(resolver
        .resolve(
            resource,
            ResolveVmbusDeviceHandleParams {
                driver_source: source,
            },
        )
        .await?)
}

/// Helper: request runtime disk attachment through the controller RPC channel.
/// Return its acknowledgment or media/path resolution error to the test.
async fn add_media(
    send: &mesh::Sender<ScsiControllerRequest>,
    path: ScsiPath,
    media: Media,
) -> anyhow::Result<()> {
    Ok(send
        .call_failable(ScsiControllerRequest::AddDevice, device(path, media))
        .await?)
}

/// Helper: request runtime disk removal through the controller's RPC channel.
/// Return its acknowledgment or missing-path error to the calling test.
async fn remove_media(
    send: &mesh::Sender<ScsiControllerRequest>,
    path: ScsiPath,
) -> anyhow::Result<()> {
    Ok(send
        .call_failable(ScsiControllerRequest::RemoveDevice, path)
        .await?)
}

// Test: Resolve a SCSI controller configured with a runtime request channel.
// Expected: Offer preserves instance ID, SCSI interface and channel limit.
#[async_test]
async fn controller_resources_publish_guest_identity(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let (_, receive) = mesh::channel();
    let input = config(Vec::new(), Some(receive));
    let instance_id = input.instance_id;

    let ResolvedVmbusDevice(device) = resolve_device(&resolver(), &source, Resource::new(input))
        .await
        .unwrap();

    assert_eq!(device.offer().instance_id, instance_id);
    assert_eq!(
        device.offer().interface_id,
        storvsp_protocol::SCSI_INTERFACE_ID
    );
    assert_eq!(device.max_subchannels(), MAX_SUBCHANNELS);
}

// Test: Add and remove media through a resolved controller's RPC channel.
// Expected: Duplicate paths, missing paths and failed media return errors;
//       valid requests still work after the offered device is dropped.
#[async_test]
async fn runtime_controller_requests_report_media_and_path_errors(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let (send, receive) = mesh::channel();
    let input = config(Vec::new(), Some(receive));
    let path = RUNTIME_PATH;
    let resolved = resolve_device(&resolver(), &source, Resource::new(input))
        .await
        .unwrap();

    add_media(&send, path, Media::Working).await.unwrap();
    let dup = add_media(&send, path, Media::Working).await.unwrap_err();
    assert!(format!("{dup:#}").contains("failed to attach device"));
    let bad = add_media(&send, ScsiPath::default(), Media::Failing)
        .await
        .unwrap_err();
    assert!(format!("{bad:#}").contains("failed to resolve media"));
    remove_media(&send, path).await.unwrap();
    let miss = remove_media(&send, path).await.unwrap_err();
    assert!(format!("{miss:#}").contains("failed to remove device"));

    drop(resolved);
    add_media(&send, path, Media::Working).await.unwrap();
    remove_media(&send, path).await.unwrap();
}

// Test: Resolve initial media lists with backend failures or duplicate paths.
// Expected: Creation fails explicitly instead of dropping or replacing entries.
#[async_test]
async fn initial_controller_devices_reject_bad_media_and_duplicate_paths(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let resolver = resolver();

    for case in InitialMediaError::CASES {
        let input = config(case.devices(), None);
        let err = resolve_device(&resolver, &source, Resource::new(input))
            .await
            .err()
            .expect("expected initial media resolution error");
        let msg = format!("{err:#}");
        assert!(msg.contains(case.expected_error()), "{case:?}: {msg}");
    }
}

// Test: Resolve valid IDE accelerator addresses.
// Expected: Offers publish identity, IDE properties and no subchannels.
#[async_test]
async fn ide_resources_validate_addresses_and_publish_guest_identity(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let resolver = resolver();

    for case in VALID_IDE_ADDRESSES {
        let resolved = resolve_device(&resolver, &source, case.resource())
            .await
            .unwrap();

        assert_ide_identity(&resolved, &case);
    }
}

// Test: Resolve IDE resources with bad channel/device addresses or media.
// Expected: Every invalid resource fails rather than publishing an offer.
#[async_test]
async fn ide_resources_reject_invalid_addresses_and_media(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let resolver = resolver();

    for case in INVALID_IDE_RESOURCES {
        let err = resolve_device(&resolver, &source, case.resource())
            .await
            .err()
            .expect("expected IDE resolution error");
        let msg = format!("{err:#}");
        assert!(msg.contains(case.expected_error()), "{}: {msg}", case.name);
    }
}

#[derive(Clone, Copy, Debug)]
enum InitialMediaError {
    BackendFailure,
    DuplicatePath,
}

impl InitialMediaError {
    const CASES: [Self; 2] = [Self::BackendFailure, Self::DuplicatePath];

    /// Helper: build the initial device list for one named resolution failure.
    /// Choose a failing backend or two devices competing for the same address.
    fn devices(self) -> Vec<ScsiDeviceAndPath> {
        match self {
            Self::BackendFailure => vec![device(ScsiPath::default(), Media::Failing)],
            Self::DuplicatePath => vec![
                device(ScsiPath::default(), Media::Working),
                device(ScsiPath::default(), Media::Working),
            ],
        }
    }

    fn expected_error(self) -> &'static str {
        match self {
            Self::BackendFailure => "failed to resolve scsi device",
            Self::DuplicatePath => "already in use",
        }
    }
}

struct IdeCase {
    name: &'static str,
    channel: u8,
    device: u8,
    media: Media,
}

impl IdeCase {
    fn expected_error(&self) -> &'static str {
        if self.channel > 1 {
            "invalid IDE channel 2"
        } else if self.device > 1 {
            "invalid IDE device 2"
        } else {
            "failed to resolve IDE disk at channel 0 device 0"
        }
    }
    /// Helper: encode this case's IDE address and media choice as a resource.
    /// Leave queue depth at its default to isolate address and media checks.
    fn resource(&self) -> Resource<VmbusDeviceHandleKind> {
        Resource::new(StorvspIdeDeviceHandle {
            channel_id: self.channel,
            device_id: self.device,
            disk: Resource::new(TestDisk {
                fail: matches!(self.media, Media::Failing),
            }),
            io_queue_depth: None,
        })
    }
}

const VALID_IDE_ADDRESSES: [IdeCase; 2] = [
    IdeCase {
        name: "primary master",
        channel: 0,
        device: 0,
        media: Media::Working,
    },
    IdeCase {
        name: "secondary slave",
        channel: 1,
        device: 1,
        media: Media::Working,
    },
];

const INVALID_IDE_RESOURCES: [IdeCase; 3] = [
    IdeCase {
        name: "invalid channel",
        channel: 2,
        device: 0,
        media: Media::Working,
    },
    IdeCase {
        name: "invalid device",
        channel: 0,
        device: 2,
        media: Media::Working,
    },
    IdeCase {
        name: "failed media",
        channel: 0,
        device: 0,
        media: Media::Failing,
    },
];

/// Helper: verify the guest-facing identity fields of a resolved IDE offer.
/// Check its interface, address, IDE flag and absence of secondary channels.
fn assert_ide_identity(resolved: &ResolvedVmbusDevice, case: &IdeCase) {
    let ResolvedVmbusDevice(device) = resolved;
    let offer = device.offer();
    assert_eq!(
        offer.interface_id,
        storvsp_protocol::IDE_ACCELERATOR_INTERFACE_ID
    );
    assert_eq!(
        offer.instance_id.data1,
        u32::from(case.channel),
        "{}",
        case.name
    );
    assert_eq!(
        offer.instance_id.data2,
        u16::from(case.device),
        "{}",
        case.name
    );
    let ChannelType::Interface { user_defined } = offer.channel_type else {
        panic!("expected IDE interface");
    };
    let (properties, _) =
        storvsp_protocol::OfferProperties::read_from_prefix(&user_defined[..]).unwrap();
    assert_eq!(properties.path_id, case.channel);
    assert_eq!(properties.target_id, case.device);
    assert_eq!(
        properties.flags,
        storvsp_protocol::OFFER_PROPERTIES_FLAG_IDE_DEVICE
    );
    assert_eq!(device.max_subchannels(), 0);
}
