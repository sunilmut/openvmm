// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resource resolver contract and validation tests for vhost-user frontends.

use super::*;
use crate::resolver::VhostUserFrontendResolver;
use test_with_tracing::test;
use virtio::resolve::VirtioResolveInput;
use virtio_resources::vhost_user::VhostUserBlkHandle;
use virtio_resources::vhost_user::VhostUserFsHandle;
use virtio_resources::vhost_user::VhostUserGenericHandle;
use vm_resource::AsyncResolveResource;
use vm_resource::ResourceResolver;

fn peer(driver: &DefaultDriver) -> (OwnedFd, Task<()>) {
    let (client, server) = socket_pair();
    let socket = VhostUserSocket::new(PolledSocket::new(driver, server).unwrap());
    let mut device = MockBackendDevice::new();
    device.traits.device_register_length = 256;
    let server = VhostUserDeviceServer::new(Box::new(device), VirtioDeviceControl::new()).unwrap();
    let server_driver = driver.clone();
    let task = driver.spawn("resolver-backend", async move {
        server
            .serve_connection(&server_driver, socket)
            .await
            .unwrap();
    });
    (client.into(), task)
}

async fn read_device_u32(device: &mut dyn virtio::DynVirtioDevice, offset: u16) -> u32 {
    let mut bytes = [0u8; 4];
    device.read_config(offset, &mut bytes).await;
    u32::from_le_bytes(bytes)
}

async fn verify_resolved_fs(
    driver: &DefaultDriver,
    source: &VmTaskDriverSource,
    resolver: &ResourceResolver,
) {
    let tag = "0123456789abcdefghijklmnopqrstuvwxyz";
    let (socket, backend) = peer(driver);
    let control = VirtioDeviceControl::new();
    let input = VirtioResolveInput {
        driver_source: source,
        control: &control,
    };
    let mut device = VhostUserFrontendResolver
        .resolve(
            resolver,
            VhostUserFsHandle {
                socket,
                tag: tag.into(),
                num_queues: None,
                queue_size: None,
            },
            input,
        )
        .await
        .unwrap();
    let traits = device.0.traits();
    assert!(!traits.device_features.vhost_user_protocol_features());
    assert_eq!(traits.device_id, VirtioDeviceType::FS);
    assert_eq!(traits.max_queues, 2);
    assert_eq!(device.0.queue_size(0), 1024);
    assert_eq!(device.0.queue_size(1), 1024);
    let expected = [tag.as_bytes(), &[1, 0, 0, 0]].concat();
    for (index, bytes) in expected.as_chunks::<4>().0.iter().copied().enumerate() {
        assert_eq!(
            read_device_u32(device.0.as_mut(), index as u16 * 4)
                .await
                .to_le_bytes(),
            bytes
        );
    }
    drop(device);
    backend.await;
}

async fn verify_resolved_blk_and_generic(
    driver: &DefaultDriver,
    source: &VmTaskDriverSource,
    resolver: &ResourceResolver,
) {
    let (socket, backend) = peer(driver);
    let control = VirtioDeviceControl::new();
    let mut blk = VhostUserFrontendResolver
        .resolve(
            resolver,
            VhostUserBlkHandle {
                socket,
                num_queues: None,
                queue_size: None,
            },
            VirtioResolveInput {
                driver_source: source,
                control: &control,
            },
        )
        .await
        .unwrap();
    let traits = blk.0.traits();
    assert!(!traits.device_features.vhost_user_protocol_features());
    assert_eq!(traits.device_id, VirtioDeviceType::BLK);
    assert_eq!(traits.max_queues, 1);
    assert_eq!(blk.0.queue_size(0), 128);
    let num_q_off = core::mem::offset_of!(virtio::spec::blk::VirtioBlkConfig, num_queues) as u16;
    assert_eq!(read_device_u32(blk.0.as_mut(), num_q_off).await, 1);
    drop(blk);
    backend.await;

    let (socket, backend) = peer(driver);
    let control = VirtioDeviceControl::new();
    let generic = VhostUserFrontendResolver
        .resolve(
            resolver,
            VhostUserGenericHandle {
                socket,
                device_id: 0x1234,
                queue_sizes: vec![16, 32],
            },
            VirtioResolveInput {
                driver_source: source,
                control: &control,
            },
        )
        .await
        .unwrap();
    let traits = generic.0.traits();
    assert!(!traits.device_features.vhost_user_protocol_features());
    assert_eq!(traits.device_id, VirtioDeviceType(0x1234));
    assert_eq!(traits.max_queues, 2);
    assert_eq!(generic.0.queue_size(0), 16);
    assert_eq!(generic.0.queue_size(1), 32);
    drop(generic);
    backend.await;
}

// Test: Resolve FS, BLK, and generic handles over connected backend sockets.
// Expected: Default queue counts, sizes, tags, and features match contracts.
#[async_test]
async fn resolved_handles_preserve_device_queue_and_config_contracts(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let resolver = ResourceResolver::new();
    verify_resolved_fs(&driver, &source, &resolver).await;
    verify_resolved_blk_and_generic(&driver, &source, &resolver).await;
}

fn dev_null_fd() -> OwnedFd {
    std::fs::File::open("/dev/null").unwrap().into()
}

// Test: Resolve empty generic queues.
// Expected: Rejects empty queue_sizes before touching the socket descriptor.
#[async_test]
async fn empty_generic_queues_are_rejected_before_socket_use(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let resolver = ResourceResolver::new();
    let control = VirtioDeviceControl::new();
    let err = VhostUserFrontendResolver
        .resolve(
            &resolver,
            VhostUserGenericHandle {
                socket: dev_null_fd(),
                device_id: 2,
                queue_sizes: vec![],
            },
            VirtioResolveInput {
                driver_source: &source,
                control: &control,
            },
        )
        .await
        .err()
        .expect("empty queues accepted");
    assert!(err.to_string().contains("non-empty queue_sizes"), "{err}");
}

// Test: Resolve an oversized 37-byte FS tag.
// Expected: Rejects the oversized tag before touching the socket descriptor.
#[async_test]
async fn oversized_fs_tag_is_rejected_before_socket_use(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let resolver = ResourceResolver::new();
    let control = VirtioDeviceControl::new();
    let err = VhostUserFrontendResolver
        .resolve(
            &resolver,
            VhostUserFsHandle {
                socket: dev_null_fd(),
                tag: "x".repeat(37),
                num_queues: None,
                queue_size: None,
            },
            VirtioResolveInput {
                driver_source: &source,
                control: &control,
            },
        )
        .await
        .err()
        .expect("oversized tag accepted");
    assert!(
        err.to_string()
            .contains("exceeds maximum length of 36 bytes")
    );
}

// Test: Resolve a BLK handle backed by a non-socket file descriptor.
// Expected: Error retains both BLK setup and socket registration context.
#[async_test]
async fn non_socket_blk_descriptor_preserves_setup_and_registration_context(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let resolver = ResourceResolver::new();
    let control = VirtioDeviceControl::new();
    let err = VhostUserFrontendResolver
        .resolve(
            &resolver,
            VhostUserBlkHandle {
                socket: dev_null_fd(),
                num_queues: None,
                queue_size: None,
            },
            VirtioResolveInput {
                driver_source: &source,
                control: &control,
            },
        )
        .await
        .err()
        .expect("non-socket accepted");
    assert!(
        err.to_string()
            .contains("failed to set up vhost-user-blk device")
    );
    assert!(err.chain().any(|s| {
        s.to_string()
            .contains("failed to register vhost-user socket")
    }));
}
