// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::fault::*;
use mesh::rpc::RpcSend;
use nvme_spec::Command;
use nvme_spec::Completion;
use std::future::Future;
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use test_with_tracing::test;
use vm_resource::PlatformResource;
use zerocopy::FromZeros;

fn transport<T: MeshPayload + Send + 'static>(value: T) -> T {
    mesh::OwnedMessage::serialized(mesh::OwnedMessage::new(value).serialize())
        .parse()
        .unwrap()
}

fn pattern(nsid: u32, mask: [u8; 64]) -> CommandMatch {
    CommandMatch {
        command: Command {
            nsid,
            ..Command::new_zeroed()
        },
        mask,
    }
}

// Test: Add rules differing only in command or mask to both admin queues.
// Expected: Full pattern identity is respected, insertion order survives
//       transport, and nonzero command and completion updates remain intact.
#[test]
fn admin_distinct_patterns_and_update_payloads_survive_transport() {
    let mut command = Command::new_zeroed();
    command.nsid = 0x8123;
    command.cdw15 = 0xaabbccdd;
    let mut completion = Completion::new_zeroed();
    completion.dw0 = 0x12345678;
    completion.cid = 0xffff;
    let config = AdminQueueFaultConfig::new()
        .with_submission_queue_fault(
            pattern(1, [0; 64]),
            AdminQueueFaultBehavior::Update(command),
        )
        .with_submission_queue_fault(pattern(2, [0; 64]), AdminQueueFaultBehavior::Drop)
        .with_submission_queue_fault(
            pattern(2, [0xff; 64]),
            AdminQueueFaultBehavior::CustomPayload(vec![0, 0x81, 0xff]),
        )
        .with_completion_queue_fault(
            pattern(1, [0; 64]),
            AdminQueueFaultBehavior::Update(completion),
        )
        .with_completion_queue_fault(pattern(2, [0; 64]), AdminQueueFaultBehavior::Drop)
        .with_completion_queue_fault(
            pattern(2, [0xff; 64]),
            AdminQueueFaultBehavior::Delay(Duration::from_nanos(17)),
        );
    let config = transport(config);
    for patterns in [
        config
            .admin_submission_queue_faults
            .iter()
            .map(|(pattern, _)| (pattern.command.nsid, pattern.mask))
            .collect::<Vec<_>>(),
        config
            .admin_completion_queue_faults
            .iter()
            .map(|(pattern, _)| (pattern.command.nsid, pattern.mask))
            .collect(),
    ] {
        assert_eq!(patterns, [(1, [0; 64]), (2, [0; 64]), (2, [0xff; 64])]);
    }
    let [
        (_, AdminQueueFaultBehavior::Update(command)),
        (_, AdminQueueFaultBehavior::Drop),
        (_, AdminQueueFaultBehavior::CustomPayload(bytes)),
    ] = config.admin_submission_queue_faults.as_slice()
    else {
        panic!("submission behavior changed")
    };
    assert_eq!((command.nsid, command.cdw15), (0x8123, 0xaabbccdd));
    assert_eq!(bytes, &[0, 0x81, 0xff]);
    let [
        (_, AdminQueueFaultBehavior::Update(completion)),
        (_, AdminQueueFaultBehavior::Drop),
        (_, AdminQueueFaultBehavior::Delay(delay)),
    ] = config.admin_completion_queue_faults.as_slice()
    else {
        panic!("completion behavior changed")
    };
    assert_eq!((completion.dw0, completion.cid), (0x12345678, 0xffff));
    assert_eq!(*delay, Duration::from_nanos(17));
}

// Test: Clone ordered overlapping IO rules, then extend only the clone.
// Expected: Original rules stay unchanged, all distinct patterns are accepted,
//       and the clone retains ordered payloads and shared live activation.
#[test]
fn io_clone_preserves_order_without_sharing_rule_mutations() {
    let mut active = mesh::CellUpdater::new(false);
    let original = IoQueueFaultConfig::new(active.cell())
        .with_completion_queue_fault(
            pattern(0, [0; 64]),
            IoQueueFaultBehavior::CustomPayload(vec![0xff, 0, 0x81]),
        )
        .with_completion_queue_fault(
            pattern(u32::MAX, [0; 64]),
            IoQueueFaultBehavior::Panic("IO sentinel".into()),
        );
    let cloned = original.clone().with_completion_queue_fault(
        pattern(u32::MAX, [0xff; 64]),
        IoQueueFaultBehavior::Delay(Duration::ZERO),
    );
    assert_eq!(original.io_completion_queue_faults.len(), 2);
    let [
        (_, IoQueueFaultBehavior::CustomPayload(bytes)),
        (_, IoQueueFaultBehavior::Panic(message)),
        (_, IoQueueFaultBehavior::Delay(delay)),
    ] = cloned.io_completion_queue_faults.as_slice()
    else {
        panic!("IO rule order or behavior changed")
    };
    assert_eq!(bytes, &[0xff, 0, 0x81]);
    assert_eq!(message, "IO sentinel");
    assert_eq!(*delay, Duration::ZERO);
    assert_eq!(
        cloned
            .io_completion_queue_faults
            .iter()
            .map(|(pattern, _)| (pattern.command.nsid, pattern.mask))
            .collect::<Vec<_>>(),
        [(0, [0; 64]), (u32::MAX, [0; 64]), (u32::MAX, [0xff; 64])]
    );
    let mut context = Context::from_waker(Waker::noop());
    assert!(
        std::pin::pin!(active.set(true))
            .as_mut()
            .poll(&mut context)
            .is_ready()
    );
    assert!(original.fault_active.get() && cloned.fault_active.get());
}

// Test: Transport a controller with boundary queue counts and mixed namespaces.
// Expected: Namespace order, read-only policy and disk resource routing survive;
//       an absent runtime channel stays absent and the PCI resource ID is nvme.
#[test]
fn controller_transport_preserves_namespace_policy_and_resource_routing() {
    let controller = transport(NvmeControllerHandle {
        subsystem_id: "12345678-1234-5678-90ab-123456789abc".parse().unwrap(),
        msix_count: 0,
        max_io_queues: u16::MAX,
        namespaces: vec![
            NamespaceDefinition {
                nsid: 1,
                read_only: true,
                disk: Resource::new(PlatformResource),
            },
            NamespaceDefinition {
                nsid: u32::MAX,
                read_only: false,
                disk: Resource::new(PlatformResource),
            },
        ],
        requests: None,
    });
    assert_eq!(
        controller.subsystem_id.to_string(),
        "12345678-1234-5678-90ab-123456789abc"
    );
    assert_eq!(
        (controller.msix_count, controller.max_io_queues),
        (0, 65535)
    );
    assert_eq!(
        controller
            .namespaces
            .iter()
            .map(|namespace| (namespace.nsid, namespace.read_only, namespace.disk.id()))
            .collect::<Vec<_>>(),
        [(1, true, "platform"), (u32::MAX, false, "platform")]
    );
    assert!(controller.requests.is_none());
    let resource: Resource<PciDeviceHandleKind> = Resource::new(controller);
    assert_eq!(resource.id(), "nvme");
}

// Test: Transport a controller's live request channel and both request variants.
// Expected: Add/remove inputs and response routes remain distinct, including
//       a remote namespace-removal error rather than a false success.
#[test]
fn controller_requests_preserve_inputs_and_failable_replies() {
    let (send, recv) = mesh::channel();
    let mut controller = transport(NvmeControllerHandle {
        subsystem_id: "12345678-1234-5678-90ab-123456789abc".parse().unwrap(),
        msix_count: 1,
        max_io_queues: 2,
        namespaces: vec![],
        requests: Some(recv),
    });
    let recv = controller.requests.as_mut().unwrap();
    let mut context = Context::from_waker(Waker::noop());
    let mut add = std::pin::pin!(send.call(
        NvmeControllerRequest::AddNamespace,
        NamespaceDefinition {
            nsid: 0x8123,
            read_only: true,
            disk: Resource::new(PlatformResource),
        }
    ));
    let mut remove = std::pin::pin!(send.call(NvmeControllerRequest::RemoveNamespace, u32::MAX));
    assert!(add.as_mut().poll(&mut context).is_pending());
    assert!(remove.as_mut().poll(&mut context).is_pending());
    let NvmeControllerRequest::AddNamespace(request) = transport(recv.try_recv().unwrap()) else {
        panic!("add variant changed")
    };
    assert_eq!(
        (request.input().nsid, request.input().read_only),
        (0x8123, true)
    );
    assert_eq!(request.input().disk.id(), "platform");
    request.complete(Ok(()));
    assert!(matches!(
        add.as_mut().poll(&mut context),
        Poll::Ready(Ok(Ok(())))
    ));
    assert!(remove.as_mut().poll(&mut context).is_pending());
    let NvmeControllerRequest::RemoveNamespace(request) = transport(recv.try_recv().unwrap())
    else {
        panic!("remove variant changed")
    };
    assert_eq!(*request.input(), u32::MAX);
    request.complete(Err(mesh::error::RemoteError::new(std::io::Error::other(
        "namespace absent",
    ))));
    let Poll::Ready(Ok(Err(error))) = remove.as_mut().poll(&mut context) else {
        panic!("removal error lost")
    };
    assert!(error.to_string().contains("namespace absent"));
}

// Test: Transport a fault controller with overrides and notification endpoints.
// Expected: Last builder wins without losing independent settings, and both
//       verification replies and namespace notifications retain their routes.
#[test]
fn fault_controller_transport_preserves_overrides_and_verification_routes() {
    let mut active = mesh::CellUpdater::new(false);
    let (pci_send, mut pci_recv) = mesh::oneshot();
    let (admin_send, mut admin_recv) = mesh::oneshot();
    let (namespace_send, namespace_recv) = mesh::channel();
    let controller = transport(NvmeFaultControllerHandle {
        subsystem_id: "87654321-4321-8765-ab90-cba987654321".parse().unwrap(),
        msix_count: u16::MAX,
        max_io_queues: 0,
        namespaces: vec![NamespaceDefinition {
            nsid: 7,
            read_only: false,
            disk: Resource::new(PlatformResource),
        }],
        fault_config: FaultConfiguration::new(active.cell())
            .with_pci_fault(
                PciFaultConfig::new()
                    .with_max_queue_size(u16::MAX)
                    .with_max_queue_size(0)
                    .with_cc_enable_fault(PciFaultBehavior::Verify(Some(pci_send))),
            )
            .with_admin_queue_fault(AdminQueueFaultConfig::new().with_completion_queue_fault(
                pattern(0, [0; 64]),
                AdminQueueFaultBehavior::Verify(Some(admin_send)),
            ))
            .with_namespace_fault(NamespaceFaultConfig::new(namespace_recv))
            .with_hardware_config_fault(
                HardwareConfigFaultConfig::new()
                    .with_vendor_id(0)
                    .with_device_id(1)
                    .with_device_id(u16::MAX),
            ),
        enable_tdisp_tests: true,
    });
    assert_eq!(
        controller.subsystem_id.to_string(),
        "87654321-4321-8765-ab90-cba987654321"
    );
    assert_eq!(
        (controller.msix_count, controller.max_io_queues),
        (65535, 0)
    );
    assert!(controller.enable_tdisp_tests);
    let [namespace] = controller.namespaces.as_slice() else {
        panic!("namespace lost")
    };
    assert_eq!(
        (namespace.nsid, namespace.read_only, namespace.disk.id()),
        (7, false, "platform")
    );
    let mut config = controller.fault_config;
    assert!(!config.fault_active.get());
    let hardware = config.hardware_config_fault.unwrap();
    assert_eq!(
        (hardware.vendor_id, hardware.device_id),
        (Some(0), Some(65535))
    );
    let pci = config.pci_fault.take().unwrap();
    assert_eq!(pci.max_queue_size, Some(0));
    let PciFaultBehavior::Verify(Some(pci_send)) = pci.controller_management_fault_enable else {
        panic!("PCI verification endpoint lost")
    };
    let (_, AdminQueueFaultBehavior::Verify(Some(admin_send))) = config
        .admin_fault
        .admin_completion_queue_faults
        .pop()
        .unwrap()
    else {
        panic!("admin verification endpoint lost")
    };
    let mut context = Context::from_waker(Waker::noop());
    let mut notification =
        std::pin::pin!(namespace_send.call(NamespaceChange::ChangeNotification, 0xffff));
    assert!(notification.as_mut().poll(&mut context).is_pending());
    let NamespaceChange::ChangeNotification(request) = config
        .namespace_fault
        .recv_changed_namespace
        .try_recv()
        .unwrap();
    assert_eq!(*request.input(), 0xffff);
    request.complete(());
    assert!(matches!(
        notification.as_mut().poll(&mut context),
        Poll::Ready(Ok(()))
    ));
    assert!(
        std::pin::Pin::new(&mut pci_recv)
            .poll(&mut context)
            .is_pending()
    );
    assert!(
        std::pin::Pin::new(&mut admin_recv)
            .poll(&mut context)
            .is_pending()
    );
    pci_send.send(());
    assert!(matches!(
        std::pin::Pin::new(&mut pci_recv).poll(&mut context),
        Poll::Ready(Ok(()))
    ));
    assert!(
        std::pin::Pin::new(&mut admin_recv)
            .poll(&mut context)
            .is_pending()
    );
    admin_send.send(());
    assert!(matches!(
        std::pin::Pin::new(&mut admin_recv).poll(&mut context),
        Poll::Ready(Ok(()))
    ));
    let resource: Resource<PciDeviceHandleKind> = Resource::new(NvmeFaultControllerHandle {
        fault_config: config,
        ..controller
    });
    assert_eq!(resource.id(), "nvme_fault");
}
