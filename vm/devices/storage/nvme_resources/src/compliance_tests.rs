// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for NVMe resource mesh transport and fault configuration rules.

use super::*;
use crate::fault::*;
use mesh::rpc::RpcSend;
use nvme_spec::Command;
use nvme_spec::Completion;
use std::future::Future;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use std::time::Duration;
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

fn nsid_masks<B>(rules: &[(CommandMatch, B)]) -> Vec<(u32, [u8; 64])> {
    rules
        .iter()
        .map(|(p, _)| (p.command.nsid, p.mask))
        .collect()
}

fn set_active(updater: &mut mesh::CellUpdater<bool>, value: bool) {
    let mut cx = Context::from_waker(Waker::noop());
    assert!(std::pin::pin!(updater.set(value)).poll(&mut cx).is_ready());
}

fn ns_def(nsid: u32, read_only: bool) -> NamespaceDefinition {
    NamespaceDefinition {
        nsid,
        read_only,
        disk: Resource::new(PlatformResource),
    }
}

fn poll_once<F: Future + Unpin>(fut: &mut F) -> Poll<F::Output> {
    let mut cx = Context::from_waker(Waker::noop());
    std::pin::Pin::new(fut).poll(&mut cx)
}

fn sample_admin_config() -> AdminQueueFaultConfig {
    let mut command = Command::new_zeroed();
    command.nsid = 0x8123;
    command.cdw15 = 0xaabbccdd;
    let mut completion = Completion::new_zeroed();
    completion.dw0 = 0x12345678;
    completion.cid = 0xffff;
    AdminQueueFaultConfig::new()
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
        )
}

fn sample_fault_controller(
    cell: mesh::Cell<bool>,
    pci_send: mesh::OneshotSender<()>,
    admin_send: mesh::OneshotSender<()>,
    ns_recv: mesh::Receiver<NamespaceChange>,
) -> NvmeFaultControllerHandle {
    NvmeFaultControllerHandle {
        subsystem_id: "87654321-4321-8765-ab90-cba987654321".parse().unwrap(),
        msix_count: u16::MAX,
        max_io_queues: 0,
        namespaces: vec![NamespaceDefinition {
            nsid: 7,
            read_only: false,
            disk: Resource::new(PlatformResource),
        }],
        fault_config: FaultConfiguration::new(cell)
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
            .with_namespace_fault(NamespaceFaultConfig::new(ns_recv))
            .with_hardware_config_fault(
                HardwareConfigFaultConfig::new()
                    .with_vendor_id(0)
                    .with_device_id(1)
                    .with_device_id(u16::MAX),
            ),
        enable_tdisp_tests: true,
    }
}

// Test: Transport admin submission faults with distinct command/mask pairs.
// Expected: Pattern identity, insertion order, update fields, and custom bytes
// survive mesh serialization intact.
#[test]
fn admin_submission_patterns_and_payloads_survive_transport() {
    let config = transport(sample_admin_config());
    let expected = [(1, [0; 64]), (2, [0; 64]), (2, [0xff; 64])];
    assert_eq!(nsid_masks(&config.admin_submission_queue_faults), expected);
    let [
        (_, AdminQueueFaultBehavior::Update(cmd)),
        (_, AdminQueueFaultBehavior::Drop),
        (_, AdminQueueFaultBehavior::CustomPayload(bytes)),
    ] = config.admin_submission_queue_faults.as_slice()
    else {
        panic!("submission behavior changed");
    };
    assert_eq!((cmd.nsid, cmd.cdw15), (0x8123, 0xaabbccdd));
    assert_eq!(bytes, &[0, 0x81, 0xff]);
}

// Test: Transport admin completion queue faults with distinct patterns.
// Expected: Pattern order, nonzero completion update fields, drop, and delay
// survive mesh serialization intact.
#[test]
fn admin_completion_patterns_and_payloads_survive_transport() {
    let config = transport(sample_admin_config());
    let expected = [(1, [0; 64]), (2, [0; 64]), (2, [0xff; 64])];
    assert_eq!(nsid_masks(&config.admin_completion_queue_faults), expected);
    let [
        (_, AdminQueueFaultBehavior::Update(cqe)),
        (_, AdminQueueFaultBehavior::Drop),
        (_, AdminQueueFaultBehavior::Delay(delay)),
    ] = config.admin_completion_queue_faults.as_slice()
    else {
        panic!("completion behavior changed");
    };
    assert_eq!((cqe.dw0, cqe.cid), (0x12345678, 0xffff));
    assert_eq!(*delay, Duration::from_nanos(17));
}

// Test: Clone ordered overlapping IO rules, then extend only the clone.
// Expected: Original rules stay unchanged while the clone retains ordered
// payloads, distinct patterns, and shared live activation state.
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
    let expected = [(0, [0; 64]), (u32::MAX, [0; 64]), (u32::MAX, [0xff; 64])];
    assert_eq!(nsid_masks(&cloned.io_completion_queue_faults), expected);
    assert!(matches!(
        cloned.io_completion_queue_faults.as_slice(),
        [
            (_, IoQueueFaultBehavior::CustomPayload(b)),
            (_, IoQueueFaultBehavior::Panic(m)),
            (_, IoQueueFaultBehavior::Delay(d)),
        ] if b == &[0xff, 0, 0x81] && m == "IO sentinel" && *d == Duration::ZERO
    ));
    set_active(&mut active, true);
    assert!(original.fault_active.get() && cloned.fault_active.get());
}

// Test: Transport a controller with boundary queue counts and mixed namespaces.
// Expected: Namespace order, read-only policy, absent channel, and PCI resource
// ID survive mesh transport intact.
#[test]
fn controller_transport_preserves_namespace_policy_and_resource_routing() {
    let id = "12345678-1234-5678-90ab-123456789abc";
    let ctrl = transport(NvmeControllerHandle {
        subsystem_id: id.parse().unwrap(),
        msix_count: 0,
        max_io_queues: u16::MAX,
        namespaces: vec![ns_def(1, true), ns_def(u32::MAX, false)],
        requests: None,
    });
    assert_eq!(ctrl.subsystem_id.to_string(), id);
    assert_eq!((ctrl.msix_count, ctrl.max_io_queues), (0, 65535));
    let actual: Vec<_> = ctrl
        .namespaces
        .iter()
        .map(|ns| (ns.nsid, ns.read_only, ns.disk.id()))
        .collect();
    assert_eq!(
        actual,
        [(1, true, "platform"), (u32::MAX, false, "platform")]
    );
    assert!(ctrl.requests.is_none());
    let resource: Resource<PciDeviceHandleKind> = Resource::new(ctrl);
    assert_eq!(resource.id(), "nvme");
}

// Test: Transport AddNamespace over a controller request channel.
// Expected: Request stays pending until completed and preserves nsid,
// read-only flag, and disk resource ID.
#[test]
fn controller_add_namespace_request_preserves_fields() {
    let (send, recv) = mesh::channel();
    let mut ctrl = transport(NvmeControllerHandle {
        subsystem_id: "12345678-1234-5678-90ab-123456789abc".parse().unwrap(),
        msix_count: 1,
        max_io_queues: 2,
        namespaces: vec![],
        requests: Some(recv),
    });
    let recv = ctrl.requests.as_mut().unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let mut add =
        std::pin::pin!(send.call(NvmeControllerRequest::AddNamespace, ns_def(0x8123, true)));
    assert!(add.as_mut().poll(&mut cx).is_pending());
    let NvmeControllerRequest::AddNamespace(req) = transport(recv.try_recv().unwrap()) else {
        panic!("add variant changed");
    };
    let input = req.input();
    assert_eq!(
        (input.nsid, input.read_only, input.disk.id()),
        (0x8123, true, "platform")
    );
    req.complete(Ok(()));
    assert!(matches!(
        add.as_mut().poll(&mut cx),
        Poll::Ready(Ok(Ok(())))
    ));
}

// Test: Transport RemoveNamespace with a remote error reply.
// Expected: Request stays pending until completed and surfaces the remote
// error message instead of reporting success.
#[test]
fn controller_remove_namespace_request_surfaces_remote_error() {
    let (send, recv) = mesh::channel();
    let mut ctrl = transport(NvmeControllerHandle {
        subsystem_id: "12345678-1234-5678-90ab-123456789abc".parse().unwrap(),
        msix_count: 1,
        max_io_queues: 2,
        namespaces: vec![],
        requests: Some(recv),
    });
    let recv = ctrl.requests.as_mut().unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let mut rm = std::pin::pin!(send.call(NvmeControllerRequest::RemoveNamespace, u32::MAX));
    assert!(rm.as_mut().poll(&mut cx).is_pending());
    let NvmeControllerRequest::RemoveNamespace(req) = transport(recv.try_recv().unwrap()) else {
        panic!("remove variant changed");
    };
    assert_eq!(*req.input(), u32::MAX);
    req.complete(Err(mesh::error::RemoteError::new(std::io::Error::other(
        "namespace absent",
    ))));
    let Poll::Ready(Ok(Err(err))) = rm.as_mut().poll(&mut cx) else {
        panic!("removal error lost");
    };
    assert!(err.to_string().contains("namespace absent"));
}

struct FaultControllerFixture {
    controller: NvmeFaultControllerHandle,
    pci_rx: mesh::OneshotReceiver<()>,
    admin_rx: mesh::OneshotReceiver<()>,
    ns_tx: mesh::Sender<NamespaceChange>,
}

fn transported_fault_controller() -> FaultControllerFixture {
    let mut active = mesh::CellUpdater::new(false);
    let (pci_tx, pci_rx) = mesh::oneshot();
    let (admin_tx, admin_rx) = mesh::oneshot();
    let (ns_tx, ns_rx) = mesh::channel();
    let controller = transport(sample_fault_controller(
        active.cell(),
        pci_tx,
        admin_tx,
        ns_rx,
    ));
    FaultControllerFixture {
        controller,
        pci_rx,
        admin_rx,
        ns_tx,
    }
}

// Test: Transport a fault controller with chained builder overrides.
// Expected: Last builder wins without losing independent settings, and the
// controller registers under the nvme_fault PCI resource ID.
#[test]
fn fault_controller_transport_preserves_overrides_and_resource_id() {
    let ctrl = transported_fault_controller().controller;
    assert_eq!(
        ctrl.subsystem_id.to_string(),
        "87654321-4321-8765-ab90-cba987654321"
    );
    assert_eq!(
        (ctrl.msix_count, ctrl.max_io_queues, ctrl.enable_tdisp_tests),
        (65535, 0, true)
    );
    let [ns] = ctrl.namespaces.as_slice() else {
        panic!("namespace lost");
    };
    assert_eq!(
        (ns.nsid, ns.read_only, ns.disk.id()),
        (7, false, "platform")
    );
    assert!(!ctrl.fault_config.fault_active.get());
    let hw = ctrl.fault_config.hardware_config_fault.as_ref().unwrap();
    assert_eq!((hw.vendor_id, hw.device_id), (Some(0), Some(65535)));
    assert_eq!(
        ctrl.fault_config.pci_fault.as_ref().unwrap().max_queue_size,
        Some(0)
    );
    let resource: Resource<PciDeviceHandleKind> = Resource::new(ctrl);
    assert_eq!(resource.id(), "nvme_fault");
}

// Test: Transport namespace notification channels inside a fault controller.
// Expected: Namespace change RPC delivers the exact nsid and completes only
// after the receiving endpoint replies.
#[test]
fn fault_controller_transport_preserves_namespace_notifications() {
    let fixture = transported_fault_controller();
    let mut cfg = fixture.controller.fault_config;
    let mut cx = Context::from_waker(Waker::noop());
    let mut note = std::pin::pin!(
        fixture
            .ns_tx
            .call(NamespaceChange::ChangeNotification, 0xffff)
    );
    assert!(note.as_mut().poll(&mut cx).is_pending());
    let NamespaceChange::ChangeNotification(req) = cfg
        .namespace_fault
        .recv_changed_namespace
        .try_recv()
        .unwrap();
    assert_eq!(*req.input(), 0xffff);
    req.complete(());
    assert!(matches!(note.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
}

// Test: Transport PCI and admin verification oneshots in a fault controller.
// Expected: Each verification channel remains pending independently until its
// own sender completes.
#[test]
fn fault_controller_transport_preserves_verification_oneshots() {
    let mut fixture = transported_fault_controller();
    let mut cfg = fixture.controller.fault_config;
    let pci = cfg.pci_fault.take().unwrap();
    let PciFaultBehavior::Verify(Some(pci_tx)) = pci.controller_management_fault_enable else {
        panic!("PCI verification endpoint lost");
    };
    let admin = cfg.admin_fault.admin_completion_queue_faults.pop().unwrap();
    let (_, AdminQueueFaultBehavior::Verify(Some(admin_tx))) = admin else {
        panic!("admin verification endpoint lost");
    };
    assert!(poll_once(&mut fixture.pci_rx).is_pending());
    assert!(poll_once(&mut fixture.admin_rx).is_pending());
    pci_tx.send(());
    assert!(matches!(
        poll_once(&mut fixture.pci_rx),
        Poll::Ready(Ok(()))
    ));
    assert!(poll_once(&mut fixture.admin_rx).is_pending());
    admin_tx.send(());
    assert!(matches!(
        poll_once(&mut fixture.admin_rx),
        Poll::Ready(Ok(()))
    ));
}
