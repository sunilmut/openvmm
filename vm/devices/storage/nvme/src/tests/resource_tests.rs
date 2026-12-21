// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! NVMe controller resource resolver and runtime namespace RPC unit tests.

use super::test_helpers::TestNvmeMmioRegistration;
use super::test_helpers::test_memory;
use crate::resolver::NvmeControllerResolver;
use disk_backend::resolve::ResolveDiskParameters;
use disk_backend::resolve::ResolvedDisk;
use disklayer_ram::ram_disk;
use guid::Guid;
use mesh::rpc::RpcSend;
use nvme_resources::NamespaceDefinition;
use nvme_resources::NvmeControllerHandle;
use nvme_resources::NvmeControllerRequest;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pci_core::bus_range::AssignedBusRange;
use pci_core::dma::DmaTarget;
use pci_core::msi::MsiConnection;
use pci_resources::ResolvePciDeviceHandleParams;
use pci_resources::ResolvedPciDevice;
use vm_resource::IntoResource;
use vm_resource::ResolveResource;
use vm_resource::ResourceId;
use vm_resource::ResourceResolver;
use vm_resource::kind::DiskHandleKind;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;

#[derive(mesh::MeshPayload)]
struct TestDiskHandle {
    fail: bool,
}

impl ResourceId<DiskHandleKind> for TestDiskHandle {
    const ID: &'static str = "nvme-unit-test-ram";
}

struct TestDiskResolver;

impl ResolveResource<DiskHandleKind, TestDiskHandle> for TestDiskResolver {
    type Output = ResolvedDisk;
    type Error = std::io::Error;

    fn resolve(
        &self,
        resource: TestDiskHandle,
        input: ResolveDiskParameters<'_>,
    ) -> Result<Self::Output, Self::Error> {
        if resource.fail {
            return Err(std::io::Error::other("injected disk resolution failure"));
        }
        Ok(ResolvedDisk(ram_disk(0x10000, input.read_only).unwrap()))
    }
}

fn namespace(nsid: u32, fail: bool) -> NamespaceDefinition {
    NamespaceDefinition {
        nsid,
        read_only: false,
        disk: TestDiskHandle { fail }.into_resource(),
    }
}

fn handle(namespaces: Vec<NamespaceDefinition>) -> NvmeControllerHandle {
    NvmeControllerHandle {
        subsystem_id: Guid::ZERO,
        msix_count: 4,
        max_io_queues: 4,
        namespaces,
        requests: None,
    }
}

struct Resources {
    resolver: ResourceResolver,
    source: VmTaskDriverSource,
    dma: DmaTarget,
    mmio: TestNvmeMmioRegistration,
}

impl Resources {
    fn new(driver: DefaultDriver) -> Self {
        let mut resolver = ResourceResolver::new();
        resolver.add_async_resolver(NvmeControllerResolver);
        resolver.add_resolver(TestDiskResolver);
        Self {
            resolver,
            source: VmTaskDriverSource::new(SingleDriverBackend::new(driver)),
            dma: DmaTarget::new(
                AssignedBusRange::new(),
                0,
                test_memory(),
                &MsiConnection::new(),
            ),
            mmio: TestNvmeMmioRegistration {},
        }
    }

    async fn resolve(
        &mut self,
        handle: NvmeControllerHandle,
    ) -> Result<ResolvedPciDevice, vm_resource::ResolveError> {
        self.resolver
            .resolve(
                handle.into_resource(),
                ResolvePciDeviceHandleParams {
                    dma_target: &self.dma,
                    register_mmio: &mut self.mmio,
                    driver_source: &self.source,
                    doorbell_registration: None,
                    shared_mem_mapper: None,
                },
            )
            .await
    }
}

async fn add_ns_err(
    send: &mesh::Sender<NvmeControllerRequest>,
    def: NamespaceDefinition,
) -> String {
    let err = send
        .call_failable(NvmeControllerRequest::AddNamespace, def)
        .await
        .unwrap_err();
    format!("{err:#}")
}

async fn add_ns(send: &mesh::Sender<NvmeControllerRequest>, def: NamespaceDefinition) {
    send.call_failable(NvmeControllerRequest::AddNamespace, def)
        .await
        .unwrap();
}

async fn rm_ns(send: &mesh::Sender<NvmeControllerRequest>, nsid: u32) {
    send.call_failable(NvmeControllerRequest::RemoveNamespace, nsid)
        .await
        .unwrap();
}

// Test: Hot-add, duplicate add, failed disk add, and remove via RPC channel.
// Expected: Error causes stay distinct and failed requests allow retries.
#[async_test]
async fn runtime_resource_requests_preserve_errors_and_allow_retry(driver: DefaultDriver) {
    let mut resources = Resources::new(driver);
    let (send, receive) = mesh::channel();
    let mut h = handle(vec![namespace(1, false)]);
    h.requests = Some(receive);
    let _device = resources.resolve(h).await.unwrap();
    add_ns(&send, namespace(2, false)).await;
    let dup = add_ns_err(&send, namespace(2, false)).await;
    assert!(dup.contains("failed to add namespace"), "{dup}");
    let fail = add_ns_err(&send, namespace(3, true)).await;
    assert!(fail.contains("failed to resolve disk"), "{fail}");
    let missing = send
        .call_failable(NvmeControllerRequest::RemoveNamespace, 3)
        .await
        .unwrap_err();
    assert!(format!("{missing:#}").contains("namespace 3 not found"));
    add_ns(&send, namespace(3, false)).await;
    for nsid in [1, 2, 3] {
        rm_ns(&send, nsid).await;
    }
}

// Test: Resolve controllers with failing disks, bad NSIDs, duplicates, empty.
// Expected: Errors keep namespace context and a valid empty resolve works.
#[async_test]
async fn initial_resource_errors_keep_namespace_context(driver: DefaultDriver) {
    let mut resources = Resources::new(driver);
    let err = resources
        .resolve(handle(vec![namespace(7, true)]))
        .await
        .err()
        .unwrap();
    let msg = format!("{:#}", anyhow::Error::new(err));
    assert!(msg.contains("failed to resolve namespace 7"), "{msg}");
    assert!(msg.contains("injected disk resolution failure"), "{msg}");
    for (namespaces, expected) in [
        (vec![namespace(0, false)], "namespace id 0 is out of range"),
        (
            vec![namespace(1, false), namespace(1, false)],
            "namespace id conflict for 1",
        ),
    ] {
        let err = resources.resolve(handle(namespaces)).await.err().unwrap();
        let msg = format!("{:#}", anyhow::Error::new(err));
        assert!(msg.contains(expected), "{msg}");
    }
    let _device = resources.resolve(handle(Vec::new())).await.unwrap();
}
