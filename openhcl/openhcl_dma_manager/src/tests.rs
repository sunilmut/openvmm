// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests OpenHCL DMA manager visibility pool selection, capacity isolation,
//! spawner lifetimes, and error handling.

use super::*;
use page_pool_alloc::TestMapper;
use test_with_tracing::test;
use vmcore::save_restore::SaveRestore;

mod restore_tests;

const PAGE_SIZE: usize = hvdef::HV_PAGE_SIZE as usize;
const TEST_MAPPER_PAGES: u64 = 32;
const SHARED_PFNS: [u64; 4] = [2, 3, 4, 5];
const PRIVATE_PFNS: [u64; 4] = [20, 21, 22, 23];
const POOL_PAGES: usize = SHARED_PFNS.len();
const HALF_POOL_PAGES: usize = POOL_PAGES / 2;
const POOL_BYTES: usize = POOL_PAGES * PAGE_SIZE;
const HALF_POOL_BYTES: usize = HALF_POOL_PAGES * PAGE_SIZE;
const READ_FILL_SENTINEL: u8 = 0xff;
const CROSS_PAGE_PATTERN: [u8; 4] = [0x01, 0x80, 0x00, 0xff];
const BOUNDARY_PATTERN: [u8; 2] = [0x81, 0xfe];
const PATTERN_MODULUS: usize = 251;

const ALL_POLICIES: [(bool, TestPolicy); 4] = [
    (false, TestPolicy::Any),
    (false, TestPolicy::Vtl0),
    (true, TestPolicy::Any),
    (true, TestPolicy::Vtl0),
];
const POOL_SPECS: [(AllocationVisibility, &[u64; POOL_PAGES]); 2] = [
    (AllocationVisibility::Shared, &SHARED_PFNS),
    (AllocationVisibility::Private, &PRIVATE_PFNS),
];
const INVALID_SIZE_CASES: [(usize, &str); 3] = [
    (0, "allocation of size 0 not supported"),
    (1, "not a page-size multiple"),
    (PAGE_SIZE + 1, "not a page-size multiple"),
];

#[derive(Clone, Copy)]
enum TestPolicy {
    Any,
    Vtl0,
}

impl TestPolicy {
    fn into_policy(self) -> LowerVtlPermissionPolicy {
        match self {
            Self::Any => LowerVtlPermissionPolicy::Any,
            Self::Vtl0 => LowerVtlPermissionPolicy::Vtl0,
        }
    }
}

#[derive(Clone, Copy)]
enum Pools {
    None,
    SharedOnly,
    PrivateOnly,
    Both,
}

impl Pools {
    fn has_shared(self) -> bool {
        matches!(self, Self::SharedOnly | Self::Both)
    }

    fn has_private(self) -> bool {
        matches!(self, Self::PrivateOnly | Self::Both)
    }
}

fn manager(pools: Pools) -> OpenhclDmaManager {
    let make_pool = |start| {
        PagePool::new(
            &[MemoryRange::from_4k_gpn_range(
                start..start + POOL_PAGES as u64,
            )],
            TestMapper::new(TEST_MAPPER_PAGES).unwrap(),
        )
        .unwrap()
    };
    let shared_pool = pools.has_shared().then(|| make_pool(SHARED_PFNS[0]));
    let private_pool = pools.has_private().then(|| make_pool(PRIVATE_PFNS[0]));
    OpenhclDmaManager {
        inner: Arc::new(DmaManagerInner {
            shared_spawner: shared_pool.as_ref().map(PagePool::allocator_spawner),
            private_spawner: private_pool.as_ref().map(PagePool::allocator_spawner),
            lower_vtl: None,
        }),
        shared_pool,
        private_pool,
    }
}

fn parameters(
    name: &str,
    visibility: AllocationVisibility,
    persistent: bool,
    policy: TestPolicy,
) -> DmaClientParameters {
    DmaClientParameters {
        device_name: name.into(),
        lower_vtl_policy: policy.into_policy(),
        allocation_visibility: visibility,
        persistent_allocations: persistent,
    }
}

fn client_error(manager: &OpenhclDmaManager, params: DmaClientParameters) -> anyhow::Error {
    match manager.new_client(params) {
        Ok(_) => panic!("client creation unexpectedly succeeded"),
        Err(error) => error,
    }
}

fn assert_bytes(block: &user_driver::memory::MemoryBlock, expected: &[u8]) {
    assert_eq!(block.len(), expected.len());
    let mut actual = vec![READ_FILL_SENTINEL; expected.len()];
    block.read_at(0, &mut actual);
    assert_eq!(actual, expected);
}

fn pool_client(
    mgr: &OpenhclDmaManager,
    name: &str,
    vis: AllocationVisibility,
) -> Arc<OpenhclDmaClient> {
    let params = parameters(name, vis, true, TestPolicy::Any);
    mgr.new_client(params).unwrap()
}

fn is_oom(err: &anyhow::Error, pages: u64) -> bool {
    matches!(
        err.downcast_ref::<page_pool_alloc::Error>(),
        Some(page_pool_alloc::Error::PagePoolOutOfMemory { size, .. }) if *size == pages
    )
}

fn err_msg(
    mgr: &OpenhclDmaManager,
    name: &str,
    vis: AllocationVisibility,
    persistent: bool,
    policy: TestPolicy,
) -> String {
    client_error(mgr, parameters(name, vis, persistent, policy)).to_string()
}

// Test: Request shared DMA across all persistence and lower-VTL policy
//   combinations.
// Expected: Every combination selects shared PFNs, preserves cross-page
//   writes, and rejects duplicate live names.
#[test]
fn shared_visibility_uses_shared_pool_for_every_policy() {
    let manager = manager(Pools::Both);
    for (persistent, policy) in ALL_POLICIES {
        let p = || parameters("shared", AllocationVisibility::Shared, persistent, policy);
        let client = manager.new_client(p()).unwrap();
        let block = client.allocate_dma_buffer(POOL_PAGES * PAGE_SIZE).unwrap();
        assert_eq!(block.pfns(), &SHARED_PFNS);
        assert_bytes(&block, &vec![0; POOL_PAGES * PAGE_SIZE]);
        block.write_at(PAGE_SIZE - 2, &CROSS_PAGE_PATTERN);
        let mut cross = [0; CROSS_PAGE_PATTERN.len()];
        block.read_at(PAGE_SIZE - 2, &mut cross);
        assert_eq!(cross, CROSS_PAGE_PATTERN);
        let err = client_error(&manager, p());
        assert_eq!(err.to_string(), "failed to create shared allocator");
        assert!(err.root_cause().to_string().contains("already in use"));
    }
}

// Test: Request shared DMA without a shared pool and persistent private DMA
//   without a private pool.
// Expected: Each unavailable pool returns its specific error without falling
//   back to the other visibility.
#[test]
fn unavailable_visibility_pools_fail_without_fallback() {
    for pools in [Pools::None, Pools::PrivateOnly] {
        let mgr = manager(pools);
        for (p, policy) in ALL_POLICIES {
            let msg = err_msg(&mgr, "shared", AllocationVisibility::Shared, p, policy);
            assert_eq!(msg, "no sources available for shared visibility");
        }
    }
    let no_private = manager(Pools::SharedOnly);
    for policy in [TestPolicy::Any, TestPolicy::Vtl0] {
        let msg = err_msg(
            &no_private,
            "priv",
            AllocationVisibility::Private,
            true,
            policy,
        );
        assert_eq!(
            msg,
            "no sources available for private persistent allocations"
        );
    }
}

// Test: Request VTL0 lower-VTL private DMA without a lower-VTL service, then
//   create a valid Any-VTL private client.
// Expected: VTL0 requests fail with the hardware-isolation error without
//   reserving the device name.
#[test]
fn lower_vtl_private_requests_fail_without_reserving_name() {
    let mgr = manager(Pools::Both);
    for persistent in [false, true] {
        let msg = err_msg(
            &mgr,
            "private",
            AllocationVisibility::Private,
            persistent,
            TestPolicy::Vtl0,
        );
        assert_eq!(
            msg,
            "lower vtl not available on hardware isolated platforms"
        );
    }
    let client = pool_client(&mgr, "private", AllocationVisibility::Private);
    assert_eq!(
        client
            .allocate_dma_buffer(POOL_PAGES * PAGE_SIZE)
            .unwrap()
            .pfns(),
        &PRIVATE_PFNS
    );
}

// Test: Construct empty managers for every hardware-isolation type,
//   save/restore, and exercise client policies.
// Expected: Empty managers need no hypervisor device, validate clean restore,
//   reject missing/VTL0 pools, and allow transient private clients.
#[test]
fn empty_hardware_isolation_configurations_need_no_hypervisor_device() {
    use virt::IsolationType;
    let (any, vtl0) = (TestPolicy::Any, TestPolicy::Vtl0);
    for iso in [IsolationType::Snp, IsolationType::Tdx, IsolationType::Cca] {
        let mut mgr = OpenhclDmaManager::new(&[], &[], 0, iso).unwrap();
        let state = mgr.save().unwrap();
        mgr.restore(state).unwrap();
        mgr.validate_restore().unwrap();
        assert!(err_msg(&mgr, "s", AllocationVisibility::Shared, false, any).contains("shared"));
        assert!(err_msg(&mgr, "p", AllocationVisibility::Private, true, any).contains("private"));
        assert!(err_msg(&mgr, "l", AllocationVisibility::Private, false, vtl0).contains("lower"));
        let spawner = mgr.client_spawner();
        drop(mgr);
        let t = spawner
            .new_client(parameters("p", AllocationVisibility::Private, false, any))
            .unwrap();
        let msg = t.attach_pending_buffers().unwrap_err().to_string();
        assert!(msg.contains("not supported with locked memory"));
    }
}

// Test: Create duplicate transient private clients alongside a persistent
//   private client of the same name.
// Expected: Transient clients consume no pool capacity or names, reject
//   unaligned sizes, and persistent names remain unique.
#[test]
fn transient_private_clients_do_not_consume_persistent_pool_capacity_or_identity() {
    let mgr = manager(Pools::Both);
    let any = TestPolicy::Any;
    let tr = || parameters("same-device", AllocationVisibility::Private, false, any);
    let (first, _second) = (mgr.new_client(tr()).unwrap(), mgr.new_client(tr()).unwrap());
    let attach_err = first.attach_pending_buffers().unwrap_err().to_string();
    assert!(attach_err.contains("not supported with locked memory"));
    assert_eq!(
        first.allocate_dma_buffer(1).unwrap_err().to_string(),
        "not a page-size multiple"
    );
    let client = pool_client(&mgr, "same-device", AllocationVisibility::Private);
    assert_eq!(
        client
            .allocate_dma_buffer(POOL_PAGES * PAGE_SIZE)
            .unwrap()
            .pfns(),
        &PRIVATE_PFNS
    );
    let p = parameters("same-device", AllocationVisibility::Private, true, any);
    let err = client_error(&mgr, p);
    assert_eq!(err.to_string(), "failed to create private allocator");
    assert!(err.root_cause().to_string().contains("already in use"));
}

// Test: Clone a spawner, drop its manager, allocate via one clone, and reuse
//   the name after dropping the client.
// Expected: Cloned spawners preserve pool ownership and unique device names
//   without freeing outstanding buffers early.
#[test]
fn cloned_spawners_keep_pools_and_device_identity_alive_after_manager_drop() {
    let mgr = manager(Pools::Both);
    let (first, second) = (mgr.client_spawner(), mgr.client_spawner());
    drop(mgr);
    let p = || {
        parameters(
            "retained",
            AllocationVisibility::Shared,
            true,
            TestPolicy::Any,
        )
    };
    let client = first.new_client(p()).unwrap();
    let block = client.allocate_dma_buffer(HALF_POOL_BYTES).unwrap();
    assert_eq!(block.pfns(), &SHARED_PFNS[..HALF_POOL_PAGES]);
    assert!(second.new_client(p()).is_err());
    drop((client, first));
    let client = second.new_client(p()).unwrap();
    let next = client.allocate_dma_buffer(HALF_POOL_BYTES).unwrap();
    assert_eq!(next.pfns(), &SHARED_PFNS[HALF_POOL_PAGES..]);
    block.write_at(PAGE_SIZE - 1, &BOUNDARY_PATTERN);
    let mut bytes = [0; BOUNDARY_PATTERN.len()];
    block.read_at(PAGE_SIZE - 1, &mut bytes);
    assert_eq!(bytes, BOUNDARY_PATTERN);
    assert!(client.allocate_dma_buffer(PAGE_SIZE).is_err());
    drop(block);
    let reused = client.allocate_dma_buffer(HALF_POOL_BYTES).unwrap();
    assert_eq!(reused.pfns(), &SHARED_PFNS[..HALF_POOL_PAGES]);
}

// Test: Exhaust shared DMA while private capacity remains, then exhaust
//   private DMA after freeing shared capacity.
// Expected: Neither pool borrows from the other; OOM preserves live peer
//   bytes and freed pages zero on reuse.
#[test]
fn exhausted_dma_clients_never_borrow_capacity_from_other_visibility_pool() {
    let mgr = manager(Pools::Both);
    let shared = pool_client(&mgr, "paired", AllocationVisibility::Shared);
    let private = pool_client(&mgr, "paired", AllocationVisibility::Private);
    let sb = shared.allocate_dma_buffer(POOL_PAGES * PAGE_SIZE).unwrap();
    sb.write_at(0, b"shared");
    let e1 = shared.allocate_dma_buffer(PAGE_SIZE).unwrap_err();
    assert!(is_oom(&e1, 1));
    let pb = private.allocate_dma_buffer(POOL_PAGES * PAGE_SIZE).unwrap();
    pb.write_at(0, b"private");
    drop(sb);
    let e2 = private.allocate_dma_buffer(PAGE_SIZE).unwrap_err();
    assert!(is_oom(&e2, 1));
    let reused = shared.allocate_dma_buffer(POOL_PAGES * PAGE_SIZE).unwrap();
    assert_eq!(reused.pfns(), &SHARED_PFNS);
    let (mut s_out, mut p_out) = ([READ_FILL_SENTINEL; 6], [0; 7]);
    reused.read_at(0, &mut s_out);
    pb.read_at(0, &mut p_out);
    assert_eq!((&s_out, &p_out), (&[0; 6], b"private"));
}

// Test: Reject zero, non-page-multiple, and oversized allocations in each
//   pool while a peer holds patterned data.
// Expected: Invalid requests leave peer data intact and consume no remaining
//   capacity; released pages are zeroed.
#[test]
fn invalid_allocations_preserve_peer_bytes_and_reusable_capacity() {
    const HALF_BYTES: usize = HALF_POOL_PAGES * PAGE_SIZE;
    for (vis, pfns) in POOL_SPECS {
        let mgr = manager(Pools::Both);
        let peer = pool_client(&mgr, "peer", vis);
        let req = pool_client(&mgr, "req", vis);
        let block = peer.allocate_dma_buffer(HALF_BYTES).unwrap();
        let pat: Vec<_> = (0..HALF_BYTES)
            .map(|i| (i % PATTERN_MODULUS) as u8)
            .collect();
        block.write_at(0, &pat);
        for (sz, msg) in INVALID_SIZE_CASES {
            assert_eq!(req.allocate_dma_buffer(sz).unwrap_err().to_string(), msg);
        }
        let oom_pages = POOL_PAGES + 1;
        let oom = req.allocate_dma_buffer(oom_pages * PAGE_SIZE).unwrap_err();
        assert!(is_oom(&oom, oom_pages as u64));
        assert_bytes(&block, &pat);
        let rest = req.allocate_dma_buffer(HALF_BYTES).unwrap();
        assert_eq!(rest.pfns(), &pfns[HALF_POOL_PAGES..]);
        drop(block);
        let reused = req.allocate_dma_buffer(HALF_BYTES).unwrap();
        assert_eq!(reused.pfns(), &pfns[..HALF_POOL_PAGES]);
        assert_bytes(&reused, &vec![0; HALF_BYTES]);
    }
}
