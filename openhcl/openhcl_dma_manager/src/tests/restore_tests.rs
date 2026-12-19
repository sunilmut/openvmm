// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests OpenHCL DMA manager save/restore validation, pool mismatch errors,
//! and device ownership across restore.

use super::*;
use test_with_tracing::test;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveRestore;

const SHARED_DEVICE: &str = "shared";
const PRIVATE_DEVICE: &str = "private";
const DISCARD_DEVICE: &str = "discard";
const KEEP_DEVICE: &str = "keep";
const STRANGER_DEVICE: &str = "stranger";
const DISCARD_FILL_BYTE: u8 = 0x81;
const KEEP_FILL_BASE: u8 = 0x42;

const ALL_POOL_CONFIGS: [Pools; 4] = [
    Pools::None,
    Pools::PrivateOnly,
    Pools::SharedOnly,
    Pools::Both,
];
const OCCUPIED_CASES: [(Pools, AllocationVisibility, &str, &[u64; POOL_PAGES]); 2] = [
    (
        Pools::SharedOnly,
        AllocationVisibility::Shared,
        "shared pool restore failed",
        &SHARED_PFNS,
    ),
    (
        Pools::PrivateOnly,
        AllocationVisibility::Private,
        "private pool restore failed",
        &PRIVATE_PFNS,
    ),
];

fn snapshot(pools: Pools) -> save_restore::OpenhclDmaManagerState {
    let mut mgr = manager(pools);
    let mut buffers = Vec::new();
    for (enabled, visibility, name) in [
        (
            pools.has_shared(),
            AllocationVisibility::Shared,
            SHARED_DEVICE,
        ),
        (
            pools.has_private(),
            AllocationVisibility::Private,
            PRIVATE_DEVICE,
        ),
    ] {
        if enabled {
            let client = pool_client(&mgr, name, visibility);
            buffers.push(
                client
                    .allocate_dma_buffer(HALF_POOL_PAGES * PAGE_SIZE)
                    .unwrap(),
            );
        }
    }
    mgr.save().unwrap()
}

fn two_device_encoded_snapshot(devices: [&str; 2], pages_per_device: usize) -> Vec<u8> {
    let mut source = manager(Pools::Both);
    let mut buffers = Vec::new();
    let mut clients = Vec::new();
    for vis in [AllocationVisibility::Shared, AllocationVisibility::Private] {
        for name in devices {
            let client = pool_client(&source, name, vis);
            for _ in 0..pages_per_device {
                buffers.push(client.allocate_dma_buffer(PAGE_SIZE).unwrap());
            }
            clients.push(client);
        }
    }
    mesh::payload::encode(source.save().unwrap())
}

fn attach_sorted(client: &OpenhclDmaClient) -> Vec<user_driver::memory::MemoryBlock> {
    let mut blocks = client.attach_pending_buffers().unwrap();
    blocks.sort_by_key(|block| block.pfns()[0]);
    blocks
}

fn is_occupied_pool_error(err: RestoreError, expected_child: &str) -> bool {
    matches!(
        err,
        RestoreError::ChildError(name, cause)
            if name == expected_child
                && matches!(
                    cause.as_ref(),
                    RestoreError::InvalidSavedState(s) if s.to_string().contains("pool must be empty")
                )
    )
}

fn verify_discard_and_reuse(
    restored: &OpenhclDmaManager,
    vis: AllocationVisibility,
    base: u64,
    discard_fill: u8,
    keep_fill_base: u8,
) -> (Arc<OpenhclDmaClient>, Vec<user_driver::memory::MemoryBlock>) {
    let stranger = pool_client(restored, STRANGER_DEVICE, vis);
    assert!(stranger.attach_pending_buffers().unwrap().is_empty());
    assert!(stranger.allocate_dma_buffer(PAGE_SIZE).is_err());
    let discarded = attach_sorted(&pool_client(restored, DISCARD_DEVICE, vis));
    assert_eq!(
        (discarded[0].pfns(), discarded[1].pfns()),
        (&[base][..], &[base + 1][..])
    );
    discarded
        .iter()
        .for_each(|b| b.write_at(0, &vec![discard_fill; PAGE_SIZE]));
    let keep = pool_client(restored, KEEP_DEVICE, vis);
    let kept = attach_sorted(&keep);
    kept.iter()
        .enumerate()
        .for_each(|(i, b)| b.write_at(0, &vec![keep_fill_base + i as u8; PAGE_SIZE]));
    drop(discarded);
    let r1 = stranger.allocate_dma_buffer(PAGE_SIZE).unwrap();
    let r2 = stranger.allocate_dma_buffer(PAGE_SIZE).unwrap();
    for b in [&r1, &r2] {
        assert_bytes(b, &vec![0; PAGE_SIZE]);
    }
    (keep, kept)
}

// Test: Restore both pools and reattach their allocations in sequence.
// Expected: Each pool blocks validation until attached, reattaching returns
//   original PFNs once, and free capacity stays usable.
#[test]
fn both_pools_require_their_own_pending_allocations_to_be_attached() {
    let mut mgr = manager(Pools::Both);
    mgr.restore(snapshot(Pools::Both)).unwrap();
    let e1 = mgr.validate_restore().unwrap_err().to_string();
    assert!(e1.contains("shared pool"));
    let shared = pool_client(&mgr, SHARED_DEVICE, AllocationVisibility::Shared);
    let s_att = shared.attach_pending_buffers().unwrap();
    assert_eq!(s_att[0].pfns(), &SHARED_PFNS[..HALF_POOL_PAGES]);
    assert!(shared.attach_pending_buffers().unwrap().is_empty());
    let e2 = mgr.validate_restore().unwrap_err().to_string();
    assert!(e2.contains("private pool"));
    let private = pool_client(&mgr, PRIVATE_DEVICE, AllocationVisibility::Private);
    let p_att = private.attach_pending_buffers().unwrap();
    assert_eq!(p_att[0].pfns(), &PRIVATE_PFNS[..HALF_POOL_PAGES]);
    assert!(private.attach_pending_buffers().unwrap().is_empty());
    mgr.validate_restore().unwrap();
    let s_free = shared
        .allocate_dma_buffer(HALF_POOL_PAGES * PAGE_SIZE)
        .unwrap();
    let p_free = private
        .allocate_dma_buffer(HALF_POOL_PAGES * PAGE_SIZE)
        .unwrap();
    assert_eq!(
        (s_free.pfns(), p_free.pfns()),
        (
            &SHARED_PFNS[HALF_POOL_PAGES..],
            &PRIVATE_PFNS[HALF_POOL_PAGES..]
        )
    );
}

// Test: Restore snapshots containing shared or private pool state into a
//   manager lacking those pools.
// Expected: Restore returns RestoreError::InvalidSavedState naming the
//   missing pool.
#[test]
fn restore_rejects_snapshots_for_absent_pools() {
    let mut absent = manager(Pools::None);
    let err = absent.restore(snapshot(Pools::SharedOnly)).unwrap_err();
    assert!(
        matches!(err, RestoreError::InvalidSavedState(c) if c.to_string().contains("no shared pool"))
    );
    let err = absent.restore(snapshot(Pools::PrivateOnly)).unwrap_err();
    assert!(
        matches!(err, RestoreError::InvalidSavedState(c) if c.to_string().contains("no private pool"))
    );
}

// Test: Restore a snapshot into a pool that already has an active allocator.
// Expected: Restore fails with RestoreError::ChildError preserving the
//   non-empty pool cause and existing capacity.
#[test]
fn restore_into_occupied_pool_returns_child_error_and_preserves_capacity() {
    for (pools, vis, expected, pfns) in OCCUPIED_CASES {
        let mut occupied = manager(pools);
        let client = pool_client(&occupied, "existing", vis);
        let err = occupied.restore(snapshot(pools)).unwrap_err();
        assert!(is_occupied_pool_error(err, expected));
        let block = client.allocate_dma_buffer(POOL_PAGES * PAGE_SIZE).unwrap();
        assert_eq!(block.pfns(), pfns);
    }
}

// Test: Restore an empty snapshot into every combination of newly available
//   pools.
// Expected: Adding pools succeeds without pending allocations and exposes
//   full capacity.
#[test]
fn absent_snapshot_pools_can_be_added_without_pending_allocations() {
    for pools in ALL_POOL_CONFIGS {
        let mut mgr = manager(pools);
        mgr.restore(snapshot(Pools::None)).unwrap();
        mgr.validate_restore().unwrap();
        for (vis, pfns) in POOL_SPECS {
            let on = match vis {
                AllocationVisibility::Shared => pools.has_shared(),
                AllocationVisibility::Private => pools.has_private(),
            };
            if on {
                let c = pool_client(&mgr, "new", vis);
                assert!(c.attach_pending_buffers().unwrap().is_empty());
                assert_eq!(c.allocate_dma_buffer(POOL_BYTES).unwrap().pfns(), pfns);
            }
        }
    }
}

// Test: Restore two devices per pool from encoded state, discard one device's
//   buffers, and reallocate freed pages.
// Expected: Strangers cannot steal pending pages; discarded pages reuse
//   zeroed while surviving peer bytes stay intact.
#[test]
fn restored_buffers_preserve_peer_ownership_when_discarded_pages_are_reused() {
    let mut restored = manager(Pools::Both);
    let encoded = two_device_encoded_snapshot([DISCARD_DEVICE, KEEP_DEVICE], HALF_POOL_PAGES);
    let decoded = mesh::payload::decode(&encoded).unwrap();
    restored.restore(decoded).unwrap();
    let kept_shared = verify_discard_and_reuse(
        &restored,
        AllocationVisibility::Shared,
        SHARED_PFNS[0],
        DISCARD_FILL_BYTE,
        KEEP_FILL_BASE,
    );
    let kept_private = verify_discard_and_reuse(
        &restored,
        AllocationVisibility::Private,
        PRIVATE_PFNS[0],
        DISCARD_FILL_BYTE,
        KEEP_FILL_BASE,
    );
    restored.validate_restore().unwrap();
    for (_, kept) in [kept_shared, kept_private] {
        for (i, b) in kept.iter().enumerate() {
            assert_bytes(b, &vec![KEEP_FILL_BASE + i as u8; PAGE_SIZE]);
        }
    }
}
