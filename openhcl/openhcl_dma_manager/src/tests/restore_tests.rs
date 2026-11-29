// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveRestore;

fn snapshot(shared: bool, private: bool) -> save_restore::OpenhclDmaManagerState {
    let mut manager = manager(shared, private);
    let mut buffers = Vec::new();
    for (enabled, visibility, name) in [
        (shared, AllocationVisibility::Shared, "shared"),
        (private, AllocationVisibility::Private, "private"),
    ] {
        if enabled {
            let client = manager
                .new_client(parameters(name, visibility, true, false))
                .unwrap();
            buffers.push(client.allocate_dma_buffer(2 * PAGE_SIZE).unwrap());
        }
    }
    manager.save().unwrap()
}

// Test: Restore both pools and reattach their allocations in sequence.
// Expected: Original PFNs are reserved; each pool independently blocks validation
//       until attached, repeated attachment is empty, and free capacity is usable.
#[test]
fn both_pools_require_their_own_pending_allocations_to_be_attached() {
    let mut manager = manager(true, true);
    manager.restore(snapshot(true, true)).unwrap();
    assert!(
        manager
            .validate_restore()
            .unwrap_err()
            .to_string()
            .contains("shared pool")
    );
    let shared = manager
        .new_client(parameters(
            "shared",
            AllocationVisibility::Shared,
            true,
            false,
        ))
        .unwrap();
    let attached_shared = shared.attach_pending_buffers().unwrap();
    assert_eq!(attached_shared.len(), 1);
    assert_eq!(attached_shared[0].pfns(), &[2, 3]);
    assert!(shared.attach_pending_buffers().unwrap().is_empty());
    assert!(
        manager
            .validate_restore()
            .unwrap_err()
            .to_string()
            .contains("private pool")
    );
    let private = manager
        .new_client(parameters(
            "private",
            AllocationVisibility::Private,
            true,
            false,
        ))
        .unwrap();
    let attached_private = private.attach_pending_buffers().unwrap();
    assert_eq!(attached_private.len(), 1);
    assert_eq!(attached_private[0].pfns(), &[20, 21]);
    assert!(private.attach_pending_buffers().unwrap().is_empty());
    manager.validate_restore().unwrap();
    assert_eq!(
        shared.allocate_dma_buffer(2 * PAGE_SIZE).unwrap().pfns(),
        &[4, 5]
    );
    assert_eq!(
        private.allocate_dma_buffer(2 * PAGE_SIZE).unwrap().pfns(),
        &[22, 23]
    );
}

// Test: Restore snapshots requiring absent pools and restore into a pool with
//       an existing allocator.
// Expected: Missing pools produce typed invalid-state errors, occupied pools
//       retain child error context, and rejected restores consume no capacity.
#[test]
fn invalid_pool_configuration_and_occupied_pool_restore_have_typed_context() {
    let mut absent = manager(false, false);
    let error = absent.restore(snapshot(true, false)).unwrap_err();
    assert!(
        matches!(error, RestoreError::InvalidSavedState(cause) if cause.to_string().contains("saved state for shared pool but no shared pool"))
    );
    let error = absent.restore(snapshot(false, true)).unwrap_err();
    assert!(
        matches!(error, RestoreError::InvalidSavedState(cause) if cause.to_string().contains("saved state for private pool but no private pool"))
    );
    for shared in [true, false] {
        let mut occupied = manager(shared, !shared);
        let visibility = if shared {
            AllocationVisibility::Shared
        } else {
            AllocationVisibility::Private
        };
        let client = occupied
            .new_client(parameters("existing", visibility, true, false))
            .unwrap();
        let error = occupied.restore(snapshot(shared, !shared)).unwrap_err();
        let expected = if shared {
            "shared pool restore failed"
        } else {
            "private pool restore failed"
        };
        assert!(matches!(&error, RestoreError::ChildError(name, _) if name == expected));
        assert!(
            matches!(error, RestoreError::ChildError(_, cause) if matches!(cause.as_ref(), RestoreError::InvalidSavedState(source) if source.to_string().contains("pool must be empty to restore")))
        );
        let block = client.allocate_dma_buffer(4 * PAGE_SIZE).unwrap();
        assert_eq!(
            block.pfns(),
            if shared {
                &[2, 3, 4, 5]
            } else {
                &[20, 21, 22, 23]
            }
        );
    }
}

// Test: Restore an empty snapshot into every combination of newly available
//       pools, including no pools.
// Expected: Adding pools is permitted; validation succeeds and each new pool
//       exposes its full original capacity without pending allocations.
#[test]
fn absent_snapshot_pools_can_be_added_without_pending_allocations() {
    for shared in [false, true] {
        for private in [false, true] {
            let mut manager = manager(shared, private);
            manager.restore(snapshot(false, false)).unwrap();
            manager.validate_restore().unwrap();
            for (enabled, visibility, expected) in [
                (shared, AllocationVisibility::Shared, &[2, 3, 4, 5]),
                (private, AllocationVisibility::Private, &[20, 21, 22, 23]),
            ] {
                if enabled {
                    let client = manager
                        .new_client(parameters("new-device", visibility, true, false))
                        .unwrap();
                    assert!(client.attach_pending_buffers().unwrap().is_empty());
                    assert_eq!(
                        client.allocate_dma_buffer(4 * PAGE_SIZE).unwrap().pfns(),
                        expected
                    );
                }
            }
        }
    }
}

// Test: Serialize and restore two devices with multiple allocations in both
//       pools, then discard one device's restored buffers as consumers do.
// Expected: Attachment returns only that device's original PFNs, validation
//       cannot leak pending peers, and cleanup preserves all live peer bytes
//       while making discarded pages available as fully zeroed allocations.
#[test]
fn restored_buffers_keep_device_ownership_when_peer_buffers_are_discarded() {
    let state = {
        let mut source = manager(true, true);
        let mut buffers = Vec::new();
        let mut clients = Vec::new();
        for visibility in [AllocationVisibility::Shared, AllocationVisibility::Private] {
            for name in ["discard", "keep"] {
                let client = source
                    .new_client(parameters(name, visibility, true, false))
                    .unwrap();
                for _ in 0..2 {
                    buffers.push(client.allocate_dma_buffer(PAGE_SIZE).unwrap());
                }
                clients.push(client);
            }
        }
        mesh::payload::encode(source.save().unwrap())
    };
    let mut restored = manager(true, true);
    restored
        .restore(mesh::payload::decode(&state).unwrap())
        .unwrap();
    let mut retained = Vec::new();
    for (visibility, base) in [
        (AllocationVisibility::Shared, 2),
        (AllocationVisibility::Private, 20),
    ] {
        let stranger = restored
            .new_client(parameters("stranger", visibility, true, false))
            .unwrap();
        assert!(stranger.attach_pending_buffers().unwrap().is_empty());
        assert!(stranger.allocate_dma_buffer(PAGE_SIZE).is_err());
        assert!(restored.validate_restore().is_err());
        let discard = restored
            .new_client(parameters("discard", visibility, true, false))
            .unwrap();
        let mut discarded = discard.attach_pending_buffers().unwrap();
        discarded.sort_by_key(|block| block.pfns()[0]);
        assert_eq!(discarded.len(), 2);
        for (index, block) in discarded.iter().enumerate() {
            assert_eq!(block.pfns(), &[base + index as u64]);
            block.write_at(0, &vec![0x81; PAGE_SIZE]);
        }
        assert!(discard.attach_pending_buffers().unwrap().is_empty());
        assert!(restored.validate_restore().is_err());
        let keep = restored
            .new_client(parameters("keep", visibility, true, false))
            .unwrap();
        let mut kept = keep.attach_pending_buffers().unwrap();
        kept.sort_by_key(|block| block.pfns()[0]);
        assert_eq!(kept.len(), 2);
        for (index, block) in kept.iter().enumerate() {
            assert_eq!(block.pfns(), &[base + 2 + index as u64]);
            block.write_at(0, &vec![0x42 + index as u8; PAGE_SIZE]);
        }
        drop(discarded);
        let mut reused = [
            stranger.allocate_dma_buffer(PAGE_SIZE).unwrap(),
            stranger.allocate_dma_buffer(PAGE_SIZE).unwrap(),
        ];
        reused.sort_by_key(|block| block.pfns()[0]);
        for (index, block) in reused.iter().enumerate() {
            assert_eq!(block.pfns(), &[base + index as u64]);
            assert_bytes(block, &vec![0; PAGE_SIZE]);
        }
        assert!(keep.attach_pending_buffers().unwrap().is_empty());
        retained.push((keep, kept));
    }
    restored.validate_restore().unwrap();
    for (_, kept) in &retained {
        for (index, block) in kept.iter().enumerate() {
            assert_bytes(block, &vec![0x42 + index as u8; PAGE_SIZE]);
        }
    }
}
