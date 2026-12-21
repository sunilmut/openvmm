// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for `AutoCacheSqliteDiskLayer` creation, no-overwrite fills,
//! read-only reopen, and invalid cache configuration rejection.

use super::cache_fill;
use super::metadata;
use super::read_layers;
use crate::auto_cache::AutoCacheSqliteDiskLayer;
use disk_backend::DiskError;
use disk_backend::UnmapBehavior;
use disk_layered::DiskLayerMetadata;
use disk_layered::LayerAttach;
use disk_layered::LayerIo;
use pal_async::async_test;
use std::path::Path;

async fn check_auto_cache_lifecycle(dir: &Path, key: Option<String>) {
    let expected_key = key.clone().unwrap_or_else(|| "12".repeat(16));
    let cache = AutoCacheSqliteDiskLayer::new(dir.into(), key.clone(), false)
        .attach(Some(metadata()))
        .await
        .unwrap();
    assert_eq!(cache.layer_type(), "sqlite");
    assert_eq!(
        (
            cache.sector_count(),
            cache.sector_size(),
            cache.physical_sector_size()
        ),
        (8, 512, 512)
    );
    assert!(cache.is_logically_read_only() && !cache.is_fua_respected());
    assert_eq!(cache.disk_id(), None);
    assert_eq!(cache.unmap_behavior(), UnmapBehavior::Zeroes);
    assert_eq!(cache.optimal_unmap_sectors(), 1);
    cache_fill(&cache, 1, &vec![0xa1; 512]).await.unwrap();
    cache_fill(&cache, 2, &vec![0; 512]).await.unwrap();
    cache_fill(&cache, 1, &vec![0xb2; 2 * 512]).await.unwrap();
    cache.sync_cache().await.unwrap();
    drop(cache);
    let path = dir.join(expected_key).join("cache.dbhd");
    let mut expected = vec![0xa1; 512];
    expected.extend(vec![0; 512]);
    assert_eq!(read_layers(&[&path], 1, 2).await, expected);
    let reopened = AutoCacheSqliteDiskLayer::new(dir.into(), key, true)
        .attach(Some(metadata()))
        .await
        .unwrap();
    assert!(matches!(
        cache_fill(&reopened, 3, &vec![0xcc; 512]).await,
        Err(DiskError::Io(_))
    ));
    assert_eq!(read_layers(&[&path], 1, 2).await, expected);
}

async fn attach_err(
    dir: &Path,
    key: Option<String>,
    read_only: bool,
    meta: Option<DiskLayerMetadata>,
) -> String {
    AutoCacheSqliteDiskLayer::new(dir.into(), key, read_only)
        .attach(meta)
        .await
        .err()
        .unwrap()
        .to_string()
}

// Test: Create identity-keyed and explicit-key caches, fill data and zero
// sectors without overwriting existing entries, and reopen read-only.
// Expected: Geometry and first-written bytes persist; read-only rejects writes.
#[async_test]
async fn automatic_cache_creation_reopen_and_no_overwrite_preserve_first_data() {
    let dir = tempfile::tempdir().unwrap();
    for key in [None, Some("explicit-key".to_owned())] {
        check_auto_cache_lifecycle(dir.path(), key).await;
    }
}

// Test: Attach caches without metadata, without disk ID, with an empty key, or
// in missing read-only storage.
// Expected: Each invalid input returns a specific error and creates no files.
#[async_test]
async fn invalid_cache_inputs_are_rejected_without_creating_files() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        attach_err(dir.path(), Some("key".into()), false, None).await,
        "no layer to cache"
    );
    let mut no_id = metadata();
    no_id.disk_id = None;
    assert_eq!(
        attach_err(dir.path(), None, false, Some(no_id)).await,
        "cannot cache without a disk ID to use as a key"
    );
    assert_eq!(
        attach_err(dir.path(), Some(String::new()), false, Some(metadata())).await,
        "empty cache key"
    );
    assert_eq!(
        attach_err(dir.path(), Some("missing".into()), true, Some(metadata())).await,
        "cache file does not exist and cannot be created in read-only mode"
    );
    assert!(!dir.path().join("missing").exists());
}

// Test: Attach an existing cache with metadata having a different sector count.
// Expected: Attachment returns a size mismatch error without destroying data.
#[async_test]
async fn mismatched_cache_size_is_rejected_without_destroying_existing_data() {
    let dir = tempfile::tempdir().unwrap();
    let cache = AutoCacheSqliteDiskLayer::new(dir.path().into(), Some("existing".into()), false)
        .attach(Some(metadata()))
        .await
        .unwrap();
    cache_fill(&cache, 0, &vec![0x81; 512]).await.unwrap();
    drop(cache);
    let mut changed = metadata();
    changed.sector_count = 16;
    assert_eq!(
        attach_err(dir.path(), Some("existing".into()), false, Some(changed)).await,
        "cache layer has different sector count: 8 vs 16"
    );
    let cache_file = dir.path().join("existing/cache.dbhd");
    assert_eq!(read_layers(&[&cache_file], 0, 1).await, vec![0x81; 512]);
}
