// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for `FormatOnAttachSqliteDiskLayer` geometry inference, explicit
//! length overrides, persistence across reopen, and invalid geometry rejection.

use super::cache_fill;
use super::disk_from_layer;
use super::metadata;
use crate::FormatOnAttachSqliteDiskLayer;
use crate::FormatParams;
use crate::IncompleteFormatParams;
use crate::SqliteDiskLayer;
use disk_layered::DiskLayer;
use disk_layered::DiskLayerMetadata;
use disk_layered::LayerAttach;
use disk_layered::LayerIo;
use guestmem::GuestMemory;
use pal_async::async_test;
use scsi_buffers::OwnedRequestBuffers;
use std::path::Path;

async fn check_format_case(
    dir: &Path,
    index: usize,
    lower: Option<DiskLayerMetadata>,
    len: Option<u64>,
    read_only: bool,
    expected_size: u32,
    expected_count: u64,
) {
    let path = dir.join(format!("format-{index}.dbhd"));
    let params = IncompleteFormatParams {
        logically_read_only: read_only,
        len,
    };
    let layer = FormatOnAttachSqliteDiskLayer::new(path.clone(), false, params)
        .attach(lower)
        .await
        .unwrap();
    assert_eq!(
        (
            layer.sector_size(),
            layer.sector_count(),
            layer.is_logically_read_only()
        ),
        (expected_size, expected_count, read_only)
    );
    let expected: Vec<u8> = (0..expected_count)
        .flat_map(|s| (0..expected_size).map(move |o| (s * 37 + u64::from(o)) as u8))
        .collect();
    cache_fill(&layer, 0, &expected).await.unwrap();
    layer.sync_cache().await.unwrap();
    drop(layer);
    let reopened = SqliteDiskLayer::new(&path, true, None).unwrap();
    assert_eq!(
        (
            reopened.sector_size(),
            reopened.sector_count(),
            reopened.is_logically_read_only()
        ),
        (expected_size, expected_count, read_only)
    );
    let disk = disk_from_layer(DiskLayer::new(reopened), true).await;
    let memory = GuestMemory::allocate(expected.len());
    memory.write_at(0, &vec![0xcc; expected.len()]).unwrap();
    let req = OwnedRequestBuffers::linear(0, expected.len(), true);
    disk.read_vectored(&req.buffer(&memory), 0).await.unwrap();
    let mut actual = vec![0; expected.len()];
    memory.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, expected);
}

// Test: Format on attachment with explicit, inferred, and overridden geometry.
// Expected: Geometry, read-only policy, and full-disk bytes persist on reopen.
#[async_test]
async fn format_on_attach_infers_and_overrides_geometry_with_persistent_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let mut meta_4k = metadata();
    meta_4k.sector_size = 4096;
    for (index, lower, len, read_only, expected_size, expected_count) in [
        (0, None, Some(4096), false, 512, 8),
        (1, Some(metadata()), None, true, 512, 8),
        (2, Some(meta_4k), Some(8192), false, 4096, 2),
    ] {
        check_format_case(
            dir.path(),
            index,
            lower,
            len,
            read_only,
            expected_size,
            expected_count,
        )
        .await;
    }
}

// Test: Format with no lower layer and no length, or a non-multiple length.
// Expected: Both return explicit format errors without creating a file.
#[async_test]
async fn invalid_format_geometry_is_rejected_without_creating_files() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.dbhd");
    let params = IncompleteFormatParams {
        logically_read_only: false,
        len: None,
    };
    let error = FormatOnAttachSqliteDiskLayer::new(missing.clone(), false, params)
        .attach(None)
        .await
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "no base layer to infer sector_count from"
    );
    assert!(!missing.exists());
    let fmt = FormatParams {
        logically_read_only: false,
        len: 513,
        sector_size: 512,
    };
    let error = SqliteDiskLayer::new(&dir.path().join("bad-length.dbhd"), false, Some(fmt))
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "failed to format: len=513 must be multiple of sector_size=512"
    );
}
