// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for `SqliteDiskLayerResolver` covering lazy format resolution,
//! read-only reopen enforcement, missing-file errors, and auto-cache lookups.

use super::disk_from_layer;
use super::format;
use super::read_layers;
use super::write;
use crate::SqliteDiskLayer;
use crate::resolver::SqliteDiskLayerResolver;
use disk_backend::Disk;
use disk_backend::DiskError;
use disk_backend_resources::layer::SqliteAutoCacheDiskLayerHandle;
use disk_backend_resources::layer::SqliteDiskLayerFormatParams;
use disk_backend_resources::layer::SqliteDiskLayerHandle;
use disk_layered::DiskLayer;
use disk_layered::LayerConfiguration;
use disk_layered::LayeredDisk;
use disk_layered::resolve::ResolveDiskLayerParameters;
use guestmem::GuestMemory;
use pal_async::DefaultDriver;
use pal_async::async_test;
use scsi_buffers::OwnedRequestBuffers;
use std::path::Path;
use vm_resource::ResolveResource;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;

async fn read_disk(disk: &Disk) -> Vec<u8> {
    let memory = GuestMemory::allocate(512);
    let req = OwnedRequestBuffers::linear(0, 512, true);
    disk.read_vectored(&req.buffer(&memory), 0).await.unwrap();
    let mut bytes = vec![0; 512];
    memory.read_at(0, &mut bytes).unwrap();
    bytes
}

async fn write_sector_0(disk: &Disk, byte: u8) -> Result<(), DiskError> {
    let memory = GuestMemory::allocate(512);
    memory.write_at(0, &vec![byte; 512]).unwrap();
    let req = OwnedRequestBuffers::linear(0, 512, false);
    disk.write_vectored(&req.buffer(&memory), 0, false).await
}

fn resolve_dbhd(
    path: &Path,
    format_dbhd: Option<SqliteDiskLayerFormatParams>,
    read_only: bool,
    driver_source: &VmTaskDriverSource,
) -> anyhow::Result<DiskLayer> {
    let handle = SqliteDiskLayerHandle {
        dbhd_path: path.to_str().unwrap().into(),
        format_dbhd,
    };
    let input = ResolveDiskLayerParameters {
        read_only,
        driver_source,
    };
    Ok(SqliteDiskLayerResolver.resolve(handle, input)?.0)
}

// Test: Resolve a lazy-format layer, write and sync it, then reopen read-only.
// Expected: Creation is lazy until attachment, persisted bytes survive reopen,
// and writes on the read-only disk fail with DiskError::ReadOnly.
#[async_test]
async fn resolver_lazy_format_existing_file_and_read_only_io_round_trip(driver: DefaultDriver) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("resolved.dbhd");
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let fmt = Some(SqliteDiskLayerFormatParams {
        logically_read_only: false,
        len: Some(4096),
    });
    let resolved = resolve_dbhd(&path, fmt, false, &source).unwrap();
    assert!(!path.exists());
    let disk = disk_from_layer(resolved, false).await;
    write_sector_0(&disk, 0x81).await.unwrap();
    disk.sync_cache().await.unwrap();
    drop(disk);

    let reopened = resolve_dbhd(&path, None, true, &source).unwrap();
    let disk = disk_from_layer(reopened, true).await;
    assert_eq!(read_disk(&disk).await, vec![0x81; 512]);
    assert!(matches!(
        write_sector_0(&disk, 0xfe).await,
        Err(DiskError::ReadOnly)
    ));
    assert_eq!(read_disk(&disk).await, vec![0x81; 512]);
}

// Test: Resolve a missing SQLite disk file without format parameters.
// Expected: Resolution fails without creating the missing file on disk.
#[async_test]
async fn resolver_rejects_missing_file_without_creating_it(driver: DefaultDriver) {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.dbhd");
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let err = resolve_dbhd(&missing, None, false, &source)
        .err()
        .expect("missing file must fail to resolve");
    assert!(
        err.to_string().contains("unable to open database file"),
        "{err}"
    );
    assert!(!missing.exists());
}

fn resolve_auto_cache(
    cache_path: &Path,
    cache_key: Option<String>,
    driver_source: &VmTaskDriverSource,
) -> DiskLayer {
    let handle = SqliteAutoCacheDiskLayerHandle {
        cache_path: cache_path.to_str().unwrap().into(),
        cache_key,
    };
    let input = ResolveDiskLayerParameters {
        read_only: false,
        driver_source,
    };
    SqliteDiskLayerResolver.resolve(handle, input).unwrap().0
}

// Test: Resolve an auto-cache over a lower SQLite disk, populate via read,
// mutate the lower layer, and read again.
// Expected: Cached bytes stay authoritative while lower reads see updates.
#[async_test]
async fn resolver_auto_cache_populates_and_reuses_cached_bytes(driver: DefaultDriver) {
    let dir = tempfile::tempdir().unwrap();
    let lower_path = dir.path().join("lower.dbhd");
    let lower = format(&lower_path, false);
    write(&lower, 0, &vec![0x33; 512]).await;
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let cache = resolve_auto_cache(
        &dir.path().join("cache-root"),
        Some("explicit".into()),
        &source,
    );
    let lower_layer = DiskLayer::new(SqliteDiskLayer::new(&lower_path, true, None).unwrap());
    let layers = vec![
        LayerConfiguration {
            layer: cache,
            write_through: false,
            read_cache: true,
        },
        LayerConfiguration {
            layer: lower_layer,
            write_through: false,
            read_cache: false,
        },
    ];
    let disk = Disk::new(LayeredDisk::new(true, layers).await.unwrap()).unwrap();
    assert_eq!(read_disk(&disk).await, vec![0x33; 512]);
    write(&lower, 0, &vec![0x44; 512]).await;
    assert_eq!(read_disk(&disk).await, vec![0x33; 512]);
    assert_eq!(read_layers(&[&lower_path], 0, 1).await, vec![0x44; 512]);
}
