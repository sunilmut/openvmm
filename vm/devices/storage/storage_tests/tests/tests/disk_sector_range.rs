// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Sector-range validation tests that span more than one crate.
//!
//! Each backend runs the shared conformance suite from its own crate; see
//! `storage_tests::sector_range`. The cases here are the ones that cannot,
//! because constructing the disk needs crates the backend does not itself
//! depend on, or because the backend is one the suite depends on.

use disk_backend::Disk;
use disk_layered::DiskLayer;
use disk_layered::LayerConfiguration;
use disk_layered::LayerIo;
use disk_layered::LayeredDisk;
use disklayer_ram::RamDiskLayer;
use guestmem::GuestMemory;
#[cfg(any(windows, target_os = "linux"))]
use pal_async::DefaultDriver;
use pal_async::async_test;
use scsi_buffers::OwnedRequestBuffers;
use storage_tests::sector_range::test_disk_sector_range_conformance;
use storage_tests::sector_range::test_layer_sector_range;
use test_with_tracing::test;

/// Only the NVMe test needs this, and it is not built everywhere.
#[cfg(any(windows, target_os = "linux"))]
const SECTOR_SIZE: u64 = 512;
const DISK_SIZE: u64 = 1024 * 1024;

fn ram_layer_config(read_cache: bool) -> LayerConfiguration {
    LayerConfiguration {
        layer: DiskLayer::new(RamDiskLayer::new(DISK_SIZE).unwrap()),
        write_through: false,
        read_cache,
    }
}

/// `disk_layered` cannot run the suite from its own crate: `storage_tests`
/// depends on it, so dev-depending back on `storage_tests` would put a second
/// copy of `disk_layered` in the graph and its `LayerIo` impls would not match
/// the instance under test.
async fn layered_disk(read_cache: bool) -> Disk {
    Disk::new(
        LayeredDisk::new(
            false,
            vec![ram_layer_config(read_cache), ram_layer_config(false)],
        )
        .await
        .unwrap(),
    )
    .unwrap()
}

/// Two layers, so the paths that consult the layer below are exercised.
#[async_test]
async fn layered_multi_sector_range_conformance() {
    test_disk_sector_range_conformance(&layered_disk(false).await).await;
}

/// A read-only disk refuses writes and unmaps, but an out-of-range request
/// must still fail with `IllegalBlock`.
#[async_test]
async fn layered_read_only_sector_range_conformance() {
    let disk = Disk::new(
        LayeredDisk::new(true, vec![ram_layer_config(false)])
            .await
            .unwrap(),
    )
    .unwrap();
    test_disk_sector_range_conformance(&disk).await;
}

/// A read cache is the only configuration that reaches
/// `LayerIo::write_no_overwrite`.
#[async_test]
async fn layered_read_cache_sector_range_conformance() {
    test_disk_sector_range_conformance(&layered_disk(true).await).await;
}

/// `disk_nvme` needs an emulated controller and PCI device to construct, which
/// live in crates it does not depend on, so this composition only exists here.
///
/// It is also the case where the range check is legitimately delegated to the
/// device that owns the storage, so it checks that the controller's
/// `LBA_OUT_OF_RANGE` survives the trip back as `DiskError::IllegalBlock`.
#[cfg(any(windows, target_os = "linux"))]
#[async_test]
async fn nvme_sector_range_conformance(driver: DefaultDriver) {
    let mut nvme = crate::emulated_nvme::EmulatedNvme::new(
        driver,
        SECTOR_SIZE as u32,
        DISK_SIZE / SECTOR_SIZE,
        false,
        "storage_tests_sector_range_nvme",
    )
    .await;
    let disk = nvme.disk().await;
    test_disk_sector_range_conformance(&disk).await;
}

const DIRECT_LAYER_SECTOR_SIZES: [u32; 2] = [512, 4096];
const DIRECT_LAYER_SECTOR_COUNT: u64 = 16;
const SEEDED_SECTORS: [u64; 2] = [0, 14];
const SEED_PATTERN: u8 = 0x6d;

async fn seed_layer_sectors(
    layer: &RamDiskLayer,
    sector_size: u32,
    sectors: &[u64],
    pattern: &[u8],
) {
    let memory = GuestMemory::allocate(sector_size as usize);
    let range = OwnedRequestBuffers::linear(0, sector_size as usize, true);
    let buffers = range.buffer(&memory);
    memory.write_at(0, pattern).unwrap();
    for &sector in sectors {
        layer.write(&buffers, sector, false).await.unwrap();
    }
}

async fn verify_layer_sectors(
    layer: RamDiskLayer,
    sector_size: u32,
    sectors: &[u64],
    expected: &[u8],
) {
    let disk = Disk::new(
        LayeredDisk::new(
            false,
            vec![LayerConfiguration {
                layer: DiskLayer::new(layer),
                write_through: false,
                read_cache: false,
            }],
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let memory = GuestMemory::allocate(sector_size as usize);
    let range = OwnedRequestBuffers::linear(0, sector_size as usize, true);
    let buffers = range.buffer(&memory);
    let zero_buf = vec![0; sector_size as usize];
    let mut actual = vec![0; sector_size as usize];
    for &sector in sectors {
        memory.write_at(0, &zero_buf).unwrap();
        disk.read_vectored(&buffers, sector).await.unwrap();
        memory.read_at(0, &mut actual).unwrap();
        assert_eq!(actual, expected, "sector {sector}, size {sector_size}");
    }
}

// Test: Run the direct layer suite with 512-byte and 4K sectors and seeded
//       data.
// Expected: Normal writes, no-overwrite writes, and both unmap formats
//           reject out-of-range requests without corrupting valid sectors.
#[async_test]
async fn direct_layer_suite_preserves_existing_data() {
    for sector_size in DIRECT_LAYER_SECTOR_SIZES {
        let size = u64::from(sector_size) * DIRECT_LAYER_SECTOR_COUNT;
        let layer = RamDiskLayer::new_with_sector_size(size, sector_size).unwrap();
        let expected = vec![SEED_PATTERN; sector_size as usize];
        seed_layer_sectors(&layer, sector_size, &SEEDED_SECTORS, &expected).await;
        test_layer_sector_range(&layer).await;
        verify_layer_sectors(layer, sector_size, &SEEDED_SECTORS, &expected).await;
    }
}
