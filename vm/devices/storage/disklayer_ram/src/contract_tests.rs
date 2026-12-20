// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use disk_backend::DiskError;
use disk_backend::DiskIo;
use disk_backend_resources::layer::RamDiskLayerHandle;
use disk_layered::WriteNoOverwrite;
use disk_layered::resolve::ResolveDiskLayerParameters;
use guestmem::GuestMemory;
use pal_async::DefaultDriver;
use pal_async::async_test;
use scsi_buffers::OwnedRequestBuffers;
use test_with_tracing::test;
use vm_resource::ResolveResource;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;

const SECTOR_512: usize = DEFAULT_SECTOR_SIZE as usize;
const SECTOR_4K: usize = 4096;
const INVALID_SECTOR_SIZE: u32 = 768;
const STANDALONE_DISK_LEN: usize = 2 * SECTOR_512;
const OVERLAY_DISK_LEN: usize = 4 * SECTOR_4K;
const NO_OVERWRITE_DISK_LEN: usize = 3 * SECTOR_512;
const RESIZE_INITIAL_SECTORS: u64 = 4;
const RESIZE_TARGET_SECTORS: u64 = 2;

const LOWER_FILL: u8 = 0x31;
const UPPER_FILL: u8 = 0x72;
const SCRATCH_FILL: u8 = 0xa5;

fn layer_config(layer: DiskLayer) -> LayerConfiguration {
    LayerConfiguration {
        layer,
        write_through: false,
        read_cache: false,
    }
}

async fn open_layered_disk(layers: Vec<DiskLayer>) -> LayeredDisk {
    LayeredDisk::new(false, layers.into_iter().map(layer_config).collect())
        .await
        .unwrap()
}

async fn write_layer_bytes(layer: &RamDiskLayer, sector: u64, data: &[u8]) {
    let mem = GuestMemory::allocate(data.len());
    mem.write_at(0, data).unwrap();
    let bufs = OwnedRequestBuffers::linear(0, data.len(), false);
    layer
        .write(&bufs.buffer(&mem), sector, false)
        .await
        .unwrap();
}

async fn write_disk_bytes(disk: &LayeredDisk, sector: u64, data: &[u8]) {
    let mem = GuestMemory::allocate(data.len());
    mem.write_at(0, data).unwrap();
    let bufs = OwnedRequestBuffers::linear(0, data.len(), false);
    disk.write_vectored(&bufs.buffer(&mem), sector, false)
        .await
        .unwrap();
}

async fn read_disk_bytes(disk: &LayeredDisk, sector: u64, len: usize, fill: u8) -> Vec<u8> {
    let mem = GuestMemory::allocate(len);
    mem.write_at(0, &vec![fill; len]).unwrap();
    let bufs = OwnedRequestBuffers::linear(0, len, true);
    disk.read_vectored(&bufs.buffer(&mem), sector)
        .await
        .unwrap();
    let mut bytes = vec![0; len];
    mem.read_at(0, &mut bytes).unwrap();
    bytes
}

// Test: Attach a configured lazy RAM layer with no lower layer.
// Expected: Missing capacity and invalid geometry are rejected; an explicit
//           capacity uses the default sector size and reads as zeroed storage.
#[async_test]
async fn standalone_lazy_geometry_and_zero_initialization() {
    assert!(matches!(
        LazyRamDiskLayer::new().attach(None).await,
        Err(Error::EmptyDisk)
    ));
    assert!(matches!(
        LazyRamDiskLayer::new().with_len(0).attach(None).await,
        Err(Error::EmptyDisk)
    ));
    let invalid = LazyRamDiskLayer::new()
        .with_len(SECTOR_4K as u64)
        .with_sector_size(INVALID_SECTOR_SIZE)
        .attach(None)
        .await;
    assert!(matches!(
        invalid,
        Err(Error::InvalidSectorSize(INVALID_SECTOR_SIZE))
    ));
    let layer = LazyRamDiskLayer::new()
        .with_len(STANDALONE_DISK_LEN as u64)
        .attach(None)
        .await
        .unwrap();
    let disk = open_layered_disk(vec![DiskLayer::new(layer)]).await;
    assert_eq!(disk.sector_size(), DEFAULT_SECTOR_SIZE);
    let bytes = read_disk_bytes(&disk, 0, STANDALONE_DISK_LEN, SCRATCH_FILL).await;
    assert_eq!(bytes, vec![0; STANDALONE_DISK_LEN]);
}

fn resolve_ram_layer(source: &VmTaskDriverSource, handle: RamDiskLayerHandle) -> DiskLayer {
    let params = ResolveDiskLayerParameters {
        read_only: false,
        driver_source: source,
    };
    resolver::RamDiskLayerResolver
        .resolve(handle, params)
        .unwrap()
        .0
}

// Test: Resolve RAM overlays with inherited or explicit 4K geometry.
// Expected: Both modes keep lower bytes outside an upper write, and a 4K
//           sector write updates one logical sector rather than eight 512B
//           sectors.
#[async_test]
async fn resolved_overlay_geometry_preserves_lower_data(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let handles = [
        RamDiskLayerHandle {
            len: None,
            sector_size: None,
        },
        RamDiskLayerHandle {
            len: Some(OVERLAY_DISK_LEN as u64),
            sector_size: Some(SECTOR_4K as u32),
        },
    ];
    for handle in handles {
        let upper = resolve_ram_layer(&source, handle);
        let lower =
            RamDiskLayer::new_with_sector_size(OVERLAY_DISK_LEN as u64, SECTOR_4K as u32).unwrap();
        write_layer_bytes(&lower, 0, &vec![LOWER_FILL; OVERLAY_DISK_LEN]).await;
        let disk = open_layered_disk(vec![upper, DiskLayer::new(lower)]).await;
        assert_eq!(disk.sector_size(), SECTOR_4K as u32);
        write_disk_bytes(&disk, 1, &vec![UPPER_FILL; SECTOR_4K]).await;
        let bytes = read_disk_bytes(&disk, 0, OVERLAY_DISK_LEN, SCRATCH_FILL).await;
        let mut expected = vec![LOWER_FILL; OVERLAY_DISK_LEN];
        expected[SECTOR_4K..2 * SECTOR_4K].fill(UPPER_FILL);
        assert_eq!(bytes, expected);
    }
}

// Test: Write a mixed occupied and empty range without overwriting.
// Expected: Existing sector bytes survive, the empty sector receives the
//           request bytes, and the untouched neighboring sector remains zero.
#[async_test]
async fn no_overwrite_preserves_existing_and_writes_empty_sector() {
    let layer = RamDiskLayer::new(NO_OVERWRITE_DISK_LEN as u64).unwrap();
    write_layer_bytes(&layer, 1, &[LOWER_FILL; SECTOR_512]).await;

    let mem = GuestMemory::allocate(2 * SECTOR_512);
    mem.write_at(0, &[UPPER_FILL; 2 * SECTOR_512]).unwrap();
    let bufs = OwnedRequestBuffers::linear(0, 2 * SECTOR_512, false);
    LayerIo::write_no_overwrite(&layer)
        .unwrap()
        .write_no_overwrite(&bufs.buffer(&mem), 1)
        .await
        .unwrap();

    let disk = open_layered_disk(vec![DiskLayer::new(layer)]).await;
    let bytes = read_disk_bytes(&disk, 0, NO_OVERWRITE_DISK_LEN, SCRATCH_FILL).await;
    assert_eq!(&bytes[..SECTOR_512], &[0; SECTOR_512]);
    assert_eq!(
        &bytes[SECTOR_512..2 * SECTOR_512],
        &[LOWER_FILL; SECTOR_512]
    );
    assert_eq!(&bytes[2 * SECTOR_512..], &[UPPER_FILL; SECTOR_512]);
}

// Test: Register a RAM layer resize waiter before shrinking its capacity.
// Expected: Updating sector_count wakes the waiter with the new count and
//           subsequent writes at the old end sector fail with IllegalBlock.
#[async_test]
async fn resize_wakes_waiter_and_rejects_old_end() {
    let layer = RamDiskLayer::new(RESIZE_INITIAL_SECTORS * SECTOR_512 as u64).unwrap();
    let mut wait = Box::pin(layer.wait_resize(RESIZE_INITIAL_SECTORS));
    assert!(matches!(
        futures::poll!(wait.as_mut()),
        std::task::Poll::Pending
    ));

    let result = inspect::update("sector_count", &RESIZE_TARGET_SECTORS.to_string(), &layer)
        .await
        .unwrap();
    assert!(matches!(
        result.kind,
        inspect::ValueKind::Unsigned(RESIZE_TARGET_SECTORS)
    ));
    assert_eq!(wait.await, RESIZE_TARGET_SECTORS);
    assert_eq!(layer.sector_count(), RESIZE_TARGET_SECTORS);

    let mem = GuestMemory::allocate(SECTOR_512);
    let bufs = OwnedRequestBuffers::linear(0, SECTOR_512, false);
    let err = layer
        .write(&bufs.buffer(&mem), RESIZE_TARGET_SECTORS, false)
        .await;
    assert!(matches!(err, Err(DiskError::IllegalBlock)));
}
