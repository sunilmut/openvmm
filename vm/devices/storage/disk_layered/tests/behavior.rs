// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests for `disk_layered` covering full-disk layers,
//! write-through/flush boundaries, validation, caching, and cancellation.

use disk_backend::Disk;
use disk_backend::DiskError;
use disk_backend::DiskIo;
use disk_backend::UnmapBehavior;
use disk_layered::DiskLayer;
use disk_layered::DiskLayerMetadata;
use disk_layered::InvalidLayer;
use disk_layered::InvalidLayeredDisk;
use disk_layered::LayerAttach;
use disk_layered::LayerConfiguration;
use disk_layered::LayerIo;
use disk_layered::LayeredDisk;
use disk_layered::SectorMarker;
use disk_layered::WriteNoOverwrite;
use guestmem::GuestMemory;
use guestmem::MemoryRead;
use guestmem::MemoryWrite;
use inspect::Inspect;
use pal_async::async_test;
use parking_lot::Mutex;
use scsi_buffers::OwnedRequestBuffers;
use scsi_buffers::RequestBuffers;
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;

#[derive(Default)]
struct GateState {
    released: bool,
    receiver_dropped: bool,
    waker: Option<Waker>,
}

struct GateRelease(Arc<Mutex<GateState>>);

impl GateRelease {
    fn release(self) {
        let waker = {
            let mut state = self.0.lock();
            state.released = true;
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn is_dropped(&self) -> bool {
        self.0.lock().receiver_dropped
    }
}

struct GateWait(Arc<Mutex<GateState>>);

impl Future for GateWait {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = self.0.lock();
        if state.released {
            Poll::Ready(())
        } else {
            state.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

impl Drop for GateWait {
    fn drop(&mut self) {
        self.0.lock().receiver_dropped = true;
    }
}

fn read_gate() -> (GateRelease, GateWait) {
    let state = Arc::new(Mutex::new(GateState::default()));
    (GateRelease(state.clone()), GateWait(state))
}

#[derive(Inspect)]
#[inspect(skip)]
struct BehaviorLayer {
    sectors: Mutex<BTreeMap<u64, Box<[u8]>>>,
    sector_count: u64,
    sector_size: u32,
    flushes: AtomicUsize,
    read_gate: Mutex<Option<GateWait>>,
    read_error: bool,
    cache_write_error: bool,
}

impl BehaviorLayer {
    fn new(sector_count: u64) -> Self {
        Self {
            sectors: Mutex::new(BTreeMap::new()),
            sector_count,
            sector_size: 512,
            flushes: AtomicUsize::new(0),
            read_gate: Mutex::new(None),
            read_error: false,
            cache_write_error: false,
        }
    }

    fn seed(&self, entries: &[(u64, u8)]) {
        let mut sectors = self.sectors.lock();
        for &(sector, value) in entries {
            sectors.insert(sector, vec![value; self.sector_size as usize].into());
        }
    }
}

#[derive(Clone, Inspect)]
#[inspect(skip)]
struct SharedLayer(Arc<BehaviorLayer>);

impl SharedLayer {
    fn new(sector_count: u64) -> Self {
        Self(Arc::new(BehaviorLayer::new(sector_count)))
    }

    fn from_layer(layer: BehaviorLayer) -> Self {
        Self(Arc::new(layer))
    }

    fn seed(&self, entries: &[(u64, u8)]) {
        self.0.seed(entries);
    }

    fn flushes(&self) -> usize {
        self.0.flushes.load(Ordering::SeqCst)
    }
}

impl LayerIo for SharedLayer {
    fn layer_type(&self) -> &str {
        "behavior_test"
    }

    fn sector_count(&self) -> u64 {
        self.0.sector_count
    }

    fn sector_size(&self) -> u32 {
        self.0.sector_size
    }

    fn disk_id(&self) -> Option<[u8; 16]> {
        None
    }

    fn physical_sector_size(&self) -> u32 {
        self.0.sector_size
    }

    fn is_fua_respected(&self) -> bool {
        false
    }

    fn is_logically_read_only(&self) -> bool {
        false
    }

    async fn sync_cache(&self) -> Result<(), DiskError> {
        self.0.flushes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn read(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
        mut marker: SectorMarker<'_>,
    ) -> Result<(), DiskError> {
        let sector_size = self.0.sector_size as usize;
        let sector_count = buffers.len() / sector_size;
        if sector
            .checked_add(sector_count as u64)
            .is_none_or(|end| end > self.0.sector_count)
        {
            return Err(DiskError::IllegalBlock);
        }
        if self.0.read_error {
            return Err(DiskError::Io(std::io::Error::other("read failure")));
        }
        {
            let sectors = self.0.sectors.lock();
            for i in sector..sector + sector_count as u64 {
                let Some(data) = sectors.get(&i) else {
                    continue;
                };
                let offset = (i - sector) as usize * sector_size;
                buffers.subrange(offset, sector_size).writer().write(data)?;
                marker.set(i);
            }
        }
        // Pause after copying the snapshot without holding the sector lock.
        let gate = self.0.read_gate.lock().take();
        if let Some(gate) = gate {
            gate.await;
        }
        Ok(())
    }

    async fn write(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
        _fua: bool,
    ) -> Result<(), DiskError> {
        let sector_size = self.0.sector_size as usize;
        let sector_count = buffers.len() / sector_size;
        if sector
            .checked_add(sector_count as u64)
            .is_none_or(|end| end > self.0.sector_count)
        {
            return Err(DiskError::IllegalBlock);
        }
        let mut sectors = self.0.sectors.lock();
        for i in sector..sector + sector_count as u64 {
            let offset = (i - sector) as usize * sector_size;
            let mut data = vec![0; sector_size];
            buffers
                .subrange(offset, sector_size)
                .reader()
                .read(&mut data)?;
            sectors.insert(i, data.into());
        }
        Ok(())
    }

    async fn unmap(
        &self,
        sector: u64,
        count: u64,
        _block_level_only: bool,
        next_is_zero: bool,
    ) -> Result<(), DiskError> {
        if sector
            .checked_add(count)
            .is_none_or(|end| end > self.0.sector_count)
        {
            return Err(DiskError::IllegalBlock);
        }
        if !next_is_zero {
            return Ok(());
        }
        let mut sectors = self.0.sectors.lock();
        for i in sector..sector + count {
            sectors.remove(&i);
        }
        Ok(())
    }

    fn unmap_behavior(&self) -> UnmapBehavior {
        UnmapBehavior::Zeroes
    }

    fn write_no_overwrite(&self) -> Option<impl WriteNoOverwrite> {
        Some(self)
    }

    async fn wait_resize(&self, sector_count: u64) -> u64 {
        if self.0.sector_count == sector_count {
            std::future::pending().await
        } else {
            self.0.sector_count
        }
    }
}

impl WriteNoOverwrite for &SharedLayer {
    async fn write_no_overwrite(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
    ) -> Result<(), DiskError> {
        let sector_size = self.0.sector_size as usize;
        let sector_count = buffers.len() / sector_size;
        if sector
            .checked_add(sector_count as u64)
            .is_none_or(|end| end > self.0.sector_count)
        {
            return Err(DiskError::IllegalBlock);
        }
        if self.0.cache_write_error {
            return Err(DiskError::Io(std::io::Error::other("cache write failure")));
        }
        let mut sectors = self.0.sectors.lock();
        for i in sector..sector + sector_count as u64 {
            let Entry::Vacant(entry) = sectors.entry(i) else {
                continue;
            };
            let offset = (i - sector) as usize * sector_size;
            let mut data = vec![0; sector_size];
            buffers
                .subrange(offset, sector_size)
                .reader()
                .read(&mut data)?;
            entry.insert(data.into());
        }
        Ok(())
    }
}

struct FailedAttach;

impl LayerAttach for FailedAttach {
    type Error = std::io::Error;
    type Layer = SharedLayer;

    async fn attach(self, _: Option<DiskLayerMetadata>) -> Result<Self::Layer, Self::Error> {
        Err(std::io::Error::other("injected attach failure"))
    }
}

fn cfg(layer: SharedLayer, read_cache: bool, write_through: bool) -> LayerConfiguration {
    LayerConfiguration {
        layer: DiskLayer::new(layer),
        read_cache,
        write_through,
    }
}

fn sparse(sectors: u64) -> LayerConfiguration {
    cfg(SharedLayer::new(sectors), false, false)
}

fn filled_sectors(values: &[u8]) -> Vec<u8> {
    values.iter().flat_map(|&v| vec![v; 512]).collect()
}

async fn read_disk(disk: &LayeredDisk, sector: u64, count: usize) -> Vec<u8> {
    let mut mem = GuestMemory::allocate(count * 512);
    mem.inner_buf_mut().unwrap().fill(0xee);
    let buffers = OwnedRequestBuffers::linear(0, count * 512, true);
    disk.read_vectored(&buffers.buffer(&mem), sector)
        .await
        .unwrap();
    mem.inner_buf_mut().unwrap()[..count * 512].to_vec()
}

async fn write_disk(disk: &LayeredDisk, sector: u64, bytes: &[u8], fua: bool) {
    let mem = GuestMemory::allocate(bytes.len());
    mem.write_at(0, bytes).unwrap();
    let buffers = OwnedRequestBuffers::linear(0, bytes.len(), false);
    disk.write_vectored(&buffers.buffer(&mem), sector, fua)
        .await
        .unwrap();
}

async fn read_layer(layer: SharedLayer, sector: u64, count: usize) -> Vec<u8> {
    let disk = LayeredDisk::new(false, vec![cfg(layer, false, false)])
        .await
        .unwrap();
    read_disk(&disk, sector, count).await
}

// Test: Wrap a complete disk as a layer, then write, read, flush, and discard.
// Expected: Data and metadata pass through, flush reaches backing storage, and
// discarded sectors read back as zeroes.
#[async_test]
async fn full_disk_layer_forwards_io_flush_and_discard() {
    let backing = SharedLayer::new(8);
    let inner = LayeredDisk::new(false, vec![cfg(backing.clone(), false, false)])
        .await
        .unwrap();
    let layer = LayerConfiguration {
        layer: DiskLayer::from_disk(Disk::new(inner).unwrap()),
        read_cache: false,
        write_through: false,
    };
    let disk = LayeredDisk::new(false, vec![layer]).await.unwrap();
    assert_eq!(
        (
            disk.sector_count(),
            disk.sector_size(),
            disk.physical_sector_size()
        ),
        (8, 512, 512)
    );
    assert!(!disk.is_read_only() && !disk.is_fua_respected());
    write_disk(&disk, 2, &[0x74; 512], true).await;
    let flushes = backing.flushes();
    disk.sync_cache().await.unwrap();
    assert_eq!(backing.flushes(), flushes + 1);
    assert_eq!(read_disk(&disk, 2, 1).await, vec![0x74; 512]);
    disk.unmap(2, 1, false).await.unwrap();
    assert_eq!(read_disk(&disk, 2, 1).await, vec![0; 512]);
}

// Test: Write and flush through a write-through layer above a backing layer
// and a third parent layer.
// Expected: Both write-path layers update and flush; parent stays untouched.
#[async_test]
async fn write_through_and_flush_stop_at_the_first_non_through_layer() {
    let layers = std::array::from_fn::<_, 3, _>(|_| SharedLayer::new(8));
    let configs = layers
        .iter()
        .enumerate()
        .map(|(i, layer)| cfg(layer.clone(), false, i == 0))
        .collect();
    let disk = LayeredDisk::new(false, configs).await.unwrap();
    write_disk(&disk, 1, &[0x39; 512], false).await;
    disk.sync_cache().await.unwrap();
    disk.unmap(1, 1, false).await.unwrap();
    for layer in &layers[..2] {
        assert_eq!(read_layer(layer.clone(), 1, 1).await, &[0x39; 512]);
        assert_eq!(layer.flushes(), 1);
    }
    assert_eq!(read_layer(layers[2].clone(), 0, 8).await, vec![0; 8 * 512]);
    assert_eq!(layers[2].flushes(), 0);
}

fn layer_with_sector_size(sector_size: u32) -> LayerConfiguration {
    let mut layer = BehaviorLayer::new(8);
    layer.sector_size = sector_size;
    cfg(SharedLayer::from_layer(layer), false, false)
}

fn gated_parent(entries: &[(u64, u8)]) -> (GateRelease, SharedLayer) {
    let (release, gate) = read_gate();
    let mut parent = BehaviorLayer::new(8);
    *parent.read_gate.get_mut() = Some(gate);
    parent.seed(entries);
    (release, SharedLayer::from_layer(parent))
}

// Test: Construct empty, invalid-sector-size, and mixed-sector-size stacks.
// Expected: Each failure reports its exact validation error and layer index.
#[async_test]
async fn invalid_geometry_reports_the_offending_layer() {
    assert!(matches!(
        LayeredDisk::new(false, vec![]).await,
        Err(InvalidLayeredDisk::NoLayers)
    ));
    for size in [0, 513] {
        let result = LayeredDisk::new(false, vec![layer_with_sector_size(size)]).await;
        assert!(matches!(
            result,
            Err(InvalidLayeredDisk::Layer(0, InvalidLayer::InvalidSectorSize(f))) if f == size
        ));
    }
    let stack = vec![layer_with_sector_size(1024), sparse(8)];
    assert!(matches!(
        LayeredDisk::new(false, stack).await,
        Err(InvalidLayeredDisk::Layer(
            0,
            InvalidLayer::MismatchedSectorSize {
                expected: 512,
                found: 1024
            }
        ))
    ));
}

// Test: Put a write-through layer at the tail or after a non-through layer.
// Expected: Construction rejects the exact layer with UselessWriteThrough.
#[async_test]
async fn write_through_requires_a_contiguous_prefix_and_a_final_backing_layer() {
    let single = vec![LayerConfiguration {
        write_through: true,
        ..sparse(8)
    }];
    assert!(matches!(
        LayeredDisk::new(false, single).await,
        Err(InvalidLayeredDisk::Layer(
            0,
            InvalidLayer::UselessWriteThrough
        ))
    ));
    let tail = vec![
        sparse(8),
        LayerConfiguration {
            write_through: true,
            ..sparse(8)
        },
    ];
    assert!(matches!(
        LayeredDisk::new(false, tail).await,
        Err(InvalidLayeredDisk::Layer(
            1,
            InvalidLayer::UselessWriteThrough
        ))
    ));
}

// Test: Use a full disk as a read cache or read-only disk in a writable stack.
// Expected: Unsupported cache writes and read-only writes fail at construction.
#[async_test]
async fn full_disk_layers_enforce_cache_and_write_capabilities() {
    let inner = LayeredDisk::new(false, vec![sparse(8)]).await.unwrap();
    let cache_cfg = LayerConfiguration {
        layer: DiskLayer::from_disk(Disk::new(inner).unwrap()),
        read_cache: true,
        write_through: false,
    };
    assert!(matches!(
        LayeredDisk::new(false, vec![cache_cfg]).await,
        Err(InvalidLayeredDisk::Layer(
            0,
            InvalidLayer::ReadCacheNotSupported
        ))
    ));
    let inner = LayeredDisk::new(true, vec![sparse(8)]).await.unwrap();
    let ro_cfg = LayerConfiguration {
        layer: DiskLayer::from_disk(Disk::new(inner).unwrap()),
        read_cache: false,
        write_through: false,
    };
    assert!(matches!(
        LayeredDisk::new(false, vec![ro_cfg]).await,
        Err(InvalidLayeredDisk::Layer(0, InvalidLayer::ReadOnly))
    ));
}

// Test: Attach a failing layer above a valid bottom layer.
// Expected: Construction retains both the failing layer index and error.
#[async_test]
async fn attach_failures_retain_layer_identity_and_backend_error() {
    let top = LayerConfiguration {
        layer: DiskLayer::new(FailedAttach),
        read_cache: false,
        write_through: false,
    };
    let result = LayeredDisk::new(false, vec![top, sparse(8)]).await;
    let Err(InvalidLayeredDisk::Layer(0, InvalidLayer::AttachFailed(error))) = result else {
        panic!("expected the top layer's attach failure");
    };
    assert_eq!(error.to_string(), "injected attach failure");
}

// Test: Wait for resize with current capacity and with an outdated capacity.
// Expected: Current capacity stays pending; outdated capacity resolves to 8.
#[async_test]
async fn resize_wait_forwards_the_callers_observed_capacity() {
    let disk = LayeredDisk::new(false, vec![sparse(8)]).await.unwrap();
    assert!(matches!(
        futures::poll!(Box::pin(disk.wait_resize(8))),
        Poll::Pending
    ));
    assert!(matches!(
        futures::poll!(Box::pin(disk.wait_resize(7))),
        Poll::Ready(8)
    ));
}

// Test: Warm a read cache from its parent, then overwrite the middle sector
// with zeroes.
// Expected: Zero write shadows cached and parent data; parent stays unchanged.
#[async_test]
async fn zero_write_shadows_a_warmed_parent_sector_without_changing_neighbors() {
    let parent = SharedLayer::new(8);
    parent.seed(&[(2, 0x22), (3, 0x23), (4, 0x24)]);
    let cache = SharedLayer::new(8);
    let stack = vec![cfg(cache, true, false), cfg(parent.clone(), false, false)];
    let disk = LayeredDisk::new(false, stack).await.unwrap();
    let initial = filled_sectors(&[0x22, 0x23, 0x24]);
    assert_eq!(read_disk(&disk, 2, 3).await, initial);
    write_disk(&disk, 3, &[0; 512], false).await;
    assert_eq!(
        read_disk(&disk, 2, 3).await,
        filled_sectors(&[0x22, 0, 0x24])
    );
    assert_eq!(read_layer(parent, 2, 3).await, initial);
}

// Test: Read a range spanning three sparse layers including a missing sector.
// Expected: Topmost payloads win, holes read zero, cache populates the merged
// view, and lower layers remain unmodified.
#[async_test]
async fn sparse_fallback_preserves_precedence_payloads_and_lower_layers() {
    let layers = std::array::from_fn::<_, 3, _>(|_| SharedLayer::new(8));
    layers[0].seed(&[(2, 0x12)]);
    layers[1].seed(&[(3, 0x23)]);
    layers[2].seed(&[(1, 0x31), (2, 0x32), (4, 0x34), (6, 0x36)]);
    let configs = layers
        .iter()
        .enumerate()
        .map(|(i, layer)| cfg(layer.clone(), i == 0, false))
        .collect();
    let disk = LayeredDisk::new(false, configs).await.unwrap();
    let expected = filled_sectors(&[0x31, 0x12, 0x23, 0x34, 0, 0x36]);
    assert_eq!(read_disk(&disk, 1, 6).await, expected);
    assert_eq!(read_layer(layers[0].clone(), 1, 6).await, expected);
    assert_eq!(
        read_layer(layers[1].clone(), 1, 6).await,
        filled_sectors(&[0, 0, 0x23, 0, 0, 0])
    );
    assert_eq!(
        read_layer(layers[2].clone(), 1, 6).await,
        filled_sectors(&[0x31, 0x32, 0, 0x34, 0, 0x36])
    );
}

// Test: Fail cache population after a successful lower-layer read.
// Expected: Read returns source bytes, cache stays empty, parent is intact.
#[async_test]
async fn cache_write_failure_does_not_fail_or_corrupt_the_read() {
    let mut cache = BehaviorLayer::new(8);
    cache.cache_write_error = true;
    let cache = SharedLayer::from_layer(cache);
    let parent = SharedLayer::new(8);
    parent.seed(&[(2, 0x41), (3, 0x42)]);
    let stack = vec![
        cfg(cache.clone(), true, false),
        cfg(parent.clone(), false, false),
    ];
    let disk = LayeredDisk::new(false, stack).await.unwrap();
    let expected = filled_sectors(&[0x41, 0x42]);
    assert_eq!(read_disk(&disk, 2, 2).await, expected);
    assert_eq!(read_layer(cache, 2, 2).await, vec![0; 1024]);
    assert_eq!(read_layer(parent, 2, 2).await, expected);
}

// Test: Fail an upper-layer read while a lower layer holds valid data.
// Expected: The IO error propagates, guest buffer stays untouched, and parent
// data remains intact.
#[async_test]
async fn read_failure_is_not_a_sparse_miss() {
    let mut failed = BehaviorLayer::new(8);
    failed.read_error = true;
    let parent = SharedLayer::new(8);
    parent.seed(&[(2, 0x52)]);
    let stack = vec![
        cfg(SharedLayer::from_layer(failed), true, false),
        cfg(parent.clone(), false, false),
    ];
    let disk = LayeredDisk::new(false, stack).await.unwrap();
    let mut mem = GuestMemory::allocate(512);
    mem.inner_buf_mut().unwrap().fill(0xee);
    let buffers = OwnedRequestBuffers::linear(0, 512, true);
    let Err(DiskError::Io(error)) = disk.read_vectored(&buffers.buffer(&mem), 2).await else {
        panic!("expected the original upper-layer error");
    };
    assert_eq!(error.to_string(), "read failure");
    assert_eq!(&mem.inner_buf_mut().unwrap()[..512], &[0xee; 512]);
    assert_eq!(read_layer(parent, 2, 1).await, &[0x52; 512]);
}

// Test: Pause a parent read after copying its snapshot, then overwrite a cache
// sector and mutate the guest buffer before completing the read.
// Expected: Read returns its snapshot, stale cache fill never overwrites the
// newer write, and parent data remains intact.
#[async_test]
async fn cache_population_owns_its_snapshot_and_preserves_a_newer_write() {
    let (release, parent) = gated_parent(&[(2, 0x62), (3, 0x63), (4, 0x64)]);
    let cache = SharedLayer::new(8);
    let stack = vec![
        cfg(cache.clone(), true, false),
        cfg(parent.clone(), false, false),
    ];
    let disk = LayeredDisk::new(false, stack).await.unwrap();
    let mem = GuestMemory::allocate(1536);
    let buffers = OwnedRequestBuffers::linear(0, 1536, true);
    let request = buffers.buffer(&mem);
    let mut read = Box::pin(disk.read_vectored(&request, 2));
    assert!(futures::poll!(&mut read).is_pending());
    write_disk(&disk, 3, &[0xa3; 512], false).await;
    mem.write_at(0, &vec![0xee; 1536]).unwrap();
    release.release();
    read.await.unwrap();
    let snapshot = filled_sectors(&[0x62, 0x63, 0x64]);
    let mut actual = vec![0; 1536];
    mem.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, snapshot);
    drop(disk);
    assert_eq!(
        read_layer(cache, 2, 3).await,
        filled_sectors(&[0x62, 0xa3, 0x64])
    );
    assert_eq!(read_layer(parent, 2, 3).await, snapshot);
}

// Test: Cancel a cache-miss read while the parent holds a copied snapshot.
// Expected: Dropping the future cancels the gate, leaves the cache empty, and
// a follow-up read completes with unchanged parent data.
#[async_test]
async fn canceled_cache_miss_does_not_publish_partial_cache_data() {
    let (release, gate) = read_gate();
    let mut parent = BehaviorLayer::new(8);
    *parent.read_gate.get_mut() = Some(gate);
    parent.seed(&[(2, 0x72)]);
    let (parent, cache) = (SharedLayer::from_layer(parent), SharedLayer::new(8));
    let stack = vec![
        cfg(cache.clone(), true, false),
        cfg(parent.clone(), false, false),
    ];
    let disk = LayeredDisk::new(false, stack).await.unwrap();
    let mem = GuestMemory::allocate(512);
    let buffers = OwnedRequestBuffers::linear(0, 512, true);
    {
        let request = buffers.buffer(&mem);
        let mut read = Box::pin(disk.read_vectored(&request, 2));
        assert!(futures::poll!(&mut read).is_pending());
        drop(read);
    }
    assert!(release.is_dropped());
    assert_eq!(read_layer(cache.clone(), 2, 1).await, &[0; 512]);
    assert_eq!(read_disk(&disk, 2, 1).await, vec![0x72; 512]);
    assert_eq!(read_layer(cache, 2, 1).await, &[0x72; 512]);
    assert_eq!(read_layer(parent, 2, 1).await, &[0x72; 512]);
}
