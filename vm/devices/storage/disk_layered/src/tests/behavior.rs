// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::DiskLayerMetadata;
use crate::InvalidLayer;
use crate::InvalidLayeredDisk;
use crate::LayerAttach;
use disk_backend::Disk;
use test_with_tracing::test;

// Configure an ordinary sparse layer without caching or write-through.
fn sparse(sectors: u64) -> LayerConfiguration {
    LayerConfiguration {
        layer: DiskLayer::new(Arc::new(TestLayer::new(sectors))),
        read_cache: false,
        write_through: false,
    }
}

// Test: Wrap a complete disk as a layer, then write, read, flush, and discard.
// Expected: Data and capabilities pass through, flush reaches storage, and discard reads zero.
#[async_test]
async fn full_disk_layer_forwards_io_flush_and_discard() {
    let backing = Arc::new(TestLayer::new(8));
    let inner = LayeredDisk::new(
        false,
        vec![LayerConfiguration {
            layer: DiskLayer::new(backing.clone()),
            read_cache: false,
            write_through: false,
        }],
    )
    .await
    .unwrap();
    let disk = LayeredDisk::new(
        false,
        vec![LayerConfiguration {
            layer: DiskLayer::from_disk(Disk::new(inner).unwrap()),
            read_cache: false,
            write_through: false,
        }],
    )
    .await
    .unwrap();
    assert_eq!(disk.sector_count(), 8);
    assert_eq!(disk.sector_size(), 512);
    assert_eq!(disk.physical_sector_size(), 512);
    assert!(!disk.is_read_only() && !disk.is_fua_respected());
    let mut mem = GuestMemory::allocate(512);
    let buffers = OwnedRequestBuffers::linear(0, 512, true);
    mem.inner_buf_mut().unwrap().fill(0x74);
    disk.write_vectored(&buffers.buffer(&mem), 2, true)
        .await
        .unwrap();
    let flushes = backing.flushes.load(Ordering::SeqCst);
    disk.sync_cache().await.unwrap();
    assert_eq!(backing.flushes.load(Ordering::SeqCst), flushes + 1);
    mem.inner_buf_mut().unwrap().fill(0);
    disk.read_vectored(&buffers.buffer(&mem), 2).await.unwrap();
    assert_eq!(&mem.inner_buf_mut().unwrap()[..512], &[0x74; 512]);
    disk.unmap(2, 1, false).await.unwrap();
    mem.inner_buf_mut().unwrap().fill(0xff);
    disk.read_vectored(&buffers.buffer(&mem), 2).await.unwrap();
    assert_eq!(&mem.inner_buf_mut().unwrap()[..512], &[0; 512]);
}

// Test: Write and flush through a cache and its backing layer above another parent.
// Expected: Both write-path layers change and flush; the parent and ignored discard do not.
#[async_test]
async fn write_through_and_flush_stop_at_the_first_non_through_layer() {
    let layers = std::array::from_fn::<_, 3, _>(|_| Arc::new(TestLayer::new(8)));
    let disk = LayeredDisk::new(
        false,
        layers
            .iter()
            .enumerate()
            .map(|(i, layer)| LayerConfiguration {
                layer: DiskLayer::new(layer.clone()),
                read_cache: false,
                write_through: i == 0,
            })
            .collect(),
    )
    .await
    .unwrap();
    let mut mem = GuestMemory::allocate(512);
    mem.inner_buf_mut().unwrap().fill(0x39);
    let buffers = OwnedRequestBuffers::linear(0, 512, true);
    disk.write_vectored(&buffers.buffer(&mem), 1, false)
        .await
        .unwrap();
    disk.sync_cache().await.unwrap();
    disk.unmap(1, 1, false).await.unwrap();
    for layer in &layers[..2] {
        assert_eq!(read_layer(layer.clone(), 1, 1).await, &[0x39; 512]);
        assert_eq!(layer.flushes.load(Ordering::SeqCst), 1);
    }
    assert_eq!(read_layer(layers[2].clone(), 0, 8).await, vec![0; 8 * 512]);
    assert_eq!(layers[2].flushes.load(Ordering::SeqCst), 0);
}

// Test: Construct empty, invalid-sector-size, and mixed-sector-size stacks.
// Expected: Each failure reports its precise validation error and offending layer.
#[async_test]
async fn invalid_geometry_reports_the_offending_layer() {
    assert!(matches!(
        LayeredDisk::new(false, vec![]).await,
        Err(InvalidLayeredDisk::NoLayers)
    ));
    for size in [0, 513] {
        let mut layer = TestLayer::new(8);
        layer.sector_size = size;
        let result = LayeredDisk::new(
            false,
            vec![LayerConfiguration {
                layer: DiskLayer::new(Arc::new(layer)),
                read_cache: false,
                write_through: false,
            }],
        )
        .await;
        assert!(
            matches!(result, Err(InvalidLayeredDisk::Layer(0, InvalidLayer::InvalidSectorSize(found))) if found == size)
        );
    }
    let mut layer = TestLayer::new(8);
    layer.sector_size = 1024;
    let result = LayeredDisk::new(
        false,
        vec![
            LayerConfiguration {
                layer: DiskLayer::new(Arc::new(layer)),
                read_cache: false,
                write_through: false,
            },
            sparse(8),
        ],
    )
    .await;
    assert!(matches!(
        result,
        Err(InvalidLayeredDisk::Layer(
            0,
            InvalidLayer::MismatchedSectorSize {
                expected: 512,
                found: 1024
            }
        ))
    ));
}

// Test: Leave a write-through tail or put a write-through layer behind a stopping layer.
// Expected: Construction rejects the exact layer that has no usable write-through target.
#[async_test]
async fn write_through_requires_a_contiguous_prefix_and_a_final_backing_layer() {
    let result = LayeredDisk::new(
        false,
        vec![LayerConfiguration {
            write_through: true,
            ..sparse(8)
        }],
    )
    .await;
    assert!(matches!(
        result,
        Err(InvalidLayeredDisk::Layer(
            0,
            InvalidLayer::UselessWriteThrough
        ))
    ));
    let result = LayeredDisk::new(
        false,
        vec![
            sparse(8),
            LayerConfiguration {
                write_through: true,
                ..sparse(8)
            },
        ],
    )
    .await;
    assert!(matches!(
        result,
        Err(InvalidLayeredDisk::Layer(
            1,
            InvalidLayer::UselessWriteThrough
        ))
    ));
}

// Test: Use a full disk as a read cache or put a read-only disk in a writable path.
// Expected: Unsupported cache writes and read-only writes are rejected during construction.
#[async_test]
async fn full_disk_layers_enforce_cache_and_write_capabilities() {
    let inner = LayeredDisk::new(false, vec![sparse(8)]).await.unwrap();
    let result = LayeredDisk::new(
        false,
        vec![LayerConfiguration {
            layer: DiskLayer::from_disk(Disk::new(inner).unwrap()),
            read_cache: true,
            write_through: false,
        }],
    )
    .await;
    assert!(matches!(
        result,
        Err(InvalidLayeredDisk::Layer(
            0,
            InvalidLayer::ReadCacheNotSupported
        ))
    ));
    let inner = LayeredDisk::new(true, vec![sparse(8)]).await.unwrap();
    let result = LayeredDisk::new(
        false,
        vec![LayerConfiguration {
            layer: DiskLayer::from_disk(Disk::new(inner).unwrap()),
            read_cache: false,
            write_through: false,
        }],
    )
    .await;
    assert!(matches!(
        result,
        Err(InvalidLayeredDisk::Layer(0, InvalidLayer::ReadOnly))
    ));
}

struct FailedAttach;

impl LayerAttach for FailedAttach {
    type Error = std::io::Error;
    type Layer = Arc<TestLayer>;

    async fn attach(self, _: Option<DiskLayerMetadata>) -> Result<Self::Layer, Self::Error> {
        Err(std::io::Error::other("injected attach failure"))
    }
}

// Test: Attach a failing layer above a valid bottom layer.
// Expected: Construction retains both the failing layer index and its original error.
#[async_test]
async fn attach_failures_retain_layer_identity_and_backend_error() {
    let result = LayeredDisk::new(
        false,
        vec![
            LayerConfiguration {
                layer: DiskLayer::new(FailedAttach),
                read_cache: false,
                write_through: false,
            },
            sparse(8),
        ],
    )
    .await;
    let Err(InvalidLayeredDisk::Layer(0, InvalidLayer::AttachFailed(error))) = result else {
        panic!("expected the top layer's attach failure");
    };
    assert_eq!(error.to_string(), "injected attach failure");
}

// Test: Wait with the current capacity and with an outdated capacity.
// Expected: The unchanged-size wait stays pending; the outdated size returns the backing capacity.
#[async_test]
async fn resize_wait_forwards_the_callers_observed_capacity() {
    let disk = LayeredDisk::new(false, vec![sparse(8)]).await.unwrap();
    assert!(matches!(
        futures::poll!(Box::pin(disk.wait_resize(8))),
        std::task::Poll::Pending
    ));
    assert!(matches!(
        futures::poll!(Box::pin(disk.wait_resize(7))),
        std::task::Poll::Ready(8)
    ));
}

// Test: Warm a read cache from its parent, then overwrite the middle sector with zeros.
// Expected: The zero write shadows cached and parent data, adjacent sectors stay
//       intact, and no parent sector changes.
#[async_test]
async fn zero_write_shadows_a_warmed_parent_sector_without_changing_neighbors() {
    let parent = Arc::new(TestLayer::new(8));
    for (sector, value) in [(2, 0x22), (3, 0x23), (4, 0x24)] {
        parent
            .sectors
            .lock()
            .insert(sector, Data(vec![value; 512].into()));
    }
    let disk = LayeredDisk::new(
        false,
        vec![
            LayerConfiguration {
                read_cache: true,
                ..sparse(8)
            },
            LayerConfiguration {
                layer: DiskLayer::new(parent.clone()),
                read_cache: false,
                write_through: false,
            },
        ],
    )
    .await
    .unwrap();
    let mut mem = GuestMemory::allocate(1536);
    let buffers = OwnedRequestBuffers::linear(0, 1536, true);
    let mut expected = [vec![0x22; 512], vec![0x23; 512], vec![0x24; 512]].concat();
    disk.read_vectored(&buffers.buffer(&mem), 2).await.unwrap();
    assert_eq!(&mem.inner_buf_mut().unwrap()[..1536], expected);

    mem.inner_buf_mut().unwrap()[512..1024].fill(0);
    disk.write_vectored(&buffers.buffer(&mem).subrange(512, 512), 3, false)
        .await
        .unwrap();
    mem.inner_buf_mut().unwrap().fill(0xe7);
    disk.read_vectored(&buffers.buffer(&mem), 2).await.unwrap();
    expected[512..1024].fill(0);
    assert_eq!(&mem.inner_buf_mut().unwrap()[..1536], expected);
    assert_eq!(
        read_layer(parent, 2, 3).await,
        [vec![0x22; 512], vec![0x23; 512], vec![0x24; 512]].concat()
    );
}

// Test: Read a range spanning three sparse layers, including a missing sector.
// Expected: Topmost payloads take precedence, holes are zero, a fresh cache-only
//       stack returns the entire result, and both lower layers remain unchanged.
#[async_test]
async fn sparse_fallback_preserves_precedence_payloads_and_lower_layers() {
    let layers = std::array::from_fn::<_, 3, _>(|_| Arc::new(TestLayer::new(8)));
    for (layer, sectors) in [
        (&layers[0], &[(2, 0x12)][..]),
        (&layers[1], &[(3, 0x23)][..]),
        (
            &layers[2],
            &[(1, 0x31), (2, 0x32), (4, 0x34), (6, 0x36)][..],
        ),
    ] {
        for &(sector, value) in sectors {
            layer
                .sectors
                .lock()
                .insert(sector, Data(vec![value; 512].into()));
        }
    }
    let disk = LayeredDisk::new(
        false,
        layers
            .iter()
            .enumerate()
            .map(|(i, layer)| LayerConfiguration {
                layer: DiskLayer::new(layer.clone()),
                read_cache: i == 0,
                write_through: false,
            })
            .collect(),
    )
    .await
    .unwrap();
    let mut mem = GuestMemory::allocate(6 * 512);
    mem.inner_buf_mut().unwrap().fill(0xee);
    let buffers = OwnedRequestBuffers::linear(0, 6 * 512, true);
    disk.read_vectored(&buffers.buffer(&mem), 1).await.unwrap();
    let expected = [0x31, 0x12, 0x23, 0x34, 0, 0x36]
        .into_iter()
        .flat_map(|v| vec![v; 512])
        .collect::<Vec<_>>();
    assert_eq!(&mem.inner_buf_mut().unwrap()[..6 * 512], expected);
    assert_eq!(read_layer(layers[0].clone(), 1, 6).await, expected);
    assert_eq!(
        read_layer(layers[1].clone(), 1, 6).await,
        [0, 0, 0x23, 0, 0, 0]
            .into_iter()
            .flat_map(|v| vec![v; 512])
            .collect::<Vec<_>>()
    );
    assert_eq!(
        read_layer(layers[2].clone(), 1, 6).await,
        [0x31, 0x32, 0, 0x34, 0, 0x36]
            .into_iter()
            .flat_map(|v| vec![v; 512])
            .collect::<Vec<_>>()
    );
}

// Test: Fail cache population after a successful lower-layer read.
// Expected: The read still returns every source byte, no cache data appears,
//       and the parent is unchanged.
#[async_test]
async fn cache_write_failure_does_not_fail_or_corrupt_the_read() {
    let mut cache = TestLayer::new(8);
    cache.cache_write_error = true;
    let cache = Arc::new(cache);
    let parent = Arc::new(TestLayer::new(8));
    let expected = [vec![0x41; 512], vec![0x42; 512]].concat();
    for (sector, value) in [(2, 0x41), (3, 0x42)] {
        parent
            .sectors
            .lock()
            .insert(sector, Data(vec![value; 512].into()));
    }
    let disk = LayeredDisk::new(
        false,
        vec![
            LayerConfiguration {
                layer: DiskLayer::new(cache.clone()),
                read_cache: true,
                write_through: false,
            },
            LayerConfiguration {
                layer: DiskLayer::new(parent.clone()),
                read_cache: false,
                write_through: false,
            },
        ],
    )
    .await
    .unwrap();
    let mut mem = GuestMemory::allocate(1024);
    mem.inner_buf_mut().unwrap().fill(0xee);
    let buffers = OwnedRequestBuffers::linear(0, 1024, true);
    disk.read_vectored(&buffers.buffer(&mem), 2).await.unwrap();
    assert_eq!(&mem.inner_buf_mut().unwrap()[..1024], expected);
    assert_eq!(read_layer(cache, 2, 2).await, vec![0; 1024]);
    assert_eq!(read_layer(parent, 2, 2).await, expected);
}

// Test: Fail an upper-layer read while a lower layer has valid data.
// Expected: The original IO error is returned rather than hidden by fallback,
//       the caller's buffer is untouched, and the lower payload is preserved.
#[async_test]
async fn read_failure_is_not_a_sparse_miss() {
    let mut failed = TestLayer::new(8);
    failed.read_error = true;
    let parent = Arc::new(TestLayer::new(8));
    parent
        .sectors
        .lock()
        .insert(2, Data(vec![0x52; 512].into()));
    let disk = LayeredDisk::new(
        false,
        vec![
            LayerConfiguration {
                layer: DiskLayer::new(Arc::new(failed)),
                read_cache: true,
                write_through: false,
            },
            LayerConfiguration {
                layer: DiskLayer::new(parent.clone()),
                read_cache: false,
                write_through: false,
            },
        ],
    )
    .await
    .unwrap();
    let mut mem = GuestMemory::allocate(512);
    mem.inner_buf_mut().unwrap().fill(0xee);
    let buffers = OwnedRequestBuffers::linear(0, 512, true);
    let Err(disk_backend::DiskError::Io(error)) =
        disk.read_vectored(&buffers.buffer(&mem), 2).await
    else {
        panic!("expected the original upper-layer error");
    };
    assert_eq!(error.to_string(), "read failure");
    assert_eq!(&mem.inner_buf_mut().unwrap()[..512], &[0xee; 512]);
    assert_eq!(read_layer(parent, 2, 1).await, &[0x52; 512]);
}

// Test: Pause a parent read after copying its snapshot, then overwrite a cache
//       sector and mutate the guest buffer before completing the read.
// Expected: The read returns its stable snapshot; stale cache population never
//       overwrites the newer write, and a fresh stack retains neighbors and data.
#[async_test]
async fn cache_population_owns_its_snapshot_and_preserves_a_newer_write() {
    let (release, gate) = async_channel::bounded(1);
    let mut parent = TestLayer::new(8);
    *parent.read_gate.get_mut() = Some(gate);
    for (sector, value) in [(2, 0x62), (3, 0x63), (4, 0x64)] {
        parent
            .sectors
            .get_mut()
            .insert(sector, Data(vec![value; 512].into()));
    }
    let parent = Arc::new(parent);
    let cache = Arc::new(TestLayer::new(8));
    let disk = LayeredDisk::new(
        false,
        vec![
            LayerConfiguration {
                layer: DiskLayer::new(cache.clone()),
                read_cache: true,
                write_through: false,
            },
            LayerConfiguration {
                layer: DiskLayer::new(parent.clone()),
                read_cache: false,
                write_through: false,
            },
        ],
    )
    .await
    .unwrap();
    let mem = GuestMemory::allocate(1536);
    let buffers = OwnedRequestBuffers::linear(0, 1536, true);
    let request = buffers.buffer(&mem);
    let mut read = Box::pin(disk.read_vectored(&request, 2));
    assert!(futures::poll!(&mut read).is_pending());

    let mut write_mem = GuestMemory::allocate(512);
    write_mem.inner_buf_mut().unwrap().fill(0xa3);
    let write_buffers = OwnedRequestBuffers::linear(0, 512, true);
    disk.write_vectored(&write_buffers.buffer(&write_mem), 3, false)
        .await
        .unwrap();
    mem.write_at(0, &vec![0xee; 1536]).unwrap();
    release.try_send(()).unwrap();
    read.await.unwrap();
    let snapshot = [vec![0x62; 512], vec![0x63; 512], vec![0x64; 512]].concat();
    let mut actual = vec![0; 1536];
    mem.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, snapshot);
    drop(disk);
    assert_eq!(
        read_layer(cache, 2, 3).await,
        [vec![0x62; 512], vec![0xa3; 512], vec![0x64; 512]].concat()
    );
    assert_eq!(read_layer(parent, 2, 3).await, snapshot);
}

// Test: Cancel a cache-miss read while the parent holds a copied snapshot.
// Expected: Dropping the future releases its pending receiver, leaves the cache
//       empty, and a later public read completes with the unchanged parent data.
#[async_test]
async fn canceled_cache_miss_does_not_publish_partial_cache_data() {
    let (release, gate) = async_channel::bounded(1);
    let mut parent = TestLayer::new(8);
    *parent.read_gate.get_mut() = Some(gate);
    parent
        .sectors
        .get_mut()
        .insert(2, Data(vec![0x72; 512].into()));
    let parent = Arc::new(parent);
    let cache = Arc::new(TestLayer::new(8));
    let disk = LayeredDisk::new(
        false,
        vec![
            LayerConfiguration {
                layer: DiskLayer::new(cache.clone()),
                read_cache: true,
                write_through: false,
            },
            LayerConfiguration {
                layer: DiskLayer::new(parent.clone()),
                read_cache: false,
                write_through: false,
            },
        ],
    )
    .await
    .unwrap();
    let mut mem = GuestMemory::allocate(512);
    let buffers = OwnedRequestBuffers::linear(0, 512, true);
    {
        let request = buffers.buffer(&mem);
        let mut read = Box::pin(disk.read_vectored(&request, 2));
        assert!(futures::poll!(&mut read).is_pending());
        drop(read);
    }
    assert!(release.try_send(()).is_err());
    assert_eq!(read_layer(cache.clone(), 2, 1).await, &[0; 512]);
    mem.inner_buf_mut().unwrap().fill(0xee);
    disk.read_vectored(&buffers.buffer(&mem), 2).await.unwrap();
    assert_eq!(&mem.inner_buf_mut().unwrap()[..512], &[0x72; 512]);
    assert_eq!(read_layer(cache, 2, 1).await, &[0x72; 512]);
    assert_eq!(read_layer(parent, 2, 1).await, &[0x72; 512]);
}
