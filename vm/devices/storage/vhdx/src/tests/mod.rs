// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

pub mod support;

mod contracts;

#[cfg(test)]
mod crash_tests;
#[cfg(test)]
mod io_tests;
#[cfg(test)]
mod transition_tests;
#[cfg(test)]
mod trim_tests;

#[cfg(test)]
mod integration {
    use crate::AsyncFile;
    use crate::cache::PageCache;
    use crate::create::{self, CreateParams};
    use crate::format;
    use crate::header;
    use crate::known_meta;
    use crate::metadata::METADATA_TAG;
    use crate::metadata::MetadataTable;
    use crate::region;
    use crate::tests::support::InMemoryFile;
    use guid::Guid;
    use pal_async::async_test;
    use std::sync::Arc;
    use test_with_tracing::test;

    fn metadata_cache(file: InMemoryFile, metadata_offset: u64) -> PageCache<InMemoryFile> {
        let mut cache = PageCache::new(Arc::new(file), None, None, 0);
        cache.register_tag(METADATA_TAG, metadata_offset);
        cache
    }

    #[async_test]
    async fn create_then_parse_full_roundtrip() {
        let disk_size = 2 * format::GB1;
        let mut params = CreateParams {
            disk_size,
            block_size: 2 * format::MB1 as u32,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            ..CreateParams::default()
        };
        let file = InMemoryFile::new(0);
        create::create(&file, &mut params).await.unwrap();
        let file_length = file.file_size().await.unwrap();

        // 1. Parse headers.
        let parsed_header = header::parse_headers(&file, file_length).await.unwrap();
        assert_eq!(parsed_header.log_guid, Guid::ZERO);
        assert_ne!(parsed_header.file_write_guid, Guid::ZERO);
        assert_ne!(parsed_header.data_write_guid, Guid::ZERO);

        // 2. Parse region tables.
        let regions = region::parse_region_tables(&file).await.unwrap();
        assert!(regions.rewrite_data.is_none());
        assert!(regions.bat_offset > 0);
        assert!(regions.metadata_offset > 0);

        // 3. Read metadata table.
        let table = MetadataTable::read(&file, regions.metadata_offset, regions.metadata_length)
            .await
            .unwrap();

        // 4. Verify known metadata.
        known_meta::verify_known_metadata(&table, false).unwrap();

        // 5. Read known metadata.
        let cache = metadata_cache(file, regions.metadata_offset);
        let meta = known_meta::read_known_metadata(&cache, &table)
            .await
            .unwrap();

        assert_eq!(meta.disk_size, disk_size);
        assert_eq!(meta.block_size, 2 * format::MB1 as u32);
        assert_eq!(meta.logical_sector_size, 512);
        assert_eq!(meta.physical_sector_size, 4096);
        assert!(!meta.has_parent);
        assert!(!meta.leave_blocks_allocated);
        assert_ne!(meta.page_83_data, Guid::ZERO);
    }

    #[async_test]
    async fn create_differencing_then_parse() {
        let mut params = CreateParams {
            disk_size: format::GB1,
            disk_type: crate::DiskType::Differencing(crate::VhdxParent::unlinked()),
            ..CreateParams::default()
        };
        let file = InMemoryFile::new(0);
        create::create(&file, &mut params).await.unwrap();
        let file_length = file.file_size().await.unwrap();

        let _header = header::parse_headers(&file, file_length).await.unwrap();
        let regions = region::parse_region_tables(&file).await.unwrap();
        let table = MetadataTable::read(&file, regions.metadata_offset, regions.metadata_length)
            .await
            .unwrap();

        known_meta::verify_known_metadata(&table, false).unwrap();
        let cache = metadata_cache(file, regions.metadata_offset);
        let meta = known_meta::read_known_metadata(&cache, &table)
            .await
            .unwrap();

        assert!(meta.has_parent);
    }
}

#[cfg(test)]
mod log_task_integration {
    use crate::format;
    use crate::open::VhdxFile;
    use crate::tests::support::InMemoryFile;
    use crate::{AsyncFile, AsyncFileExt};
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use test_with_tracing::test;
    use zerocopy::FromBytes;

    /// Helper: create a test VHDX file with default parameters.
    async fn create_test_vhdx_file(disk_size: u64) -> InMemoryFile {
        let (file, _) = InMemoryFile::create_test_vhdx(disk_size).await;
        file
    }

    /// Helper: write a data pattern via the write path.
    async fn write_pattern<F: AsyncFile>(vhdx: &VhdxFile<F>, offset: u64, len: usize, value: u8) {
        let write_buf = vec![value; len];
        let mut ranges = Vec::new();
        let guard = vhdx
            .resolve_write(offset, len as u32, &mut ranges)
            .await
            .unwrap();
        super::support::assert_write_coverage(&ranges, offset, len as u32);
        for range in &ranges {
            match range {
                crate::WriteRange::Data {
                    file_offset,
                    length,
                    ..
                } => {
                    vhdx.file
                        .write_at(*file_offset, &write_buf[..(*length as usize)])
                        .await
                        .unwrap();
                }
                crate::WriteRange::Zero {
                    file_offset,
                    length,
                } => {
                    let zeros = vec![0u8; *length as usize];
                    vhdx.file.write_at(*file_offset, &zeros).await.unwrap();
                }
            }
        }
        guard.complete().await.unwrap();
    }

    /// Helper: read data at a guest offset via the read path.
    async fn read_pattern<F: AsyncFile>(vhdx: &VhdxFile<F>, offset: u64, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        let mut ranges = Vec::new();
        let _guard = vhdx
            .resolve_read(offset, len as u32, &mut ranges)
            .await
            .unwrap();
        super::support::assert_read_coverage(&ranges, offset, len as u32);
        for range in &ranges {
            match range {
                crate::ReadRange::Data {
                    guest_offset,
                    file_offset,
                    length,
                } => {
                    let start = (*guest_offset - offset) as usize;
                    let end = start + *length as usize;
                    vhdx.file
                        .read_at(*file_offset, &mut buf[start..end])
                        .await
                        .unwrap();
                }
                crate::ReadRange::Zero {
                    guest_offset,
                    length,
                } => {
                    let start = (*guest_offset - offset) as usize;
                    let end = start + *length as usize;
                    buf[start..end].fill(0);
                }
                crate::ReadRange::Unmapped { .. } => {}
            }
        }
        buf
    }

    #[async_test]
    async fn open_writable_and_close(driver: DefaultDriver) {
        let file = create_test_vhdx_file(format::GB1).await;
        let vhdx = VhdxFile::open(file).writable(&driver).await.unwrap();

        // Verify the file is opened in writable mode with a log task.
        assert!(!vhdx.is_read_only());
        write_pattern(&vhdx, 0, 512, 0x61).await;
        assert_eq!(read_pattern(&vhdx, 0, 512).await, vec![0x61; 512]);

        // Close should succeed cleanly.
        vhdx.close().await.unwrap();
    }

    #[async_test]
    async fn open_writable_sets_log_guid(driver: DefaultDriver) {
        let file = create_test_vhdx_file(format::GB1).await;
        let vhdx = VhdxFile::open(file).writable(&driver).await.unwrap();

        // The file should have log_guid set (the header was written during open).
        // We verify by reading the header from the file.
        let mut buf = vec![0u8; format::HEADER_SIZE as usize];
        // Read both headers and check at least one has log_guid != 0.
        vhdx.file
            .read_at(format::HEADER_OFFSET_1, &mut buf)
            .await
            .unwrap();
        let h1 = format::Header::read_from_prefix(&buf).ok().map(|(h, _)| h);
        vhdx.file
            .read_at(format::HEADER_OFFSET_2, &mut buf)
            .await
            .unwrap();
        let h2 = format::Header::read_from_prefix(&buf).ok().map(|(h, _)| h);

        let has_log_guid = h1.as_ref().is_some_and(|h| h.log_guid != guid::Guid::ZERO)
            || h2.as_ref().is_some_and(|h| h.log_guid != guid::Guid::ZERO);
        assert!(has_log_guid, "log_guid should be set after open_writable");

        vhdx.close().await.unwrap();
    }

    #[async_test]
    async fn close_clears_log_guid(driver: DefaultDriver) {
        let file = create_test_vhdx_file(format::GB1).await;
        let vhdx = VhdxFile::open(file).writable(&driver).await.unwrap();
        let file_ref = vhdx.file.clone();

        // Close the file.
        vhdx.close().await.unwrap();

        // After close, both headers should have log_guid == ZERO
        // (at least the current one).
        let mut buf1 = vec![0u8; format::HEADER_SIZE as usize];
        file_ref
            .read_at(format::HEADER_OFFSET_1, &mut buf1)
            .await
            .unwrap();
        let mut buf2 = vec![0u8; format::HEADER_SIZE as usize];
        file_ref
            .read_at(format::HEADER_OFFSET_2, &mut buf2)
            .await
            .unwrap();

        use zerocopy::FromBytes as _;
        let h1 = format::Header::read_from_prefix(&buf1).ok().map(|(h, _)| h);
        let h2 = format::Header::read_from_prefix(&buf2).ok().map(|(h, _)| h);

        // The current header (highest sequence_number) should have ZERO log_guid.
        let current = match (&h1, &h2) {
            (Some(a), Some(b)) if b.sequence_number >= a.sequence_number => b,
            (Some(a), _) => a,
            (_, Some(b)) => b,
            _ => panic!("no valid headers"),
        };
        assert_eq!(current.log_guid, guid::Guid::ZERO);
    }

    #[async_test]
    async fn write_flush_close_reopen(driver: DefaultDriver) {
        let file = create_test_vhdx_file(format::GB1).await;

        // Open with log, write data, flush, close.
        let file_arc = {
            let vhdx = VhdxFile::open(file).writable(&driver).await.unwrap();
            write_pattern(&vhdx, 0, 4096, 0xAB).await;
            vhdx.flush().await.unwrap();
            let file_arc = vhdx.file.clone();
            vhdx.close().await.unwrap();
            file_arc
        };

        // Reopen (no log needed since we closed cleanly) and verify data.
        {
            let vhdx = VhdxFile::open(InMemoryFile::from_snapshot(file_arc.snapshot()))
                .read_only()
                .await
                .unwrap();
            let read_buf = read_pattern(&vhdx, 0, 4096).await;
            assert!(read_buf.iter().all(|&b| b == 0xAB));
        }
    }

    #[async_test]
    async fn close_then_reopen_is_clean(driver: DefaultDriver) {
        let file = create_test_vhdx_file(format::GB1).await;

        // Open with log, do nothing, close.
        let file_arc = {
            let vhdx = VhdxFile::open(file).writable(&driver).await.unwrap();
            let file_arc = vhdx.file.clone();
            vhdx.close().await.unwrap();
            file_arc
        };

        // Reopen — should succeed without log replay.
        let vhdx = VhdxFile::open(InMemoryFile::from_snapshot(file_arc.snapshot()))
            .read_only()
            .await
            .unwrap();
        assert!(vhdx.is_read_only());
    }

    // Test: Open read-only without supplying a task spawner.
    // Expected: Reads work and writes are rejected by the public API.
    #[async_test]
    async fn open_read_only_no_spawner() {
        let file = create_test_vhdx_file(format::GB1).await;
        let vhdx = VhdxFile::open(file).read_only().await.unwrap();
        assert!(vhdx.is_read_only());
        assert_eq!(read_pattern(&vhdx, 0, 512).await, vec![0; 512]);
        let mut ranges = Vec::new();
        let error = vhdx.resolve_write(0, 512, &mut ranges).await.err().unwrap();
        assert!(matches!(error.kind(), crate::VhdxIoErrorKind::ReadOnly));
    }

    // Test: Flush a write, then reopen the durable image without clean close.
    // Expected: Replay recovers the written payload without losing metadata.
    #[async_test]
    async fn flush_returns_fsn(driver: DefaultDriver) {
        let file = create_test_vhdx_file(format::GB1).await;
        let file = crate::tests::support::CrashTestFile::from_durable(file.snapshot());
        let vhdx = VhdxFile::open(file).writable(&driver).await.unwrap();

        // Write data to dirty some cache pages.
        write_pattern(&vhdx, 0, 4096, 0xEE).await;

        let before = vhdx.file.flush_count();
        vhdx.flush().await.unwrap();
        assert!(vhdx.file.flush_count() > before);
        let durable = vhdx.file.durable_snapshot();
        vhdx.abort().await;
        let reopened = VhdxFile::open(InMemoryFile::from_snapshot(durable))
            .allow_replay(true)
            .read_only()
            .await
            .unwrap();
        assert_eq!(read_pattern(&reopened, 0, 4096).await, vec![0xEE; 4096]);
    }

    mod async_file_contracts {
        use crate::tests::support::{InMemoryFile, IoInterceptor};
        use crate::{AsyncFile, AsyncFileExt};
        use pal_async::async_test;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use test_with_tracing::test;

        // Test: Zero ranges straddling the default writer's 64 KiB boundary.
        // Expected: Only the requested bytes change, including the final short write.
        #[async_test]
        async fn zero_range_preserves_neighbors_and_exact_length() {
            for len in [0, 1, 65_535, 65_536, 65_537, 131_079] {
                let original = vec![0xA7; len + 64];
                let file = InMemoryFile::from_snapshot(original.clone());
                file.zero_range(17, len as u64).await.unwrap();
                let mut expected = original;
                expected[17..17 + len].fill(0);
                assert_eq!(file.snapshot(), expected, "zero length {len}");
                assert_eq!(file.file_size().await.unwrap(), (len + 64) as u64);
            }
        }

        // Test: Fail the short second write of a multi-chunk zero operation.
        // Expected: The error is returned; completed bytes and all other bytes persist.
        #[async_test]
        async fn zero_range_stops_at_first_write_error() {
            struct FailSecondWrite(AtomicUsize);
            impl IoInterceptor for FailSecondWrite {
                fn before_write(&self, _: u64, _: &[u8]) -> std::io::Result<()> {
                    if self.0.fetch_add(1, Ordering::SeqCst) == 1 {
                        return Err(std::io::Error::other("second zero write failed"));
                    }
                    Ok(())
                }
            }
            let interceptor = Arc::new(FailSecondWrite(AtomicUsize::new(0)));
            let file = InMemoryFile::with_interceptor(0, interceptor.clone());
            let original = vec![0xA7; 131_103];
            file.write_at(0, &original).await.unwrap();
            interceptor.0.store(0, Ordering::SeqCst);
            let error = file.zero_range(7, 65_537).await.unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::Other);
            assert_eq!(error.to_string(), "second zero write failed");
            assert_eq!(interceptor.0.load(Ordering::SeqCst), 2);
            let mut expected = original;
            expected[7..65_543].fill(0);
            assert_eq!(file.snapshot(), expected);
        }
    }

    #[async_test]
    async fn multiple_writes_single_flush(driver: DefaultDriver) {
        let file = create_test_vhdx_file(format::GB1).await;
        let vhdx = VhdxFile::open(file).writable(&driver).await.unwrap();

        // Multiple writes at different offsets.
        write_pattern(&vhdx, 0, 4096, 0x11).await;
        write_pattern(&vhdx, 4096, 4096, 0x22).await;
        write_pattern(&vhdx, 8192, 4096, 0x33).await;

        // Single flush should handle all dirty pages.
        vhdx.flush().await.unwrap();
        let file_arc = vhdx.file.clone();
        vhdx.close().await.unwrap();

        // Reopen and verify.
        let vhdx2 = VhdxFile::open(InMemoryFile::from_snapshot(file_arc.snapshot()))
            .read_only()
            .await
            .unwrap();

        let buf0 = read_pattern(&vhdx2, 0, 4096).await;
        assert!(buf0.iter().all(|&b| b == 0x11), "first write mismatch");
        let buf1 = read_pattern(&vhdx2, 4096, 4096).await;
        assert!(buf1.iter().all(|&b| b == 0x22), "second write mismatch");
        let buf2 = read_pattern(&vhdx2, 8192, 4096).await;
        assert!(buf2.iter().all(|&b| b == 0x33), "third write mismatch");
    }

    /// Write to 200+ distinct data blocks, flush, close, reopen, and verify.
    ///
    /// This exercises the eager commit path: with 200+ distinct block writes
    /// the cache will accumulate more dirty BAT pages than `MAX_COMMIT_PAGES`,
    /// triggering automatic intermediate commits before the final flush.
    #[async_test]
    async fn large_write_survives_close_reopen(driver: DefaultDriver) {
        const BLOCK_COUNT: usize = 200;
        // Default block size is 2 MiB; place one 4 KiB write in each block.
        const BLOCK_SIZE: u64 = 2 * format::MB1;
        const WRITE_LEN: usize = 4096;

        let disk_size = BLOCK_SIZE * (BLOCK_COUNT as u64 + 1);
        let file = create_test_vhdx_file(disk_size).await;

        // Open with log, write a distinct pattern into each of 200 blocks.
        let file_arc = {
            let vhdx = VhdxFile::open(file).writable(&driver).await.unwrap();
            for i in 0..BLOCK_COUNT {
                let offset = i as u64 * BLOCK_SIZE;
                let pattern = (i & 0xFF) as u8;
                write_pattern(&vhdx, offset, WRITE_LEN, pattern).await;
            }
            vhdx.flush().await.unwrap();
            let file_arc = vhdx.file.clone();
            vhdx.close().await.unwrap();
            file_arc
        };

        // Reopen from snapshot and verify every block.
        {
            let vhdx = VhdxFile::open(InMemoryFile::from_snapshot(file_arc.snapshot()))
                .read_only()
                .await
                .unwrap();
            for i in 0..BLOCK_COUNT {
                let offset = i as u64 * BLOCK_SIZE;
                let expected = (i & 0xFF) as u8;
                let buf = read_pattern(&vhdx, offset, WRITE_LEN).await;
                assert!(
                    buf.iter().all(|&b| b == expected),
                    "block {} mismatch: expected 0x{:02X}, got 0x{:02X}",
                    i,
                    expected,
                    buf[0],
                );
            }
        }
    }

    /// After flush + close, all permits should have been released.
    /// Verifies the apply task releases permits (not commit).
    #[async_test]
    async fn permits_released_after_apply(driver: DefaultDriver) {
        let file = create_test_vhdx_file(format::GB1).await;
        let vhdx = VhdxFile::open(file).writable(&driver).await.unwrap();

        // Write to several distinct blocks so multiple BAT pages are dirtied.
        for i in 0..10u64 {
            let offset = i * 2 * format::MB1; // each in a different block
            write_pattern(&vhdx, offset, 4096, (i & 0xFF) as u8).await;
        }

        // Flush commits dirty pages → log → apply → permits released.
        vhdx.flush().await.unwrap();

        // Write 10 more blocks. If permits weren't released, this would
        // eventually block (deadlock). The fact that it completes proves
        // permits are flowing back from the apply task.
        for i in 10..20u64 {
            let offset = i * 2 * format::MB1;
            write_pattern(&vhdx, offset, 4096, (i & 0xFF) as u8).await;
        }
        vhdx.flush().await.unwrap();

        // Verify all data survived.
        for i in 0..20u64 {
            let offset = i * 2 * format::MB1;
            let expected = (i & 0xFF) as u8;
            let buf = read_pattern(&vhdx, offset, 4096).await;
            assert!(
                buf.iter().all(|&b| b == expected),
                "block {i} mismatch after permit recycling"
            );
        }

        vhdx.close().await.unwrap();
    }

    /// Pump many batches through the full pipeline, exceeding the log's
    /// circular buffer capacity. The log task must handle LogFull by
    /// waiting for the apply task to drain, advancing tails, and retrying.
    #[async_test]
    async fn many_commits_forward_progress(driver: DefaultDriver) {
        const BATCH_COUNT: usize = 20;
        const BLOCK_SIZE: u64 = 2 * format::MB1;

        let disk_size = BLOCK_SIZE * (BATCH_COUNT as u64 + 1);
        let file = create_test_vhdx_file(disk_size).await;
        let vhdx = VhdxFile::open(file).writable(&driver).await.unwrap();

        // Each iteration writes to a new block (dirtying its BAT page),
        // then flushes. This forces commit → log → apply for each batch.
        // With a 1 MiB log the circular buffer will fill up, exercising
        // the LogFull retry path in handle_commit.
        for i in 0..BATCH_COUNT {
            let offset = i as u64 * BLOCK_SIZE;
            let pattern = (i & 0xFF) as u8;
            write_pattern(&vhdx, offset, 4096, pattern).await;
            vhdx.flush().await.unwrap();
        }

        let file_arc = vhdx.file.clone();
        vhdx.close().await.unwrap();

        // Reopen read-only and verify every block.
        let vhdx2 = VhdxFile::open(InMemoryFile::from_snapshot(file_arc.snapshot()))
            .read_only()
            .await
            .unwrap();
        for i in 0..BATCH_COUNT {
            let offset = i as u64 * BLOCK_SIZE;
            let expected = (i & 0xFF) as u8;
            let buf = read_pattern(&vhdx2, offset, 4096).await;
            assert!(
                buf.iter().all(|&b| b == expected),
                "block {i} mismatch: expected 0x{expected:02X}, got 0x{:02X}",
                buf[0],
            );
        }
    }

    /// Stress test: pump a large number of writes through the pipeline
    /// without individual flushes, then flush once at the end. This
    /// exercises batch-full commit (automatic commits when dirty_count
    /// reaches MAX_COMMIT_PAGES) combined with the log task's LogFull
    /// retry and permit backpressure from the apply task.
    #[async_test]
    async fn log_pipeline_stress(driver: DefaultDriver) {
        const BLOCK_COUNT: usize = 500;
        const BLOCK_SIZE: u64 = 2 * format::MB1;
        const WRITE_LEN: usize = 4096;

        let disk_size = BLOCK_SIZE * (BLOCK_COUNT as u64 + 1);
        let file = create_test_vhdx_file(disk_size).await;
        let vhdx = VhdxFile::open(file).writable(&driver).await.unwrap();

        // Write to 500 distinct blocks without flushing. The cache will
        // trigger batch-full commits as dirty pages accumulate, and the
        // log task will hit LogFull and retry as the circular buffer
        // fills. The apply task must release permits to keep the
        // pipeline moving.
        for i in 0..BLOCK_COUNT {
            let offset = i as u64 * BLOCK_SIZE;
            let pattern = (i & 0xFF) as u8;
            write_pattern(&vhdx, offset, WRITE_LEN, pattern).await;
        }

        vhdx.flush().await.unwrap();
        let file_arc = vhdx.file.clone();
        vhdx.close().await.unwrap();

        // Reopen and verify.
        let vhdx2 = VhdxFile::open(InMemoryFile::from_snapshot(file_arc.snapshot()))
            .read_only()
            .await
            .unwrap();
        for i in 0..BLOCK_COUNT {
            let offset = i as u64 * BLOCK_SIZE;
            let expected = (i & 0xFF) as u8;
            let buf = read_pattern(&vhdx2, offset, WRITE_LEN).await;
            assert!(
                buf.iter().all(|&b| b == expected),
                "block {i} mismatch: expected 0x{expected:02X}, got 0x{:02X}",
                buf[0],
            );
        }
    }
}
