// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::support::InMemoryFile;
use crate::{
    AsyncFileExt, CreateParams, ReadRange, TrimMode, TrimRequest, VhdxFile, VhdxIoErrorKind,
    WriteRange,
};
use pal_async::{DefaultDriver, async_test};
use test_with_tracing::test;

// Test: Reject misaligned, out-of-bounds and overflowing I/O on a written image.
// Expected: Public error kinds distinguish alignment from bounds; rejected
//       requests preserve the whole file, identity and caller-owned ranges.
#[async_test]
async fn invalid_io_preserves_image_and_output(driver: DefaultDriver) {
    for sector in [512u32, 4096] {
        for (offset, len, unaligned) in [
            (1, sector, true),
            (0, sector - 1, true),
            (8 * 1024 * 1024, sector, false),
            (u64::MAX - u64::from(sector - 1), sector, false),
        ] {
            let file = InMemoryFile::new(0);
            crate::create(
                &file,
                &mut CreateParams {
                    disk_size: 8 * 1024 * 1024,
                    logical_sector_size: sector,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            let image = VhdxFile::open(file).writable(&driver).await.unwrap();
            // A first write may update header identities before validation.
            // Establish that documented gate with real data, then test rejection.
            let mut seed = Vec::new();
            let guard = image.resolve_write(0, sector, &mut seed).await.unwrap();
            for range in seed {
                let (offset, length, value) = match range {
                    WriteRange::Data {
                        file_offset,
                        length,
                        ..
                    } => (file_offset, length, 0x51),
                    WriteRange::Zero {
                        file_offset,
                        length,
                    } => (file_offset, length, 0),
                };
                image
                    .file
                    .write_at(offset, &vec![value; length as usize])
                    .await
                    .unwrap();
            }
            guard.complete().await.unwrap();
            image.flush().await.unwrap();
            let before = image.file.snapshot();
            let identity = image.data_write_guid();
            let mut reads = vec![ReadRange::Zero {
                guest_offset: 42,
                length: 17,
            }];
            let mut writes = vec![WriteRange::Zero {
                file_offset: 42,
                length: 17,
            }];
            let original_reads = reads.clone();
            let original_writes = writes.clone();
            let read_error = image
                .resolve_read(offset, len, &mut reads)
                .await
                .err()
                .expect("invalid read accepted");
            let write_error = image
                .resolve_write(offset, len, &mut writes)
                .await
                .err()
                .expect("invalid write accepted");
            for error in [read_error, write_error] {
                assert!(matches!(
                    (error.kind(), unaligned),
                    (VhdxIoErrorKind::InvalidInput, true) | (VhdxIoErrorKind::InvalidSector, false)
                ));
            }
            assert_eq!(reads, original_reads);
            assert_eq!(writes, original_writes);
            assert_eq!(image.data_write_guid(), identity);
            assert_eq!(image.file.snapshot(), before);
            image.close().await.unwrap();
        }
    }
}

// Test: Resolve zero-length requests at an unaligned overflowing address.
// Expected: Both operations succeed without appending ranges or changing bytes.
#[async_test]
async fn zero_length_io_has_no_side_effects(driver: DefaultDriver) {
    let (file, _) = InMemoryFile::create_test_vhdx(8 * 1024 * 1024).await;
    let image = VhdxFile::open(file).writable(&driver).await.unwrap();
    let before = image.file.snapshot();
    let identity = image.data_write_guid();
    let mut reads = Vec::new();
    let mut writes = Vec::new();
    drop(image.resolve_read(u64::MAX, 0, &mut reads).await.unwrap());
    image
        .resolve_write(u64::MAX, 0, &mut writes)
        .await
        .unwrap()
        .complete()
        .await
        .unwrap();
    assert!(reads.is_empty());
    assert!(writes.is_empty());
    assert_eq!(image.data_write_guid(), identity);
    assert_eq!(image.file.snapshot(), before);
    image.close().await.unwrap();
}

// Test: Trim with and without the public data-identity suppression option.
// Expected: Both images read as zero; only the ordinary trim changes identity,
//       and clean reopen preserves the selected identity.
#[async_test]
async fn trim_identity_option_survives_reopen(driver: DefaultDriver) {
    let (file, _) = InMemoryFile::create_test_vhdx(8 * 1024 * 1024).await;
    let original = file.snapshot();
    for skip in [false, true] {
        let image = VhdxFile::open(InMemoryFile::from_snapshot(original.clone()))
            .writable(&driver)
            .await
            .unwrap();
        let before = image.data_write_guid();
        image
            .trim(TrimRequest::new(TrimMode::Zero, 0, 1024 * 1024).skip_write_guid_change(skip))
            .await
            .unwrap();
        let after = image.data_write_guid();
        assert_eq!(after == before, skip);
        assert_ne!(after, guid::Guid::ZERO);
        let file = image.file.clone();
        image.close().await.unwrap();
        let reopened = VhdxFile::open(InMemoryFile::from_snapshot(file.snapshot()))
            .read_only()
            .await
            .unwrap();
        assert_eq!(reopened.data_write_guid(), after);
        let mut ranges = Vec::new();
        let _guard = reopened.resolve_read(0, 512, &mut ranges).await.unwrap();
        assert_eq!(
            ranges,
            vec![ReadRange::Zero {
                guest_offset: 0,
                length: 512,
            }]
        );
    }
    assert_eq!(file.snapshot(), original);
}
