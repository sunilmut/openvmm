// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Public I/O bounds, trim identity, and AsyncFile contract unit tests.

use super::support::InMemoryFile;
use super::support::IoInterceptor;
use crate::AsyncFile;
use crate::AsyncFileExt;
use crate::CreateParams;
use crate::ReadRange;
use crate::TrimMode;
use crate::TrimRequest;
use crate::VhdxFile;
use crate::VhdxIoErrorKind;
use crate::WriteRange;
use pal_async::DefaultDriver;
use pal_async::async_test;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use test_with_tracing::test;

async fn seed_written_image(driver: &DefaultDriver, sector: u32) -> VhdxFile<InMemoryFile> {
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
    let image = VhdxFile::open(file).writable(driver).await.unwrap();
    // Establish initial header write identity before testing rejection.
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
    image
}

async fn check_invalid_io_case(
    driver: &DefaultDriver,
    sector: u32,
    offset: u64,
    len: u32,
    unaligned: bool,
) {
    let image = seed_written_image(driver, sector).await;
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
    let orig_reads = reads.clone();
    let orig_writes = writes.clone();
    let r_err = image
        .resolve_read(offset, len, &mut reads)
        .await
        .err()
        .unwrap();
    let w_err = image
        .resolve_write(offset, len, &mut writes)
        .await
        .err()
        .unwrap();
    for err in [r_err, w_err] {
        assert!(matches!(
            (err.kind(), unaligned),
            (VhdxIoErrorKind::InvalidInput, true) | (VhdxIoErrorKind::InvalidSector, false)
        ));
    }
    assert_eq!(reads, orig_reads);
    assert_eq!(writes, orig_writes);
    assert_eq!(image.data_write_guid(), identity);
    assert_eq!(image.file.snapshot(), before);
    image.close().await.unwrap();
}

// Test: Reject misaligned, out-of-bounds, and overflowing I/O requests.
// Expected: Error kinds distinguish alignment from bounds; state stays intact.
#[async_test]
async fn invalid_io_preserves_image_and_output(driver: DefaultDriver) {
    for sector in [512u32, 4096] {
        for (offset, len, unaligned) in [
            (1, sector, true),
            (0, sector - 1, true),
            (8 * 1024 * 1024, sector, false),
            (u64::MAX - u64::from(sector - 1), sector, false),
        ] {
            check_invalid_io_case(&driver, sector, offset, len, unaligned).await;
        }
    }
}

// Test: Resolve zero-length I/O at an unaligned overflowing address.
// Expected: Both succeed with no ranges appended and no file changes.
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

async fn check_trim_identity(driver: &DefaultDriver, original: &[u8], skip: bool) {
    let image = VhdxFile::open(InMemoryFile::from_snapshot(original.to_vec()))
        .writable(driver)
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

// Test: Trim with and without suppressing the data-write GUID update.
// Expected: Both read as zero, GUID update follows the option across reopen.
#[async_test]
async fn trim_identity_option_survives_reopen(driver: DefaultDriver) {
    let (file, _) = InMemoryFile::create_test_vhdx(8 * 1024 * 1024).await;
    let original = file.snapshot();
    for skip in [false, true] {
        check_trim_identity(&driver, &original, skip).await;
    }
    assert_eq!(file.snapshot(), original);
}

// Test: Zero ranges straddling the default writer's 64 KiB chunk boundary.
// Expected: Only requested bytes become zero, preserving neighbors and size.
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

// Test: Fail the short second write of a multi-chunk zero_range operation.
// Expected: Error propagates while first chunk is zeroed and neighbors persist.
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
