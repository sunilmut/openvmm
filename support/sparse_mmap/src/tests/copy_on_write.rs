// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests for copy-on-write file mappings.

use crate::SparseMapping;
use crate::SparseMappingError;
use crate::new_mappable_from_file_copy_on_write;
use std::io::Read;
use std::io::Seek;
use std::io::Write;
use test_with_tracing::test;

// Test: Attempt each fault-aware write operation on a read-only private view.
// Expected: Writes return memory errors and preserve the original file bytes.
#[test]
fn copy_on_write_read_only_view_rejects_writes() {
    let page_size = SparseMapping::page_size();
    let original = vec![0xa5; page_size];
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(&original).unwrap();
    let mappable = new_mappable_from_file_copy_on_write(&file).unwrap();
    let mapping = SparseMapping::new(page_size).unwrap();
    mapping
        .map_file_copy_on_write(0, page_size, &mappable, 0, false)
        .unwrap();

    let mut bytes = vec![0; page_size];
    mapping.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, original);
    assert!(matches!(
        mapping.write_at(0, &[0]),
        Err(SparseMappingError::Memory(_))
    ));
    assert!(matches!(
        mapping.write_volatile(0, &0u64),
        Err(SparseMappingError::Memory(_))
    ));
    assert!(matches!(
        mapping.fill_at(0, 0, page_size),
        Err(SparseMappingError::Memory(_))
    ));
    mapping.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, original);
}

// Test: Write every private page through a view of a read-only file handle.
// Expected: The file and a newly created view retain the original contents.
#[test]
fn copy_on_write_file_mapping_does_not_modify_file() {
    let page_size = SparseMapping::page_size();
    let mapping_size = page_size * 16;
    let original = (0..mapping_size)
        .map(|offset| (offset / page_size) as u8)
        .collect::<Vec<_>>();
    let mut artifact = tempfile::NamedTempFile::new().unwrap();
    artifact.write_all(&original).unwrap();
    artifact.as_file().sync_all().unwrap();
    let mut file = std::fs::File::open(artifact.path()).unwrap();

    let mappable = new_mappable_from_file_copy_on_write(&file).unwrap();
    let mapping = SparseMapping::new(mapping_size).unwrap();
    mapping
        .map_file_copy_on_write(0, mapping_size, &mappable, 0, true)
        .unwrap();
    mapping.fill_at(0, 0xa5, mapping_size).unwrap();

    let mut mapped_bytes = vec![0; mapping_size];
    mapping.read_at(0, &mut mapped_bytes).unwrap();
    assert_eq!(mapped_bytes, vec![0xa5; mapping_size]);
    drop(mapping);

    file.rewind().unwrap();
    let mut file_bytes = Vec::new();
    file.read_to_end(&mut file_bytes).unwrap();
    assert_eq!(file_bytes, original);

    let mappable = new_mappable_from_file_copy_on_write(&file).unwrap();
    let mapping = SparseMapping::new(mapping_size).unwrap();
    mapping
        .map_file_copy_on_write(0, mapping_size, &mappable, 0, true)
        .unwrap();
    let mut remapped_bytes = vec![0; mapping_size];
    mapping.read_at(0, &mut remapped_bytes).unwrap();
    assert_eq!(remapped_bytes, original);
}

// Test: Pass a private-view file offset beyond the signed Unix offset range.
// Expected: Mapping fails with InvalidInput.
#[cfg(unix)]
#[test]
fn copy_on_write_file_mapping_rejects_out_of_range_file_offset() {
    let page_size = SparseMapping::page_size();
    let file = tempfile::tempfile().unwrap();
    file.set_len(page_size as u64).unwrap();

    let mappable = new_mappable_from_file_copy_on_write(&file).unwrap();
    let mapping = SparseMapping::new(page_size).unwrap();
    let err = mapping
        .map_file_copy_on_write(0, page_size, &mappable, i64::MAX as u64 + 1, false)
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

/// Maps a zero-filled file of `pages` pages as a writable copy-on-write view
/// and fills the view with `0xa5`, so every page is a private copy.
fn written_copy_on_write_view(pages: usize) -> SparseMapping {
    let len = SparseMapping::page_size() * pages;
    let file = tempfile::tempfile().unwrap();
    file.set_len(len as u64).unwrap();
    let mappable = new_mappable_from_file_copy_on_write(&file).unwrap();
    let mapping = SparseMapping::new(len).unwrap();
    mapping
        .map_file_copy_on_write(0, len, &mappable, 0, true)
        .unwrap();
    mapping.fill_at(0, 0xa5, len).unwrap();
    mapping
}

/// Asserts that the private writes of [`written_copy_on_write_view`] are still
/// visible in the page at `offset`.
fn assert_private_page(mapping: &SparseMapping, offset: usize) {
    let page_size = SparseMapping::page_size();
    let mut bytes = vec![0; page_size];
    mapping.read_at(offset, &mut bytes).unwrap();
    assert_eq!(bytes, vec![0xa5; page_size]);
}

/// Checks the result of unmapping or mapping over part of a written
/// copy-on-write view: Windows cannot unmap part of a view, so it refuses
/// rather than discarding the private pages of the rest of the view.
fn check_partial_result(result: std::io::Result<()>) {
    if cfg!(windows) {
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::Unsupported);
    } else {
        result.unwrap();
    }
}

// Test: Unmap the middle of a private view containing written pages.
// Expected: Unix removes it, Windows refuses, and the other private pages survive.
#[test]
fn copy_on_write_partial_unmap_keeps_private_writes() {
    let page_size = SparseMapping::page_size();
    let mapping = written_copy_on_write_view(3);

    check_partial_result(mapping.unmap(page_size, page_size));
    assert_private_page(&mapping, 0);
    assert_private_page(&mapping, page_size * 2);

    mapping.unmap(0, page_size * 3).unwrap();
}

// Test: Replace the first page of a written private view with anonymous memory.
// Expected: Unix replaces it, Windows refuses, and the other private page survives.
#[test]
fn copy_on_write_partial_replace_keeps_private_writes() {
    let page_size = SparseMapping::page_size();
    let mapping = written_copy_on_write_view(2);

    check_partial_result(mapping.alloc(0, page_size));
    assert_private_page(&mapping, page_size);
}

// Test: Split a read-only view, then raise part of a view to write-copy.
// Expected: Only the read-only view may be split without losing private pages.
#[cfg(windows)]
#[test]
fn copy_on_write_split_follows_write_copy_protection() {
    use windows_sys::Win32::System::Memory::PAGE_WRITECOPY;

    let page_size = SparseMapping::page_size();
    let file = tempfile::tempfile().unwrap();
    file.set_len(page_size as u64 * 2).unwrap();
    let mappable = new_mappable_from_file_copy_on_write(&file).unwrap();
    let mapping = SparseMapping::new(page_size * 2).unwrap();

    // A read-only view holds no private pages, so it can be split.
    mapping
        .map_file_copy_on_write(0, page_size * 2, &mappable, 0, false)
        .unwrap();
    mapping.unmap(0, page_size).unwrap();

    // Raising part of a view to copy-on-write keeps the whole view together.
    mapping
        .map_file_copy_on_write(0, page_size * 2, &mappable, 0, false)
        .unwrap();
    mapping
        .protect(page_size, page_size, PAGE_WRITECOPY)
        .unwrap();
    let err = mapping.unmap(0, page_size).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
}

// Test: Create private views at a nonzero file offset, close source handles
//       and mutate each view independently.
// Expected: Both retain independent writes after handle/view drops while the
//       complete backing file stays unchanged.
#[test]
fn nonzero_offset_private_views_outlive_handles_and_remain_independent() {
    let page_size = SparseMapping::page_size();
    let file_offset = page_size * 16;
    let mut original = vec![0x11; file_offset + page_size * 2];
    original[file_offset..file_offset + page_size].fill(0x33);
    original[file_offset + page_size..].fill(0x77);
    let (mut file, path) = tempfile::NamedTempFile::new().unwrap().into_parts();
    file.write_all(&original).unwrap();
    let mappable = new_mappable_from_file_copy_on_write(&file).unwrap();
    let first = SparseMapping::new(page_size).unwrap();
    let second = SparseMapping::new(page_size).unwrap();
    for mapping in [&first, &second] {
        mapping
            .map_file_copy_on_write(0, page_size, &mappable, file_offset as u64, true)
            .unwrap();
    }
    drop(mappable);
    drop(file);

    let mut bytes = vec![0; page_size];
    first.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, vec![0x33; page_size]);
    first.fill_at(0, 0xa5, page_size).unwrap();
    second.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, vec![0x33; page_size]);
    second.fill_at(0, 0x5a, page_size).unwrap();
    first.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, vec![0xa5; page_size]);
    drop(first);
    second.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, vec![0x5a; page_size]);
    let mut file_bytes = Vec::new();
    std::fs::File::open(&path)
        .unwrap()
        .read_to_end(&mut file_bytes)
        .unwrap();
    assert_eq!(file_bytes, original);
}

// Test: Unmap and restore a whole private view after both views acquire writes.
// Expected: The restored view reads original file bytes, the peer keeps its
//       private writes, and the complete backing file stays unchanged.
#[test]
fn whole_view_remap_discards_only_its_private_writes() {
    let granularity = SparseMapping::page_size().max(0x10000);
    let original = [0x12, 0x34, 0x56]
        .into_iter()
        .flat_map(|byte| vec![byte; granularity])
        .collect::<Vec<_>>();
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(&original).unwrap();
    let mappable = new_mappable_from_file_copy_on_write(&file).unwrap();
    let first = SparseMapping::new(granularity).unwrap();
    let peer = SparseMapping::new(granularity).unwrap();
    for mapping in [&first, &peer] {
        mapping
            .map_file_copy_on_write(0, granularity, &mappable, granularity as u64, true)
            .unwrap();
    }
    first.fill_at(0, 0xa5, granularity).unwrap();
    peer.fill_at(0, 0x5a, granularity).unwrap();
    first.unmap(0, granularity).unwrap();
    first
        .map_file_copy_on_write(0, granularity, &mappable, granularity as u64, true)
        .unwrap();
    drop(mappable);
    let mut bytes = vec![0xff; granularity];
    first.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, vec![0x34; granularity]);
    first.write_at(granularity - 2, &[0xab, 0xcd]).unwrap();
    let mut expected = vec![0x34; granularity];
    expected[granularity - 2..].copy_from_slice(&[0xab, 0xcd]);
    first.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, expected);
    peer.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, vec![0x5a; granularity]);
    drop(first);
    peer.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, vec![0x5a; granularity]);
    file.rewind().unwrap();
    let mut file_bytes = Vec::new();
    file.read_to_end(&mut file_bytes).unwrap();
    assert_eq!(file_bytes, original);
}
