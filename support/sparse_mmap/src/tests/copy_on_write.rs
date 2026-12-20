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

#[test]
fn copy_on_write_partial_unmap_keeps_private_writes() {
    let page_size = SparseMapping::page_size();
    let mapping = written_copy_on_write_view(3);

    check_partial_result(mapping.unmap(page_size, page_size));
    assert_private_page(&mapping, 0);
    assert_private_page(&mapping, page_size * 2);

    mapping.unmap(0, page_size * 3).unwrap();
}

#[test]
fn copy_on_write_partial_replace_keeps_private_writes() {
    let page_size = SparseMapping::page_size();
    let mapping = written_copy_on_write_view(2);

    check_partial_result(mapping.alloc(0, page_size));
    assert_private_page(&mapping, page_size);
}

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

const WINDOWS_ALLOC_GRANULARITY: usize = 0x10000;
const NONZERO_OFFSET_PAGES: usize = 16;
const COW_PREFIX_FILL: u8 = 0x11;
const COW_TARGET_FILL: u8 = 0x33;
const COW_SUFFIX_FILL: u8 = 0x77;
const REMAP_PAGE_PATTERNS: [u8; 3] = [0x12, 0x34, 0x56];
const PRIVATE_WRITE_FIRST: u8 = 0xa5;
const PRIVATE_WRITE_SECOND: u8 = 0x5a;
const TAIL_PATCH: [u8; 2] = [0xab, 0xcd];

fn read_mapping_bytes(mapping: &SparseMapping) -> Vec<u8> {
    let mut bytes = vec![0xff; mapping.len()];
    mapping.read_at(0, &mut bytes).unwrap();
    bytes
}

fn assert_mapping_filled(mapping: &SparseMapping, byte: u8) {
    assert_eq!(read_mapping_bytes(mapping), vec![byte; mapping.len()]);
}

fn read_all_file_bytes(file: &mut std::fs::File) -> Vec<u8> {
    file.rewind().unwrap();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    bytes
}

fn map_two_private_views(
    mappable: &crate::Mappable,
    len: usize,
    file_offset: u64,
) -> (SparseMapping, SparseMapping) {
    let first = SparseMapping::new(len).unwrap();
    let second = SparseMapping::new(len).unwrap();
    for mapping in [&first, &second] {
        mapping
            .map_file_copy_on_write(0, len, mappable, file_offset, true)
            .unwrap();
    }
    (first, second)
}

// Test: Create private views at a nonzero file offset, close source handles,
// and mutate each view independently.
// Expected: Both retain independent writes after handle and view drops while
// the complete backing file stays unchanged.
#[test]
fn nonzero_offset_private_views_outlive_handles_and_remain_independent() {
    let page = SparseMapping::page_size();
    let file_offset = page * NONZERO_OFFSET_PAGES;
    let mut original = vec![COW_PREFIX_FILL; file_offset + page * 2];
    original[file_offset..file_offset + page].fill(COW_TARGET_FILL);
    original[file_offset + page..].fill(COW_SUFFIX_FILL);
    let (mut file, path) = tempfile::NamedTempFile::new().unwrap().into_parts();
    file.write_all(&original).unwrap();
    let mappable = new_mappable_from_file_copy_on_write(&file).unwrap();
    let (first, second) = map_two_private_views(&mappable, page, file_offset as u64);
    drop((mappable, file));

    assert_mapping_filled(&first, COW_TARGET_FILL);
    first.fill_at(0, PRIVATE_WRITE_FIRST, page).unwrap();
    assert_mapping_filled(&second, COW_TARGET_FILL);
    second.fill_at(0, PRIVATE_WRITE_SECOND, page).unwrap();
    assert_mapping_filled(&first, PRIVATE_WRITE_FIRST);
    drop(first);
    assert_mapping_filled(&second, PRIVATE_WRITE_SECOND);
    let mut reopened = std::fs::File::open(&path).unwrap();
    assert_eq!(read_all_file_bytes(&mut reopened), original);
}

// Test: Unmap and restore a whole private view after both views acquire
// private writes.
// Expected: The restored view sees original file bytes, the peer keeps its
// private writes, and the complete backing file stays unchanged.
#[test]
fn whole_view_remap_discards_only_its_private_writes() {
    let unit = SparseMapping::page_size().max(WINDOWS_ALLOC_GRANULARITY);
    let original: Vec<u8> = REMAP_PAGE_PATTERNS
        .into_iter()
        .flat_map(|byte| vec![byte; unit])
        .collect();
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(&original).unwrap();
    let mappable = new_mappable_from_file_copy_on_write(&file).unwrap();
    let (first, peer) = map_two_private_views(&mappable, unit, unit as u64);
    first.fill_at(0, PRIVATE_WRITE_FIRST, unit).unwrap();
    peer.fill_at(0, PRIVATE_WRITE_SECOND, unit).unwrap();
    first.unmap(0, unit).unwrap();
    first
        .map_file_copy_on_write(0, unit, &mappable, unit as u64, true)
        .unwrap();
    drop(mappable);

    assert_mapping_filled(&first, REMAP_PAGE_PATTERNS[1]);
    first
        .write_at(unit - TAIL_PATCH.len(), &TAIL_PATCH)
        .unwrap();
    let mut expected = vec![REMAP_PAGE_PATTERNS[1]; unit];
    expected[unit - TAIL_PATCH.len()..].copy_from_slice(&TAIL_PATCH);
    assert_eq!(read_mapping_bytes(&first), expected);
    assert_mapping_filled(&peer, PRIVATE_WRITE_SECOND);
    drop(first);
    assert_mapping_filled(&peer, PRIVATE_WRITE_SECOND);
    assert_eq!(read_all_file_bytes(&mut file), original);
}
