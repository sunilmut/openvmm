// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Public VMRS memory streaming, padding and source failure behavior.

use hvdef::HV_PAGE_SIZE;
use hvs_file::reader::HvsFileReader;
use hyperv_dump::GuestMemoryReader;
use hyperv_dump::PartitionStateBuilder;
use hyperv_dump::ProcessorArch;
use hyperv_dump::VmrsWriter;
use memory_range::MemoryRange;
use std::io;
use std::io::Cursor;
use test_with_tracing::test;

const DATA_BLOCK_SIZE: u64 = 1024 * 1024;
const DATA_BLOCK_PAGES: u64 = DATA_BLOCK_SIZE / HV_PAGE_SIZE;
const HIGH_GPA: u64 = 0x1_0000_2000;
const LOW_RANGE_FILL: u8 = 0x5c;
const HIGH_RANGE_FILL: u8 = 0xa7;
const FIRST_BLOCK_FILL: u8 = 0x38;
const META_PAGE_COUNT_OFFSET: usize = 8;
const META_MBP_INDEX_START_OFFSET: usize = 16;
const META_GPA_INDEX_START_OFFSET: usize = 24;

struct MappedRangeReader<'a> {
    ranges: &'a [(MemoryRange, u8)],
    max_chunk: usize,
}

impl GuestMemoryReader for MappedRangeReader<'_> {
    fn read_gpa(&mut self, gpa: u64, buf: &mut [u8]) -> io::Result<()> {
        let end = gpa.checked_add(buf.len() as u64).unwrap();
        assert!(buf.len() <= self.max_chunk);
        for &(range, fill) in self.ranges {
            if gpa >= range.start() && end <= range.end() {
                buf.fill(fill);
                return Ok(());
            }
        }
        Err(io::Error::other("read outside declared guest RAM"))
    }
}

fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn write_vmrs_ranges(ranges: &[(MemoryRange, u8)]) -> HvsFileReader<Cursor<Vec<u8>>> {
    let partition = PartitionStateBuilder::new(ProcessorArch::X64).finish();
    let mut writer = VmrsWriter::new(Cursor::new(Vec::new())).unwrap();
    for &(range, _) in ranges {
        writer.add_memory_range(range);
    }
    let mut mem = MappedRangeReader {
        ranges,
        max_chunk: DATA_BLOCK_SIZE as usize,
    };
    HvsFileReader::open(writer.finish(&partition, &mut mem).unwrap()).unwrap()
}

// Test: Stream a full block plus a page, followed by a disjoint high-GPA page.
// Expected: Both partial RAM blocks retain full uncompressed block size with
//           the populated prefix followed by a zero-padded tail.
#[test]
fn partial_blocks_are_zero_padded() {
    let low_range = MemoryRange::new(0..DATA_BLOCK_SIZE + HV_PAGE_SIZE);
    let high_range = MemoryRange::new(HIGH_GPA..HIGH_GPA + HV_PAGE_SIZE);
    let mut reader =
        write_vmrs_ranges(&[(low_range, LOW_RANGE_FILL), (high_range, HIGH_RANGE_FILL)]);
    assert_eq!(
        reader.read_array("/savedstate/RamBlock0").unwrap(),
        vec![LOW_RANGE_FILL; DATA_BLOCK_SIZE as usize]
    );
    for (index, fill) in [(1, LOW_RANGE_FILL), (2, HIGH_RANGE_FILL)] {
        let data = reader
            .read_array(&format!("/savedstate/RamBlock{index}"))
            .unwrap();
        assert_eq!(data.len(), DATA_BLOCK_SIZE as usize);
        assert_eq!(data[..HV_PAGE_SIZE as usize], [fill; HV_PAGE_SIZE as usize]);
        assert!(data[HV_PAGE_SIZE as usize..].iter().all(|&b| b == 0));
    }
}

// Test: Write a range ending in a partial block, then a disjoint high-GPA page.
// Expected: Metadata records exact page counts and high GPA while advancing the
//           next range's MBP start past two full block slots.
#[test]
fn next_range_after_partial_block_uses_full_block_slots() {
    let low_range = MemoryRange::new(0..DATA_BLOCK_SIZE + HV_PAGE_SIZE);
    let high_range = MemoryRange::new(HIGH_GPA..HIGH_GPA + HV_PAGE_SIZE);
    let mut reader =
        write_vmrs_ranges(&[(low_range, LOW_RANGE_FILL), (high_range, HIGH_RANGE_FILL)]);
    let first = reader.read_array("/savedstate/RamMemoryBlock0").unwrap();
    let second = reader.read_array("/savedstate/RamMemoryBlock1").unwrap();
    assert_eq!(
        read_u64_le(&first, META_PAGE_COUNT_OFFSET),
        DATA_BLOCK_PAGES + 1
    );
    assert_eq!(read_u64_le(&first, META_MBP_INDEX_START_OFFSET), 0);
    assert_eq!(read_u64_le(&second, META_PAGE_COUNT_OFFSET), 1);
    assert_eq!(
        read_u64_le(&second, META_MBP_INDEX_START_OFFSET),
        2 * DATA_BLOCK_PAGES
    );
    assert_eq!(
        read_u64_le(&second, META_GPA_INDEX_START_OFFSET),
        HIGH_GPA / HV_PAGE_SIZE
    );
}

struct FaultingReader {
    ok_gpa: u64,
    fill: u8,
    error_kind: io::ErrorKind,
    message: &'static str,
}

impl GuestMemoryReader for FaultingReader {
    fn read_gpa(&mut self, gpa: u64, buf: &mut [u8]) -> io::Result<()> {
        if gpa == self.ok_gpa {
            buf.fill(self.fill);
            return Ok(());
        }
        Err(io::Error::new(self.error_kind, self.message))
    }
}

// Test: Fail guest-memory access after a successful streamed block.
// Expected: Dump completion fails with the memory source's error instead of
//           silently substituting zeroes or acknowledging a complete dump.
#[test]
fn midstream_guest_memory_error_fails_dump_completion() {
    let partition = PartitionStateBuilder::new(ProcessorArch::X64).finish();
    let mut writer = VmrsWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.add_memory_range(MemoryRange::new(0..2 * DATA_BLOCK_SIZE));
    let mut mem = FaultingReader {
        ok_gpa: 0,
        fill: FIRST_BLOCK_FILL,
        error_kind: io::ErrorKind::UnexpectedEof,
        message: "unreadable guest page",
    };
    let error = writer.finish(&partition, &mut mem).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert!(error.to_string().contains("unreadable guest page"));
}
