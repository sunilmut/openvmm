// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::AccessError;
use crate::GuestMemoryBackingError;
use crate::GuestMemoryError;
use crate::GuestMemoryErrorKind;
use crate::GuestMemoryOperation;
use crate::MemoryRead;
use crate::MemoryWrite;
use crate::PAGE_SIZE;
use crate::PageFaultError;
use crate::gpn_to_gpa;
use crate::ranges::AddressRange;
use crate::ranges::PagedRange;
use crate::ranges::PagedRanges;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::error::Error;
use core::sync::atomic::AtomicUsize;
use core::sync::atomic::Ordering;
use test_with_tracing::test;

const READ_SENTINEL: u8 = 0x55;
const WRITE_FILL_BYTE: u8 = 0x33;
const UNTOUCHED_BYTE: u8 = 0xff;
const FAULT_SENTINEL: u8 = 0xaa;
const FAULT_RANGE_START: u64 = 0x100;
const FAULT_RANGE_END: u64 = 0x200;
const FAULT_GPA: u64 = 0x180;
const FAIL_ONCE_GPA: u64 = 0x1234;
const HIGHEST_VALID_GPN: u64 = 0x000f_ffff_ffff_ffff;
const FIRST_INVALID_GPN: u64 = 0x0010_0000_0000_0000;
const HIGHEST_PAGE_GPA: u64 = 0xffff_ffff_ffff_f000;
const LAST_SAFE_BYTE_OFFSET: usize = PAGE_SIZE - 2;

fn collect_byte_addresses<'a>(
    ranges: PagedRanges<'a, impl Iterator<Item = PagedRange<'a>>>,
) -> Vec<u64> {
    ranges
        .paged_ranges()
        .flat_map(PagedRange::ranges)
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
        .into_iter()
        .flat_map(|range| range.start..range.end)
        .collect()
}

// Test: Read typed values and then consume the remaining byte stream.
// Expected: Reads advance by their byte lengths and return original bytes.
#[test]
fn sequential_reads_preserve_values_and_cursor() {
    let bytes = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let mut reader = bytes.as_slice();
    assert_eq!(reader.read_plain::<[u8; 2]>().unwrap(), [1, 2]);
    reader.skip(1).unwrap();
    assert_eq!(reader.read_n::<[u8; 2]>(2).unwrap(), [[4, 5], [6, 7]]);
    assert_eq!(reader.read_all().unwrap(), [8]);
    assert!(reader.read_all().unwrap().is_empty());
}

// Test: Attempt reads and skips beyond a slice, followed by a valid read.
// Expected: Failed operations leave output and read position unchanged.
#[test]
fn failed_slice_reads_do_not_consume_or_overwrite() {
    let mut reader = [1u8, 2].as_slice();
    let mut output = [READ_SENTINEL; 3];
    assert!(matches!(
        reader.read(&mut output),
        Err(AccessError::OutOfRange(2, 3))
    ));
    assert_eq!(output, [READ_SENTINEL; 3]);
    assert!(matches!(reader.skip(3), Err(AccessError::OutOfRange(2, 3))));
    assert!(reader.read_plain::<u32>().is_err());
    assert!(reader.read_n::<u32>(1).is_err());
    assert_eq!(reader.read_all().unwrap(), [1, 2]);
}

// Test: Cap a reader, reject oversized ops, and consume its exact budget.
// Expected: Limits clamp to available data and failed ops preserve bytes.
#[test]
fn limited_reads_enforce_the_remaining_budget() {
    let bytes = [1u8, 2, 3, 4, 5];
    let mut reader = MemoryRead::limit(bytes.as_slice(), 4);
    assert_eq!(reader.len(), 4);
    assert!(matches!(
        reader.read(&mut [0; 5]),
        Err(AccessError::OutOfRange(4, 5))
    ));
    assert!(matches!(reader.skip(5), Err(AccessError::OutOfRange(4, 5))));
    reader.skip(1).unwrap();
    assert_eq!(reader.read_all().unwrap(), [2, 3, 4]);
    assert_eq!(reader.len(), 0);
    assert_eq!(
        MemoryRead::limit(bytes.as_slice(), 20).read_all().unwrap(),
        bytes
    );
}

// Test: Write, fill, and zero adjacent regions through a slice writer.
// Expected: Operations advance without changing bytes outside their region.
#[test]
fn sequential_writes_fill_and_zero_the_requested_regions() {
    let mut bytes = [UNTOUCHED_BYTE; 8];
    let mut writer = bytes.as_mut_slice();
    writer.write(&[1, 2]).unwrap();
    MemoryWrite::fill(&mut writer, WRITE_FILL_BYTE, 2).unwrap();
    writer.zero(2).unwrap();
    assert_eq!(MemoryWrite::len(&writer), 2);
    writer.write(&[]).unwrap();
    assert_eq!(
        bytes,
        [
            1,
            2,
            WRITE_FILL_BYTE,
            WRITE_FILL_BYTE,
            0,
            0,
            UNTOUCHED_BYTE,
            UNTOUCHED_BYTE,
        ]
    );
}

// Test: Reject oversized writes and fills before accepting an exact write.
// Expected: Rejected operations change neither destination nor cursor.
#[test]
fn failed_slice_writes_are_non_destructive() {
    let mut bytes = [UNTOUCHED_BYTE; 2];
    {
        let mut writer = bytes.as_mut_slice();
        assert!(matches!(
            writer.write(&[1, 2, 3]),
            Err(AccessError::OutOfRange(2, 3))
        ));
        assert_eq!(MemoryWrite::len(&writer), 2);
    }
    assert_eq!(bytes, [UNTOUCHED_BYTE; 2]);
    {
        let mut writer = bytes.as_mut_slice();
        assert!(matches!(
            MemoryWrite::fill(&mut writer, 0, 3),
            Err(AccessError::OutOfRange(2, 3))
        ));
        assert_eq!(MemoryWrite::len(&writer), 2);
    }
    assert_eq!(bytes, [UNTOUCHED_BYTE; 2]);
    let mut writer = bytes.as_mut_slice();
    writer.write(&[3, 4]).unwrap();
    assert_eq!(bytes, [3, 4]);
}

// Test: Use a byte-limited writer with rejected, partial, and exact ops.
// Expected: Only capped bytes change and failed ops spend no budget.
#[test]
fn limited_writes_protect_the_tail() {
    let mut bytes = [UNTOUCHED_BYTE; 7];
    let mut writer = MemoryWrite::limit(bytes.as_mut_slice(), 4);
    assert!(matches!(
        writer.write(&[0; 5]),
        Err(AccessError::OutOfRange(4, 5))
    ));
    assert!(matches!(
        writer.fill(0, 5),
        Err(AccessError::OutOfRange(4, 5))
    ));
    assert_eq!(writer.len(), 4);
    writer.write(&[1, 2]).unwrap();
    writer.fill(3, 2).unwrap();
    assert_eq!(writer.len(), 0);
    assert_eq!(
        bytes,
        [1, 2, 3, 3, UNTOUCHED_BYTE, UNTOUCHED_BYTE, UNTOUCHED_BYTE]
    );
    MemoryWrite::limit(bytes.as_mut_slice(), 20)
        .zero(7)
        .unwrap();
    assert_eq!(bytes, [0; 7]);
}

// Test: Split an unaligned range and then skip and truncate its tail.
// Expected: Iterated addresses retain page offsets and drop discarded bytes.
#[test]
fn range_splitting_and_trimming_preserve_guest_addresses() {
    let gpns = [4, 5, 9];
    let range = PagedRange::new(100, 2 * PAGE_SIZE, &gpns).unwrap();
    let (head, mut tail) = range.split(PAGE_SIZE - 100);
    assert_eq!(
        head.ranges().next().unwrap().unwrap(),
        AddressRange::from(16484..20480)
    );
    tail.skip(10);
    tail.truncate(20);
    assert_eq!(tail.offset(), 10);
    assert_eq!(tail.gpns(), [5]);
    assert_eq!(
        tail.ranges().next().unwrap().unwrap(),
        AddressRange::from(20490..20510)
    );
    let (empty, entire) = range.try_split(0).unwrap();
    assert!(empty.is_empty());
    assert_eq!(entire.len(), range.len());
    assert!(range.try_split(range.len() + 1).is_none());
    assert!(range.try_subrange(range.len(), 1).is_none());
    assert!(range.try_subrange(range.len() + 1, 0).is_none());
    assert!(PagedRange::empty().ranges().next().is_none());
}

// Test: Split exactly at the range end and take a page-crossing subrange.
// Expected: The end split is empty and the subrange reports both guest pages.
#[test]
fn checked_ranges_handle_end_and_page_boundaries() {
    let range = PagedRange::new(10, PAGE_SIZE + 20, &[4, 9]).unwrap();
    let (head, tail) = range.try_split(range.len()).unwrap();
    assert_eq!(head.len(), range.len());
    assert!(tail.is_empty());
    let middle = range.subrange(PAGE_SIZE - 20, 30);
    assert_eq!(middle.offset(), PAGE_SIZE - 10);
    assert_eq!(middle.gpns(), [4, 9]);
    let ranges = middle.ranges().collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(
        ranges,
        [
            AddressRange::from(20470..20480),
            AddressRange::from(36864..36884)
        ]
    );
    assert_eq!(ranges[0].len(), 10);
    assert!(!ranges[0].is_empty());
    assert!(AddressRange::from(4..4).is_empty());
}

// Test: Ask for an out-of-bounds subrange.
// Expected: Checked subrange panics with an invalid-subrange message.
#[test]
#[should_panic(expected = "invalid subrange")]
fn invalid_subrange_panics() {
    PagedRange::empty().subrange(0, 1);
}

// Test: Iterate a page number that cannot be represented as a guest address.
// Expected: Iteration returns an invalid-GPN error instead of wrapping.
#[test]
fn invalid_guest_page_reports_an_error() {
    let gpns = [u64::MAX / PAGE_SIZE as u64 + 1];
    assert!(gpn_to_gpa(gpns[0]).is_err());
    let range = PagedRange::new(0, 1, &gpns).unwrap();
    let err = range.ranges().next().unwrap().unwrap_err();
    let backing = GuestMemoryBackingError::gpn(err);
    let error = GuestMemoryError::new(
        &Arc::from("test"),
        None,
        GuestMemoryOperation::Read,
        backing,
    );
    assert_eq!(error.kind(), GuestMemoryErrorKind::OutOfRange);
    assert_eq!(
        error.to_string(),
        "guest memory 'test': read error: failed to access memory"
    );
}

// Test: Skip across a range boundary before truncating a discontiguous buffer.
// Expected: Iteration includes only the retained addresses, in logical order.
#[test]
fn multiple_ranges_skip_across_discontiguous_pages() {
    let first = PagedRange::new(20, 10, &[3]).unwrap();
    let second = PagedRange::new(40, 30, &[8]).unwrap();
    let mut ranges = PagedRanges::new([first, second]);
    ranges.skip(15);
    ranges.truncate(5);
    let result = ranges
        .paged_ranges()
        .flat_map(|r| r.ranges())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(result, [AddressRange::from(32813..32818)]);
}

// Test: Wrap memory failures with ranges and precise fault addresses.
// Expected: Diagnostics keep operation, error kind, and underlying source.
#[test]
fn memory_errors_preserve_fault_context() {
    let name = Arc::from("ram");
    for (range, gpa, suffix) in [
        (
            Some(FAULT_RANGE_START..FAULT_RANGE_END),
            FAULT_RANGE_START,
            "0x100-0x200",
        ),
        (
            Some(FAULT_RANGE_START..FAULT_RANGE_END),
            FAULT_GPA,
            "0x100-0x200 at 0x180",
        ),
        (None, FAULT_GPA, "memory at 0x180"),
    ] {
        let error = GuestMemoryError::new(
            &name,
            range,
            GuestMemoryOperation::Write,
            GuestMemoryBackingError::new(GuestMemoryErrorKind::VtlProtected, gpa, "protected"),
        );
        assert_eq!(error.kind(), GuestMemoryErrorKind::VtlProtected);
        assert_eq!(
            error.to_string(),
            alloc::format!("guest memory 'ram': write error: failed to access {suffix}")
        );
        assert_eq!(error.source().unwrap().to_string(), "protected");
    }
}

// Test: Report failures for each memory operation via the public error type.
// Expected: Diagnostics name the failed operation and keep the root cause.
#[test]
fn memory_errors_identify_each_operation() {
    for (op, text) in [
        (GuestMemoryOperation::Read, "read"),
        (GuestMemoryOperation::Fill, "fill"),
        (GuestMemoryOperation::CompareExchange, "compare exchange"),
        (GuestMemoryOperation::Lock, "lock"),
        (GuestMemoryOperation::Subrange, "subrange"),
        (GuestMemoryOperation::Probe, "probe"),
    ] {
        let error = GuestMemoryError::new(
            &Arc::from("ram"),
            None,
            op,
            GuestMemoryBackingError::other(0, "backing failed"),
        );
        assert_eq!(error.kind(), GuestMemoryErrorKind::Other);
        assert!(
            error
                .to_string()
                .contains(&alloc::format!(": {text} error:"))
        );
        let access = AccessError::from(error);
        assert_eq!(
            access.source().unwrap().source().unwrap().to_string(),
            "backing failed"
        );
    }
}

#[derive(Debug)]
struct OwnedFault(Arc<AtomicUsize>);

impl core::fmt::Display for OwnedFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("owned fault")
    }
}

impl Error for OwnedFault {}

impl Drop for OwnedFault {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

// Test: Move explicit and uncategorized page-fault errors into access errors.
// Expected: Category and root cause survive wrapping, and the final error owns
//       the root cause until it is dropped exactly once.
#[test]
fn page_fault_errors_retain_their_reason() {
    for kind in [GuestMemoryErrorKind::NotShared, GuestMemoryErrorKind::Other] {
        let drops = Arc::new(AtomicUsize::new(0));
        let fault = OwnedFault(drops.clone());
        let fault = if kind == GuestMemoryErrorKind::Other {
            PageFaultError::other(fault)
        } else {
            PageFaultError::new(kind, fault)
        };
        let error = GuestMemoryError::new(
            &Arc::from("ram"),
            Some(FAULT_RANGE_START..FAULT_RANGE_END),
            GuestMemoryOperation::Read,
            GuestMemoryBackingError {
                gpa: FAULT_GPA,
                kind: fault.kind,
                err: fault.err,
            },
        );
        assert_eq!(error.kind(), kind);
        let access = AccessError::from(error);
        assert_eq!(
            access.source().unwrap().source().unwrap().to_string(),
            "owned fault"
        );
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        drop(access);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    }
}

fn expected_scatter_gather_gpas(page: u64) -> [u64; 12] {
    [
        5 * page - 2,
        5 * page - 1,
        9 * page,
        9 * page + 1,
        12 * page + 7,
        12 * page + 8,
        12 * page + 9,
        2 * page - 1,
        7 * page,
        7 * page + 1,
        7 * page + 2,
        7 * page + 3,
    ]
}

// Test: Apply successive skips and every valid truncation to a scatter/gather
//       buffer with empty segments, page crossings, and independent offsets.
// Expected: Every retained window yields exactly its original guest addresses,
//       without including gaps or losing bytes at segment and page boundaries.
#[test]
fn scatter_gather_windows_preserve_the_logical_byte_sequence() {
    let segments = [
        PagedRange::empty(),
        PagedRange::new(PAGE_SIZE - 2, 4, &[4, 9]).unwrap(),
        PagedRange::empty(),
        PagedRange::new(7, 3, &[12]).unwrap(),
        PagedRange::new(PAGE_SIZE - 1, 5, &[1, 7]).unwrap(),
        PagedRange::empty(),
    ];
    let expected = expected_scatter_gather_gpas(PAGE_SIZE as u64);
    for start in 0..=expected.len() {
        for len in 0..=expected.len() - start {
            let mut ranges = PagedRanges::new(segments);
            ranges.skip(start / 2);
            ranges.skip(start - start / 2);
            ranges.truncate(len);
            assert_eq!(
                collect_byte_addresses(ranges),
                expected[start..start + len],
                "start={start}, len={len}"
            );
        }
    }
}

// Reject the first access without modifying the backing; subsequent accesses
// delegate to the ordinary slice implementation.
struct FailOnce<T> {
    inner: T,
    fail: bool,
}

impl<T> FailOnce<T> {
    fn check_access(&mut self) -> Result<(), AccessError> {
        if core::mem::take(&mut self.fail) {
            Err(AccessError::Memory(GuestMemoryError::new(
                &Arc::from("faulting backing"),
                None,
                GuestMemoryOperation::Probe,
                GuestMemoryBackingError::new(
                    GuestMemoryErrorKind::VtlProtected,
                    FAIL_ONCE_GPA,
                    "access denied",
                ),
            )))
        } else {
            Ok(())
        }
    }
}

impl<T: MemoryRead> MemoryRead for FailOnce<T> {
    fn read(&mut self, data: &mut [u8]) -> Result<&mut Self, AccessError> {
        self.check_access()?;
        self.inner.read(data)?;
        Ok(self)
    }

    fn skip(&mut self, len: usize) -> Result<&mut Self, AccessError> {
        self.check_access()?;
        self.inner.skip(len)?;
        Ok(self)
    }

    fn len(&self) -> usize {
        self.inner.len()
    }
}

impl<T: MemoryWrite> MemoryWrite for FailOnce<T> {
    fn write(&mut self, data: &[u8]) -> Result<(), AccessError> {
        self.check_access()?;
        self.inner.write(data)
    }

    fn fill(&mut self, val: u8, len: usize) -> Result<(), AccessError> {
        self.check_access()?;
        self.inner.fill(val, len)
    }

    fn len(&self) -> usize {
        self.inner.len()
    }
}

// Test: Read or skip via nested limits when an otherwise valid access fails.
// Expected: Backing error propagates, neither cap is spent, failed read leaves
//       output untouched, and a retry receives all permitted bytes.
#[test]
fn limited_reads_preserve_budget_after_backing_errors() {
    for skip in [false, true] {
        let backing = FailOnce {
            inner: [1, 2, 3, 4, 5].as_slice(),
            fail: true,
        };
        let mut reader = MemoryRead::limit(MemoryRead::limit(backing, 4), 3);
        let mut output = [FAULT_SENTINEL; 2];
        let result = if skip {
            reader.skip(2)
        } else {
            reader.read(&mut output)
        };
        let Err(AccessError::Memory(error)) = result else {
            panic!("expected the backing failure");
        };
        assert_eq!(error.kind(), GuestMemoryErrorKind::VtlProtected);
        assert_eq!(error.source().unwrap().to_string(), "access denied");
        assert_eq!(output, [FAULT_SENTINEL; 2]);
        assert_eq!(reader.len(), 3);
        assert_eq!(reader.read_all().unwrap(), [1, 2, 3]);
        assert_eq!(reader.len(), 0);
    }
}

// Test: Write or fill through nested limits when an allowed access fails.
// Expected: The original error is retained, retry has the whole cap, and
//       bytes outside the smaller cap remain untouched.
#[test]
fn limited_writes_preserve_budget_after_backing_errors() {
    for fill in [false, true] {
        let mut bytes = [FAULT_SENTINEL; 5];
        {
            let backing = FailOnce {
                inner: bytes.as_mut_slice(),
                fail: true,
            };
            let mut writer = MemoryWrite::limit(MemoryWrite::limit(backing, 4), 3);
            let result = if fill {
                writer.fill(UNTOUCHED_BYTE, 2)
            } else {
                writer.write(&[UNTOUCHED_BYTE; 2])
            };
            let Err(AccessError::Memory(error)) = result else {
                panic!("expected the backing failure");
            };
            assert_eq!(error.kind(), GuestMemoryErrorKind::VtlProtected);
            assert_eq!(error.source().unwrap().to_string(), "access denied");
            assert_eq!(writer.len(), 3);
            writer.write(&[1, 2, 3]).unwrap();
            assert_eq!(writer.len(), 0);
            assert!(matches!(
                writer.write(&[9]),
                Err(AccessError::OutOfRange(0, 1))
            ));
        }
        assert_eq!(bytes, [1, 2, 3, FAULT_SENTINEL, FAULT_SENTINEL]);
    }
}

// Test: Convert the highest representable page and iterate its last safe byte,
//       then reject page numbers requiring more than 64 address bits.
// Expected: High address bits are preserved and invalid GPNs never wrap.
#[test]
fn high_guest_page_conversion_preserves_address_bits() {
    assert_eq!(gpn_to_gpa(HIGHEST_VALID_GPN).unwrap(), HIGHEST_PAGE_GPA);
    let gpns = [HIGHEST_VALID_GPN];
    let range = PagedRange::new(LAST_SAFE_BYTE_OFFSET, 1, &gpns).unwrap();
    assert_eq!(
        range.ranges().collect::<Result<Vec<_>, _>>().unwrap(),
        [AddressRange::from(
            (HIGHEST_PAGE_GPA + LAST_SAFE_BYTE_OFFSET as u64)..u64::MAX
        )]
    );
    for gpn in [FIRST_INVALID_GPN, u64::MAX] {
        assert_eq!(
            gpn_to_gpa(gpn).unwrap_err().to_string(),
            alloc::format!("invalid guest page number {gpn:#x}")
        );
    }
}
