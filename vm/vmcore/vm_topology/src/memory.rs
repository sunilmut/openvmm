// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tools to the compute guest memory layout.

use memory_range::MemoryRange;
use memory_range::subtract_ranges;
use thiserror::Error;

const PAGE_SIZE: u64 = 4096;
const FOUR_GB: u64 = 0x1_0000_0000;

/// Represents a page-aligned byte range of memory, with additional metadata.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "mesh", derive(mesh_protobuf::Protobuf))]
#[cfg_attr(feature = "inspect", derive(inspect::Inspect))]
pub struct MemoryRangeWithNode {
    /// The memory range.
    pub range: MemoryRange,
    /// The virtual NUMA node the range belongs to.
    pub vnode: u32,
}

impl core::fmt::Display for MemoryRangeWithNode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}({})", self.range, self.vnode)
    }
}

/// Describes the memory layout of a guest.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "inspect", derive(inspect::Inspect))]
pub struct MemoryLayout {
    #[cfg_attr(feature = "inspect", inspect(with = "inspect_ranges_with_metadata"))]
    ram: Vec<MemoryRangeWithNode>,
    #[cfg_attr(feature = "inspect", inspect(with = "inspect_ranges"))]
    mmio: Vec<MemoryRange>,
    #[cfg_attr(feature = "inspect", inspect(with = "inspect_ranges"))]
    pci_ecam: Vec<MemoryRange>,
    #[cfg_attr(feature = "inspect", inspect(with = "inspect_ranges"))]
    pci_mmio: Vec<MemoryRange>,
    /// The RAM range used by VTL2. This is not present in any of the stats
    /// above.
    vtl2_range: Option<MemoryRange>,
}

#[cfg(feature = "inspect")]
fn inspect_ranges(ranges: &[MemoryRange]) -> impl '_ + inspect::Inspect {
    inspect::iter_by_key(ranges.iter().map(|range| {
        (
            range.to_string(),
            inspect::adhoc(|i| {
                i.respond().hex("length", range.len());
            }),
        )
    }))
}

#[cfg(feature = "inspect")]
fn inspect_ranges_with_metadata(ranges: &[MemoryRangeWithNode]) -> impl '_ + inspect::Inspect {
    inspect::iter_by_key(ranges.iter().map(|range| {
        (
            range.range.to_string(),
            inspect::adhoc(|i| {
                i.respond()
                    .hex("length", range.range.len())
                    .hex("vnode", range.vnode);
            }),
        )
    }))
}

/// Memory layout creation error.
#[derive(Debug, Error)]
pub enum Error {
    /// Invalid memory size.
    #[error("invalid memory size")]
    BadSize,
    /// Invalid per-NUMA-node memory size.
    #[error("invalid NUMA node memory size")]
    BadNumaSize,
    /// Empty NUMA memory sizes.
    #[error("empty NUMA memory sizes")]
    EmptyNumaSizes,
    /// Invalid MMIO gap configuration.
    #[error("invalid MMIO gap configuration")]
    BadMmioGaps,
    /// Invalid memory ranges.
    #[error("invalid memory or MMIO ranges")]
    BadMemoryRanges,
    /// VTL2 range is below the end of ram, and overlaps.
    #[error("vtl2 range is below end of ram")]
    Vtl2RangeBeforeEndOfRam,
}

fn validate_ranges(ranges: &[MemoryRange]) -> Result<(), Error> {
    validate_ranges_core(ranges, |x| x)
}

fn validate_ranges_with_metadata(ranges: &[MemoryRangeWithNode]) -> Result<(), Error> {
    validate_ranges_core(ranges, |x| &x.range)
}

/// Ensures everything in a list of ranges is non-empty, in order, and
/// non-overlapping.
fn validate_ranges_core<T>(ranges: &[T], getter: impl Fn(&T) -> &MemoryRange) -> Result<(), Error> {
    if ranges.iter().any(|x| getter(x).is_empty())
        || !ranges.array_windows().all(|[x, y]| {
            let x = getter(x);
            let y = getter(y);
            x <= y && !x.overlaps(y)
        })
    {
        return Err(Error::BadMemoryRanges);
    }

    Ok(())
}

/// The type backing an address.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum AddressType {
    /// The address describes ram.
    Ram,
    /// The address describes mmio.
    Mmio,
    /// The address describes PCI ECAM.
    PciEcam,
    /// The address describes PCI MMIO.
    PciMmio,
}

impl MemoryLayout {
    /// Makes a new memory layout for a guest with `ram_size` bytes of memory
    /// and MMIO gaps at the locations specified by `gaps`.
    ///
    /// `ram_size` must be a multiple of the page size. Each mmio and device
    /// reserved gap must be non-empty, and the gaps must be in order and
    /// non-overlapping.
    ///
    /// `vtl2_range` describes a range of memory reserved for VTL2.
    /// It is not reported in ram.
    ///
    /// All RAM is assigned to NUMA node 0.
    pub fn new(
        ram_size: u64,
        mmio_gaps: &[MemoryRange],
        pci_ecam_gaps: &[MemoryRange],
        pci_mmio_gaps: &[MemoryRange],
        vtl2_range: Option<MemoryRange>,
    ) -> Result<Self, Error> {
        if ram_size == 0 || ram_size & (PAGE_SIZE - 1) != 0 {
            return Err(Error::BadSize);
        }
        Self::new_with_numa(
            &[ram_size],
            mmio_gaps,
            pci_ecam_gaps,
            pci_mmio_gaps,
            vtl2_range,
        )
    }

    /// Like [`Self::new()`], but distributes RAM across NUMA nodes according
    /// to the per-node sizes in `numa_mem_sizes`.
    ///
    /// `numa_mem_sizes[i]` is the number of RAM bytes for vnode `i`.
    /// Each size must be page-aligned and non-zero. The sum of all sizes
    /// is the total guest RAM.
    ///
    /// RAM is placed sequentially around MMIO gaps, filling each node's
    /// budget in order. When a node's budget is exhausted mid-chunk,
    /// the chunk is split and the next node continues from that address.
    pub fn new_with_numa(
        numa_mem_sizes: &[u64],
        mmio_gaps: &[MemoryRange],
        pci_ecam_gaps: &[MemoryRange],
        pci_mmio_gaps: &[MemoryRange],
        vtl2_range: Option<MemoryRange>,
    ) -> Result<Self, Error> {
        if numa_mem_sizes.is_empty() {
            return Err(Error::EmptyNumaSizes);
        }

        for &size in numa_mem_sizes {
            if size == 0 || size & (PAGE_SIZE - 1) != 0 {
                return Err(Error::BadNumaSize);
            }
        }

        let ram_size: u64 = numa_mem_sizes
            .iter()
            .try_fold(0u64, |acc, &s| acc.checked_add(s))
            .ok_or(Error::BadSize)?;

        validate_ranges(mmio_gaps)?;
        validate_ranges(pci_ecam_gaps)?;
        validate_ranges(pci_mmio_gaps)?;

        let mut combined_gaps = mmio_gaps
            .iter()
            .chain(pci_ecam_gaps)
            .chain(pci_mmio_gaps)
            .copied()
            .collect::<Vec<_>>();
        combined_gaps.sort();
        validate_ranges(&combined_gaps)?;

        let available = subtract_ranges(
            [MemoryRange::new(0..MemoryRange::MAX_ADDRESS)],
            combined_gaps,
        );

        // Distribute RAM across NUMA nodes, filling available ranges in order.
        let mut ram = Vec::new();
        let mut remaining = ram_size;
        let mut node_idx = 0;
        let mut node_remaining = numa_mem_sizes[0];

        for range in available {
            let range_size = remaining.min(range.len());
            let mut offset = 0;

            while offset < range_size {
                if node_remaining == 0 {
                    node_idx += 1;
                    node_remaining = *numa_mem_sizes
                        .get(node_idx)
                        .expect("node budget exhausted before all RAM placed");
                }

                let piece = (range_size - offset).min(node_remaining);
                let start = range.start() + offset;
                ram.push(MemoryRangeWithNode {
                    range: MemoryRange::new(start..start + piece),
                    vnode: node_idx as u32,
                });
                offset += piece;
                node_remaining -= piece;
            }

            remaining -= range_size;

            if remaining == 0 {
                break;
            }
        }

        Self::build(
            ram,
            mmio_gaps.to_vec(),
            pci_ecam_gaps.to_vec(),
            pci_mmio_gaps.to_vec(),
            vtl2_range,
        )
    }

    /// Makes a new memory layout for a guest with the given mmio gaps and
    /// memory ranges.
    ///
    /// `memory` and `gaps` ranges must be in sorted order and non-overlapping,
    /// and describe page aligned ranges.
    pub fn new_from_ranges(
        memory: &[MemoryRangeWithNode],
        gaps: &[MemoryRange],
    ) -> Result<Self, Error> {
        validate_ranges_with_metadata(memory)?;
        validate_ranges(gaps)?;
        Self::build(memory.to_vec(), gaps.to_vec(), vec![], vec![], None)
    }

    /// Makes a new memory layout from already-resolved RAM and fixed ranges.
    ///
    /// Each individual range must be non-empty, but the lists themselves may
    /// be empty (e.g. no PCIe root complexes means empty PCI ECAM/MMIO
    /// vectors). Ranges within each list must be sorted and non-overlapping.
    /// MMIO gaps may contain empty placeholder ranges to preserve positional
    /// indexing (e.g. `mmio()[0]` = low, `mmio()[1]` = high); empty entries
    /// are ignored during validation. The combined layout is also validated
    /// for overlaps, including the optional VTL2 range.
    pub fn new_from_resolved_ranges(
        ram: Vec<MemoryRangeWithNode>,
        mmio_gaps: Vec<MemoryRange>,
        pci_ecam_gaps: Vec<MemoryRange>,
        pci_mmio_gaps: Vec<MemoryRange>,
        vtl2_range: Option<MemoryRange>,
    ) -> Result<Self, Error> {
        validate_ranges_with_metadata(&ram)?;
        // MMIO gaps may include empty placeholders for positional indexing;
        // validate only the non-empty entries.
        let non_empty_mmio: Vec<_> = mmio_gaps
            .iter()
            .copied()
            .filter(|r| !r.is_empty())
            .collect();
        validate_ranges(&non_empty_mmio)?;
        validate_ranges(&pci_ecam_gaps)?;
        validate_ranges(&pci_mmio_gaps)?;

        Self::build(ram, mmio_gaps, pci_ecam_gaps, pci_mmio_gaps, vtl2_range)
    }

    /// Builds the memory layout.
    ///
    /// `ram` must already be known to be sorted.
    fn build(
        ram: Vec<MemoryRangeWithNode>,
        mmio: Vec<MemoryRange>,
        pci_ecam: Vec<MemoryRange>,
        pci_mmio: Vec<MemoryRange>,
        vtl2_range: Option<MemoryRange>,
    ) -> Result<Self, Error> {
        // Filter out empty placeholder ranges before validation and overlap
        // checks — they carry no physical meaning and exist only for
        // positional indexing in the stored mmio vector.
        let mut all_ranges = ram
            .iter()
            .map(|x| &x.range)
            .chain(&mmio)
            .chain(&vtl2_range)
            .chain(&pci_ecam)
            .chain(&pci_mmio)
            .copied()
            .filter(|r| !r.is_empty())
            .collect::<Vec<_>>();

        all_ranges.sort();
        validate_ranges(&all_ranges)?;

        if all_ranges.array_windows().any(|[x, y]| x.overlaps(y)) {
            return Err(Error::BadMemoryRanges);
        }

        let last_ram_entry = ram.last().ok_or(Error::BadMemoryRanges)?;
        let end_of_ram = last_ram_entry.range.end();

        if let Some(range) = vtl2_range {
            if range.start() < end_of_ram {
                return Err(Error::Vtl2RangeBeforeEndOfRam);
            }
        }

        Ok(Self {
            ram,
            mmio,
            pci_ecam,
            pci_mmio,
            vtl2_range,
        })
    }

    /// The MMIO gap ranges.
    pub fn mmio(&self) -> &[MemoryRange] {
        &self.mmio
    }

    /// The populated RAM ranges. This does not include the vtl2_range.
    pub fn ram(&self) -> &[MemoryRangeWithNode] {
        &self.ram
    }

    /// A special memory range for VTL2, if any. This memory range is treated
    /// like RAM, but is only used to hold VTL2 and is located above ram and
    /// mmio.
    pub fn vtl2_range(&self) -> Option<MemoryRange> {
        self.vtl2_range
    }

    /// The total RAM size in bytes. This is not contiguous.
    pub fn ram_size(&self) -> u64 {
        self.ram.iter().map(|r| r.range.len()).sum()
    }

    /// One past the last byte of RAM.
    pub fn end_of_ram(&self) -> u64 {
        // always at least one RAM range
        self.ram.last().expect("mmio set").range.end()
    }

    /// The ending RAM address below 4GB.
    ///
    /// Returns None if there is no RAM mapped below 4GB.
    pub fn max_ram_below_4gb(&self) -> Option<u64> {
        Some(
            self.ram
                .iter()
                .rev()
                .find(|r| r.range.end() < FOUR_GB)?
                .range
                .end(),
        )
    }

    /// One past the last byte of RAM, MMIO, PCI ECAM, or PCI MMIO.
    pub fn end_of_layout(&self) -> u64 {
        [
            self.mmio
                .iter()
                .filter(|r| !r.is_empty())
                .map(|r| r.end())
                .max()
                .unwrap_or(0),
            self.end_of_ram(),
            self.pci_ecam.last().map(|r| r.end()).unwrap_or(0),
            self.pci_mmio.last().map(|r| r.end()).unwrap_or(0),
        ]
        .into_iter()
        .max()
        .unwrap()
    }

    /// Probe a given address to see if it is in the memory layout described by
    /// `self`. Returns the [`AddressType`] of the address if it is in the
    /// layout.
    ///
    /// This does not check the vtl2_range.
    pub fn probe_address(&self, address: u64) -> Option<AddressType> {
        let ranges = self
            .ram
            .iter()
            .map(|r| (&r.range, AddressType::Ram))
            .chain(self.mmio.iter().map(|r| (r, AddressType::Mmio)))
            .chain(self.pci_ecam.iter().map(|r| (r, AddressType::PciEcam)))
            .chain(self.pci_mmio.iter().map(|r| (r, AddressType::PciMmio)));

        for (range, address_type) in ranges {
            if range.contains_addr(address) {
                return Some(address_type);
            }
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    const GB: u64 = 1024 * MB;
    const TB: u64 = 1024 * GB;

    // Test: Build resolved RAM/MMIO/ECAM/PCI MMIO ranges with a positional empty MMIO placeholder and an isolated VTL2 range.
    // Expected: Stored indices remain intact; half-open address boundaries classify exactly, VTL2 is excluded from probing/RAM totals, and the highest fixed range determines layout end.
    #[test]
    fn resolved_placeholders_preserve_indices_and_half_open_address_classes() {
        let empty = MemoryRange::new(0..0);
        let layout = MemoryLayout::new_from_resolved_ranges(
            vec![MemoryRangeWithNode {
                range: MemoryRange::new(MB..2 * MB),
                vnode: 7,
            }],
            vec![empty, MemoryRange::new(3 * MB..4 * MB)],
            vec![MemoryRange::new(5 * MB..6 * MB)],
            vec![MemoryRange::new(7 * MB..8 * MB)],
            Some(MemoryRange::new(9 * MB..10 * MB)),
        )
        .unwrap();
        assert_eq!(layout.mmio(), &[empty, MemoryRange::new(3 * MB..4 * MB)]);
        assert_eq!(layout.ram()[0].vnode, 7);
        assert_eq!(layout.ram_size(), MB);
        assert_eq!(layout.end_of_ram(), 2 * MB);
        assert_eq!(layout.max_ram_below_4gb(), Some(2 * MB));
        assert_eq!(layout.end_of_layout(), 8 * MB);
        assert_eq!(layout.vtl2_range(), Some(MemoryRange::new(9 * MB..10 * MB)));
        for (start, kind) in [
            (MB, AddressType::Ram),
            (3 * MB, AddressType::Mmio),
            (5 * MB, AddressType::PciEcam),
            (7 * MB, AddressType::PciMmio),
        ] {
            assert_eq!(layout.probe_address(start - 1), None);
            assert_eq!(layout.probe_address(start), Some(kind));
            assert_eq!(layout.probe_address(start + MB - 1), Some(kind));
            assert_eq!(layout.probe_address(start + MB), None);
        }
        assert_eq!(layout.probe_address(0), None);
        assert_eq!(layout.probe_address(9 * MB), None);
        let high_only = MemoryLayout::new_from_ranges(
            &[MemoryRangeWithNode {
                range: MemoryRange::new(4 * GB..5 * GB),
                vnode: 1,
            }],
            &[],
        )
        .unwrap();
        assert_eq!(high_only.max_ram_below_4gb(), None);
    }

    // Test: Compare RAM ending one page below 4 GiB with RAM ending exactly at that exclusive boundary.
    // Expected: Every byte in both half-open ranges is below 4 GiB, so their reported ending addresses are retained.
    // IGNORED: Confirmed pre-existing exclusive-end bug; production changes
    //       require separate authorization. Passing coverage excludes this.
    #[test]
    #[ignore = "product bug: max_ram_below_4gb excludes RAM ending exactly at 4 GiB"]
    fn ram_ending_at_four_gib_is_still_ram_below_four_gib() {
        for end in [4 * GB - 4096, 4 * GB] {
            let layout = MemoryLayout::new_from_ranges(
                &[MemoryRangeWithNode {
                    range: MemoryRange::new(0..end),
                    vnode: 0,
                }],
                &[],
            )
            .unwrap();
            assert_eq!(layout.probe_address(end - 1), Some(AddressType::Ram));
            assert_eq!(layout.probe_address(end), None);
            assert_eq!(layout.max_ram_below_4gb(), Some(end));
        }
    }

    // Test: Construct a large RAM layout from sizes and from explicit extents.
    // Expected: Both constructors preserve exact RAM, MMIO and end addresses.
    #[test]
    fn layout() {
        let mmio = &[
            MemoryRange::new(GB..2 * GB),
            MemoryRange::new(3 * GB..4 * GB),
        ];
        let ram = &[
            MemoryRangeWithNode {
                range: MemoryRange::new(0..GB),
                vnode: 0,
            },
            MemoryRangeWithNode {
                range: MemoryRange::new(2 * GB..3 * GB),
                vnode: 0,
            },
            MemoryRangeWithNode {
                range: MemoryRange::new(4 * GB..TB + 2 * GB),
                vnode: 0,
            },
        ];

        let layout = MemoryLayout::new(TB, mmio, &[], &[], None).unwrap();
        assert_eq!(
            layout.ram(),
            &[
                MemoryRangeWithNode {
                    range: MemoryRange::new(0..GB),
                    vnode: 0
                },
                MemoryRangeWithNode {
                    range: MemoryRange::new(2 * GB..3 * GB),
                    vnode: 0
                },
                MemoryRangeWithNode {
                    range: MemoryRange::new(4 * GB..TB + 2 * GB),
                    vnode: 0
                },
            ]
        );
        assert_eq!(layout.mmio(), mmio);
        assert_eq!(layout.ram_size(), TB);
        assert_eq!(layout.end_of_ram(), TB + 2 * GB);
        assert_eq!(layout.end_of_layout(), TB + 2 * GB);

        let layout = MemoryLayout::new_from_ranges(ram, mmio).unwrap();
        assert_eq!(
            layout.ram(),
            &[
                MemoryRangeWithNode {
                    range: MemoryRange::new(0..GB),
                    vnode: 0
                },
                MemoryRangeWithNode {
                    range: MemoryRange::new(2 * GB..3 * GB),
                    vnode: 0
                },
                MemoryRangeWithNode {
                    range: MemoryRange::new(4 * GB..TB + 2 * GB),
                    vnode: 0
                },
            ]
        );
        assert_eq!(layout.mmio(), mmio);
        assert_eq!(layout.ram_size(), TB);
        assert_eq!(layout.end_of_ram(), TB + 2 * GB);
        assert_eq!(layout.end_of_layout(), TB + 2 * GB);
    }

    // Test: Supply misaligned sizes, unsorted ranges and cross-class overlaps.
    // Expected: Constructors reject each invalid layout.
    #[test]
    fn bad_layout() {
        MemoryLayout::new(TB + 1, &[], &[], &[], None).unwrap_err();
        let mmio = &[
            MemoryRange::new(3 * GB..4 * GB),
            MemoryRange::new(GB..2 * GB),
        ];
        MemoryLayout::new(TB, mmio, &[], &[], None).unwrap_err();

        MemoryLayout::new_from_ranges(&[], mmio).unwrap_err();

        let ram = &[MemoryRangeWithNode {
            range: MemoryRange::new(0..GB),
            vnode: 0,
        }];
        MemoryLayout::new_from_ranges(ram, mmio).unwrap_err();

        let ram = &[MemoryRangeWithNode {
            range: MemoryRange::new(0..GB + MB),
            vnode: 0,
        }];
        let mmio = &[
            MemoryRange::new(GB..2 * GB),
            MemoryRange::new(3 * GB..4 * GB),
        ];
        MemoryLayout::new_from_ranges(ram, mmio).unwrap_err();

        let mmio = &[
            MemoryRange::new(GB..2 * GB),
            MemoryRange::new(3 * GB..4 * GB),
        ];
        let pci_ecam = &[MemoryRange::new(GB..GB + MB)];
        MemoryLayout::new(TB, mmio, pci_ecam, &[], None).unwrap_err();

        let mmio = &[
            MemoryRange::new(GB..2 * GB),
            MemoryRange::new(3 * GB..4 * GB),
        ];
        let pci_mmio = &[MemoryRange::new(GB..GB + MB)];
        MemoryLayout::new(TB, mmio, &[], pci_mmio, None).unwrap_err();

        let pci_ecam = &[MemoryRange::new(GB..GB + MB)];
        let pci_mmio = &[MemoryRange::new(GB..GB + MB)];
        MemoryLayout::new(TB, &[], pci_ecam, pci_mmio, None).unwrap_err();
    }

    // Test: Import resolved RAM, MMIO and PCI ranges with NUMA labels.
    // Expected: RAM/MMIO survive unchanged and PCI probes retain their classes.
    #[test]
    fn resolved_ranges_constructor() {
        let ram = vec![
            MemoryRangeWithNode {
                range: MemoryRange::new(0..GB),
                vnode: 0,
            },
            MemoryRangeWithNode {
                range: MemoryRange::new(2 * GB..3 * GB),
                vnode: 1,
            },
        ];
        let mmio = vec![MemoryRange::new(GB..2 * GB)];
        let pci_ecam = vec![MemoryRange::new(4 * GB..4 * GB + MB)];
        let pci_mmio = vec![MemoryRange::new(5 * GB..6 * GB)];

        let layout = MemoryLayout::new_from_resolved_ranges(
            ram.clone(),
            mmio.clone(),
            pci_ecam.clone(),
            pci_mmio.clone(),
            None,
        )
        .unwrap();

        assert_eq!(layout.ram(), ram);
        assert_eq!(layout.mmio(), mmio);
        assert_eq!(layout.probe_address(4 * GB), Some(AddressType::PciEcam));
        assert_eq!(layout.probe_address(5 * GB), Some(AddressType::PciMmio));
    }

    // Test: Resolve RAM overlapping an MMIO range.
    // Expected: The combined layout is rejected.
    #[test]
    fn resolved_ranges_reject_overlap_with_fixed_ranges() {
        let ram = vec![MemoryRangeWithNode {
            range: MemoryRange::new(0..2 * GB),
            vnode: 0,
        }];
        let mmio = vec![MemoryRange::new(GB..2 * GB)];

        assert!(MemoryLayout::new_from_resolved_ranges(ram, mmio, vec![], vec![], None).is_err());
    }

    // Test: Place VTL2 in a gap below a later RAM extent.
    // Expected: VTL2 must still be above the end of all ordinary RAM.
    #[test]
    fn resolved_ranges_validate_vtl2_against_ram_end() {
        let ram = vec![
            MemoryRangeWithNode {
                range: MemoryRange::new(0..GB),
                vnode: 0,
            },
            MemoryRangeWithNode {
                range: MemoryRange::new(3 * GB..4 * GB),
                vnode: 0,
            },
        ];
        let mmio = vec![MemoryRange::new(GB..2 * GB)];
        let vtl2_range = MemoryRange::new(2 * GB..2 * GB + MB);

        assert!(matches!(
            MemoryLayout::new_from_resolved_ranges(ram, mmio, vec![], vec![], Some(vtl2_range)),
            Err(Error::Vtl2RangeBeforeEndOfRam)
        ));
    }

    // Test: Allocate RAM around PCI ECAM and PCI MMIO ranges.
    // Expected: Exact extents skip PCI space and probes classify PCI addresses.
    #[test]
    fn pci_ranges() {
        let mmio = &[MemoryRange::new(3 * GB..4 * GB)];
        let pci_ecam = &[MemoryRange::new(2 * TB - GB..2 * TB)];
        let pci_mmio = &[
            MemoryRange::new(2 * GB..3 * GB),
            MemoryRange::new(5 * GB..6 * GB),
        ];

        let layout = MemoryLayout::new(TB, mmio, pci_ecam, pci_mmio, None).unwrap();
        assert_eq!(
            layout.ram(),
            &[
                MemoryRangeWithNode {
                    range: MemoryRange::new(0..2 * GB),
                    vnode: 0,
                },
                MemoryRangeWithNode {
                    range: MemoryRange::new(4 * GB..5 * GB),
                    vnode: 0,
                },
                MemoryRangeWithNode {
                    range: MemoryRange::new(6 * GB..TB + 3 * GB),
                    vnode: 0,
                },
            ]
        );
        assert_eq!(layout.end_of_layout(), 2 * TB);

        assert_eq!(layout.probe_address(2 * GB), Some(AddressType::PciMmio));
        assert_eq!(
            layout.probe_address(2 * GB + MB),
            Some(AddressType::PciMmio)
        );
        assert_eq!(layout.probe_address(5 * GB), Some(AddressType::PciMmio));
        assert_eq!(
            layout.probe_address(5 * GB + MB),
            Some(AddressType::PciMmio)
        );
        assert_eq!(
            layout.probe_address(2 * TB - GB),
            Some(AddressType::PciEcam)
        );
    }

    // Test: Probe RAM, MMIO and addresses outside a discontiguous memory map.
    // Expected: Address classes match their containing half-open ranges.
    #[test]
    fn probe_address() {
        let mmio = &[
            MemoryRange::new(GB..2 * GB),
            MemoryRange::new(3 * GB..4 * GB),
        ];
        let ram = &[
            MemoryRangeWithNode {
                range: MemoryRange::new(0..GB),
                vnode: 0,
            },
            MemoryRangeWithNode {
                range: MemoryRange::new(2 * GB..3 * GB),
                vnode: 0,
            },
            MemoryRangeWithNode {
                range: MemoryRange::new(4 * GB..TB + 2 * GB),
                vnode: 0,
            },
        ];

        let layout = MemoryLayout::new_from_ranges(ram, mmio).unwrap();

        assert_eq!(layout.probe_address(0), Some(AddressType::Ram));
        assert_eq!(layout.probe_address(256), Some(AddressType::Ram));
        assert_eq!(layout.probe_address(2 * GB), Some(AddressType::Ram));
        assert_eq!(layout.probe_address(4 * GB), Some(AddressType::Ram));
        assert_eq!(layout.probe_address(TB), Some(AddressType::Ram));
        assert_eq!(layout.probe_address(TB + 1), Some(AddressType::Ram));

        assert_eq!(layout.probe_address(GB), Some(AddressType::Mmio));
        assert_eq!(layout.probe_address(GB + 123), Some(AddressType::Mmio));
        assert_eq!(layout.probe_address(3 * GB), Some(AddressType::Mmio));

        assert_eq!(layout.probe_address(TB + 2 * GB), None);
        assert_eq!(layout.probe_address(TB + 3 * GB), None);
        assert_eq!(layout.probe_address(4 * TB), None);
    }

    // Test: Place two equal NUMA budgets around a gap at the node boundary.
    // Expected: Each exact extent retains the correct node and total size.
    #[test]
    fn numa_two_nodes_even_split() {
        // 4 GB total, 2 nodes of 2 GB each, MMIO gap at 2-3 GB.
        let mmio = &[MemoryRange::new(2 * GB..3 * GB)];
        let layout = MemoryLayout::new_with_numa(&[2 * GB, 2 * GB], mmio, &[], &[], None).unwrap();
        assert_eq!(
            layout.ram(),
            &[
                MemoryRangeWithNode {
                    range: MemoryRange::new(0..2 * GB),
                    vnode: 0,
                },
                MemoryRangeWithNode {
                    range: MemoryRange::new(3 * GB..5 * GB),
                    vnode: 1,
                },
            ]
        );
        assert_eq!(layout.ram_size(), 4 * GB);
    }

    // Test: Exhaust a NUMA budget inside an otherwise available RAM chunk.
    // Expected: The next node splits at its budget boundary and resumes past
    //       the MMIO gap without losing memory.
    #[test]
    fn numa_two_nodes_mid_chunk_split() {
        // 4 GB total, 2 nodes of 2 GB each, MMIO gap at 3-4 GB.
        // Node 0's 2 GB fits entirely below the gap; node 1 continues above.
        // But the first chunk is 3 GB, so node 0 takes 2 GB and node 1
        // takes the remaining 1 GB of that chunk, plus 1 GB above the gap.
        let mmio = &[MemoryRange::new(3 * GB..4 * GB)];
        let layout = MemoryLayout::new_with_numa(&[2 * GB, 2 * GB], mmio, &[], &[], None).unwrap();
        assert_eq!(
            layout.ram(),
            &[
                MemoryRangeWithNode {
                    range: MemoryRange::new(0..2 * GB),
                    vnode: 0,
                },
                MemoryRangeWithNode {
                    range: MemoryRange::new(2 * GB..3 * GB),
                    vnode: 1,
                },
                MemoryRangeWithNode {
                    range: MemoryRange::new(4 * GB..5 * GB),
                    vnode: 1,
                },
            ]
        );
        assert_eq!(layout.ram_size(), 4 * GB);
    }

    // Test: Allocate three equal NUMA nodes without fixed gaps.
    // Expected: Adjacent extents retain distinct sequential node labels.
    #[test]
    fn numa_three_nodes() {
        // 3 GB total, 3 nodes of 1 GB each, no gaps.
        let layout = MemoryLayout::new_with_numa(&[GB, GB, GB], &[], &[], &[], None).unwrap();
        assert_eq!(
            layout.ram(),
            &[
                MemoryRangeWithNode {
                    range: MemoryRange::new(0..GB),
                    vnode: 0,
                },
                MemoryRangeWithNode {
                    range: MemoryRange::new(GB..2 * GB),
                    vnode: 1,
                },
                MemoryRangeWithNode {
                    range: MemoryRange::new(2 * GB..3 * GB),
                    vnode: 2,
                },
            ]
        );
    }

    // Test: Compare the single-node NUMA constructor with the legacy adapter.
    // Expected: Both APIs produce the same RAM extents around multiple gaps.
    #[test]
    fn numa_single_node_matches_new() {
        // Single node should produce the same layout as new().
        let mmio = &[
            MemoryRange::new(GB..2 * GB),
            MemoryRange::new(3 * GB..4 * GB),
        ];
        let layout_new = MemoryLayout::new(TB, mmio, &[], &[], None).unwrap();
        let layout_numa = MemoryLayout::new_with_numa(&[TB], mmio, &[], &[], None).unwrap();
        assert_eq!(layout_new.ram(), layout_numa.ram());
    }

    // Test: Supply missing, zero, misaligned and mixed-validity NUMA budgets.
    // Expected: No invalid budget list produces a memory layout.
    #[test]
    fn numa_bad_inputs() {
        // Empty sizes.
        MemoryLayout::new_with_numa(&[], &[], &[], &[], None).unwrap_err();
        // Non-page-aligned size.
        MemoryLayout::new_with_numa(&[GB + 1], &[], &[], &[], None).unwrap_err();
        // Zero size.
        MemoryLayout::new_with_numa(&[0], &[], &[], &[], None).unwrap_err();
        // Mixed: one valid, one zero.
        MemoryLayout::new_with_numa(&[GB, 0], &[], &[], &[], None).unwrap_err();
    }

    // Test: Reject invalid total and per-node RAM sizes, including sum overflow.
    // Expected: Error variants distinguish total size, empty NUMA configuration
    //       and invalid node budgets before any address allocation.
    #[test]
    fn invalid_memory_sizes_preserve_error_categories() {
        for size in [0, 1, 4095, 4097] {
            assert!(matches!(
                MemoryLayout::new(size, &[], &[], &[], None),
                Err(Error::BadSize)
            ));
        }
        assert!(matches!(
            MemoryLayout::new_with_numa(&[], &[], &[], &[], None),
            Err(Error::EmptyNumaSizes)
        ));
        for sizes in [&[0][..], &[4097][..], &[4096, 0][..]] {
            assert!(matches!(
                MemoryLayout::new_with_numa(sizes, &[], &[], &[], None),
                Err(Error::BadNumaSize)
            ));
        }
        assert!(matches!(
            MemoryLayout::new_with_numa(&[0xffff_ffff_ffff_f000, 4096], &[], &[], &[], None),
            Err(Error::BadSize)
        ));
    }

    // Test: Resolve invalid RAM lists and colliding non-RAM address classes.
    // Expected: Empty, unsorted or overlapping RAM and MMIO/ECAM/PCI MMIO/VTL2
    //       collisions return BadMemoryRanges; empty MMIO placeholders cannot
    //       conceal a collision.
    #[test]
    fn resolved_ranges_reject_invalid_lists_and_cross_class_collisions() {
        let ram = |start, end| MemoryRangeWithNode {
            range: MemoryRange::new(start..end),
            vnode: 7,
        };
        for ranges in [
            vec![],
            vec![ram(0, 0)],
            vec![ram(8192, 12288), ram(0, 4096)],
            vec![ram(0, 8192), ram(4096, 12288)],
        ] {
            assert!(matches!(
                MemoryLayout::new_from_resolved_ranges(ranges, vec![], vec![], vec![], None),
                Err(Error::BadMemoryRanges)
            ));
        }
        let fixed = MemoryRange::new(8192..12288);
        for (mmio, ecam, pci, vtl2) in [
            (vec![MemoryRange::EMPTY, fixed], vec![fixed], vec![], None),
            (vec![], vec![fixed], vec![fixed], None),
            (vec![fixed], vec![], vec![], Some(fixed)),
            (vec![], vec![], vec![fixed], Some(fixed)),
        ] {
            assert!(matches!(
                MemoryLayout::new_from_resolved_ranges(vec![ram(0, 4096)], mmio, ecam, pci, vtl2,),
                Err(Error::BadMemoryRanges)
            ));
        }
    }
}
