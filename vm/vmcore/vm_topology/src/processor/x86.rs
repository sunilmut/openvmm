// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! X86-specific topology definitions.

use super::ArchTopology;
use super::HostTopologyError;
use super::InvalidTopology;
use super::ProcessorTopology;
use super::TopologyBuilder;
use super::VpIndex;
use super::VpInfo;
use super::VpTopologyInfo;
use x86defs::apic::APIC_LEGACY_ID_COUNT;
use x86defs::cpuid::CacheParametersEax;
use x86defs::cpuid::CpuidFunction;
use x86defs::cpuid::ExtendedAddressSpaceSizesEcx;
use x86defs::cpuid::ExtendedTopologyEax;
use x86defs::cpuid::ExtendedTopologyEcx;
use x86defs::cpuid::ProcessorTopologyDefinitionEbx;
use x86defs::cpuid::TopologyLevelType;
use x86defs::cpuid::Vendor;

/// X86-specific topology information.
#[cfg_attr(feature = "inspect", derive(inspect::Inspect))]
#[derive(Debug, Copy, Clone)]
pub struct X86Topology {
    apic_mode: ApicMode,
}

impl ArchTopology for X86Topology {
    type ArchVpInfo = X86VpInfo;
    type BuilderState = X86TopologyBuilderState;

    fn vp_topology(topology: &ProcessorTopology<Self>, info: &Self::ArchVpInfo) -> VpTopologyInfo {
        VpTopologyInfo {
            socket: info.apic_id / topology.reserved_vps_per_socket(),
            core: info.apic_id % topology.reserved_vps_per_socket(),
            thread: if topology.smt_enabled() {
                info.apic_id & 1
            } else {
                0
            },
        }
    }
}

/// X86-specific [`TopologyBuilder`] state.
#[derive(Default)]
pub struct X86TopologyBuilderState {
    apic_id_offset: u32,
    x2apic: X2ApicState,
}

/// X2APIC configuration.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub enum X2ApicState {
    /// Support the X2APIC, and automatically enable it if needed to address all
    /// processors.
    #[default]
    Supported,
    /// Do not support the X2APIC.
    Unsupported,
    /// Support and enable the X2APIC.
    Enabled,
}

impl TopologyBuilder<X86Topology> {
    /// Returns a builder for creating an x86 processor topology.
    pub fn new_x86() -> Self {
        Self {
            vps_per_socket: 1,
            smt_enabled: false,
            arch: Default::default(),
        }
    }

    /// Returns a builder initialized from host information (via CPUID).
    ///
    /// Note that this only queries SMT state and the socket size, it does not
    /// otherwise affect APIC configuration.
    #[cfg(target_arch = "x86_64")] // xtask-fmt allow-target-arch cpu-intrinsic
    pub fn from_host_topology() -> Result<Self, HostTopologyError> {
        fn cpuid(leaf: u32, sub_leaf: u32) -> [u32; 4] {
            let result = safe_intrinsics::cpuid(leaf, sub_leaf);
            [result.eax, result.ebx, result.ecx, result.edx]
        }

        Self::from_cpuid(&mut cpuid)
    }

    /// Returns a builder initialized from cpuid information.
    ///
    /// Note that this only queries SMT state and the socket size, it does not
    /// otherwise affect APIC configuration.
    pub fn from_cpuid(
        cpuid: &mut dyn FnMut(u32, u32) -> [u32; 4],
    ) -> Result<Self, HostTopologyError> {
        let mut threads_per_core = 1u32;
        let mut vps_per_socket = 1u32;
        let mut found_topology = false;

        let [max_function, vendor_ebx, vendor_ecx, vendor_edx] =
            cpuid(CpuidFunction::VendorAndMaxFunction.0, 0);
        let vendor = Vendor::from_ebx_ecx_edx(vendor_ebx, vendor_ecx, vendor_edx);

        // Try to get topology from leaf 0Bh.
        if max_function >= CpuidFunction::ExtendedTopologyEnumeration.0 {
            for i in 0..=255 {
                let [eax, _ebx, ecx, _edx] = cpuid(CpuidFunction::ExtendedTopologyEnumeration.0, i);
                let shift = ExtendedTopologyEax::from(eax).x2_apic_shift();
                match TopologyLevelType(ExtendedTopologyEcx::from(ecx).level_type()) {
                    TopologyLevelType::INVALID => break,
                    TopologyLevelType::SMT => threads_per_core = 1 << shift,
                    TopologyLevelType::CORE => vps_per_socket = 1 << shift,
                    _ => {}
                }
                found_topology = true;
            }
        }

        // For AMD, try leaf 0x80000008 and 0x8000001e.
        if !found_topology && vendor.is_amd_compatible() {
            let extended_max_function = cpuid(CpuidFunction::ExtendedMaxFunction.0, 0)[0];
            if extended_max_function >= CpuidFunction::ExtendedAddressSpaceSizes.0 {
                let [_eax, _ebx, ecx, _edx] = cpuid(CpuidFunction::ExtendedAddressSpaceSizes.0, 0);
                let ecx = ExtendedAddressSpaceSizesEcx::from(ecx);

                vps_per_socket = if ecx.apic_core_id_size() != 0 {
                    1 << ecx.apic_core_id_size()
                } else {
                    ecx.nc() as u32 + 1
                };

                if extended_max_function >= CpuidFunction::ProcessorTopologyDefinition.0 {
                    let [_eax, ebx, _ecx, _edx] =
                        cpuid(CpuidFunction::ProcessorTopologyDefinition.0, 0);
                    let ebx = ProcessorTopologyDefinitionEbx::from(ebx);
                    threads_per_core = ebx.threads_per_compute_unit().max(1).into();
                    vps_per_socket /= threads_per_core;
                }

                found_topology = true;
            }
        }

        // Try to get topology from leaf 04h.
        if !found_topology {
            for i in 0..=255 {
                let [eax, _ebx, _ecx, _edx] = cpuid(CpuidFunction::CacheParameters.0, i);
                if eax == 0 {
                    break;
                }
                let eax = CacheParametersEax::from(eax);
                if eax.cache_level() == 1 {
                    found_topology = true;
                    threads_per_core = eax.threads_sharing_cache_minus_one() + 1;
                    vps_per_socket = (eax.cores_per_socket_minus_one() + 1) * threads_per_core;
                    break;
                }
            }
        }

        if !found_topology {
            return Err(HostTopologyError::NotFound);
        }

        if threads_per_core > 2 {
            return Err(HostTopologyError::UnsupportedThreadsPerCore(
                threads_per_core,
            ));
        }

        Ok(Self {
            smt_enabled: threads_per_core > 1 && vps_per_socket > 1,
            vps_per_socket,
            arch: Default::default(),
        })
    }

    /// Sets the APIC ID offset. Each APIC ID will be offset by this value,
    /// rounded up to the socket size.
    pub fn apic_id_offset(&mut self, offset: u32) -> &mut Self {
        self.arch.apic_id_offset = offset;
        self
    }

    /// Sets the X2APIC configuration.
    pub fn x2apic(&mut self, x2apic: X2ApicState) -> &mut Self {
        self.arch.x2apic = x2apic;
        self
    }

    /// Builds a processor topology with `proc_count` processors.
    pub fn build(
        &self,
        proc_count: u32,
    ) -> Result<ProcessorTopology<X86Topology>, InvalidTopology> {
        let vps_per_socket = self.vps_per_socket.next_power_of_two();
        let socket_offset = self.arch.apic_id_offset / vps_per_socket;
        let vps = (0..proc_count).map(|n| {
            let vp_index = VpIndex::new(n);
            // Default vnode assignment by socket. The caller can override this
            // with `ProcessorTopology::set_vnodes()` for NUMA configurations.
            let vnode = n / self.vps_per_socket;
            let socket = socket_offset + n / self.vps_per_socket;
            let proc = n % self.vps_per_socket;
            let apic_id = socket * vps_per_socket + proc;
            X86VpInfo {
                base: VpInfo { vp_index, vnode },
                apic_id,
            }
        });

        self.build_with_vp_info(vps)
    }

    /// Builds a processor topology with processors with the specified information.
    pub fn build_with_vp_info(
        &self,
        vps: impl IntoIterator<Item = X86VpInfo>,
    ) -> Result<ProcessorTopology<X86Topology>, InvalidTopology> {
        let vps = Vec::from_iter(vps);

        if vps
            .iter()
            .enumerate()
            .any(|(i, vp)| i != vp.base.vp_index.index() as usize)
        {
            return Err(InvalidTopology::InvalidVpIndices);
        }

        let max_apic_id = vps
            .iter()
            .map(|x| x.apic_id)
            .max()
            .ok_or(InvalidTopology::NoVps)?;
        let apic_mode = match self.arch.x2apic {
            X2ApicState::Supported => {
                if max_apic_id >= APIC_LEGACY_ID_COUNT {
                    ApicMode::X2ApicEnabled
                } else {
                    ApicMode::X2ApicSupported
                }
            }
            X2ApicState::Unsupported => {
                if max_apic_id >= APIC_LEGACY_ID_COUNT {
                    return Err(InvalidTopology::ApicIdLimitExceeded(max_apic_id));
                }
                ApicMode::XApic
            }
            X2ApicState::Enabled => ApicMode::X2ApicEnabled,
        };
        Ok(ProcessorTopology {
            vps,
            smt_enabled: self.smt_enabled && self.vps_per_socket > 1,
            vps_per_socket: self.vps_per_socket,
            arch: X86Topology { apic_mode },
        })
    }
}

impl ProcessorTopology<X86Topology> {
    /// Returns the largest APIC ID in use.
    pub fn max_apic_id(&self) -> u32 {
        self.vps.iter().map(|x| x.apic_id).max().unwrap_or(0)
    }

    /// Returns the APIC mode configured for the processors.
    pub fn apic_mode(&self) -> ApicMode {
        self.arch.apic_mode
    }
}

/// x86-specific VP info.
#[cfg_attr(feature = "inspect", derive(inspect::Inspect))]
#[derive(Debug, Copy, Clone)]
pub struct X86VpInfo {
    /// The base info.
    #[cfg_attr(feature = "inspect", inspect(flatten))]
    pub base: VpInfo,
    /// The APIC ID of the processor.
    pub apic_id: u32,
}

impl AsRef<VpInfo> for X86VpInfo {
    fn as_ref(&self) -> &VpInfo {
        &self.base
    }
}

impl AsMut<VpInfo> for X86VpInfo {
    fn as_mut(&mut self) -> &mut VpInfo {
        &mut self.base
    }
}

/// The APIC mode for the virtual processors.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "inspect", derive(inspect::Inspect))]
pub enum ApicMode {
    /// xAPIC mode.
    #[cfg_attr(feature = "inspect", inspect(rename = "xapic"))]
    XApic,
    /// x2APIC mode supported but disabled at boot.
    #[cfg_attr(feature = "inspect", inspect(rename = "x2apic_supported"))]
    X2ApicSupported,
    /// x2APIC mode supported and enabled at boot.
    #[cfg_attr(feature = "inspect", inspect(rename = "x2apic_enabled"))]
    X2ApicEnabled,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn x86_vp(index: u32, apic_id: u32, vnode: u32) -> X86VpInfo {
        X86VpInfo {
            base: VpInfo {
                vp_index: VpIndex::new(index),
                vnode,
            },
            apic_id,
        }
    }

    // Test: Decode synthetic extended-topology leaves with SMT and sockets.
    // Expected: Leaf queries stop at the invalid level and configure eight
    //       VPs per socket with two threads per core, without cache fallback.
    #[test]
    fn cpuid_extended_topology_selects_socket_and_smt() {
        let mut calls = Vec::new();
        let builder = TopologyBuilder::from_cpuid(&mut |leaf, subleaf| {
            calls.push((leaf, subleaf));
            match (leaf, subleaf) {
                (0, 0) => [0xb, 0x756e6547, 0x6c65746e, 0x49656e69],
                (0xb, 0) => [1, 2, 0x100, 0],
                (0xb, 1) => [3, 8, 0x201, 0],
                (0xb, 2) => [0; 4],
                _ => panic!("unexpected CPUID query {leaf:#x}/{subleaf}"),
            }
        })
        .unwrap();
        assert_eq!(calls, [(0, 0), (0xb, 0), (0xb, 1), (0xb, 2)]);
        let topology = builder.build(9).unwrap();
        assert!(topology.smt_enabled());
        assert_eq!(topology.vps_per_socket(), 8);
        let apics: Vec<_> = topology.vps_arch().map(|vp| vp.apic_id).collect();
        assert_eq!(apics, [0, 1, 2, 3, 4, 5, 6, 7, 8]);
        let nodes: Vec<_> = topology.vps().map(|vp| vp.vnode).collect();
        assert_eq!(nodes, [0, 0, 0, 0, 0, 0, 0, 0, 1]);
    }

    // Test: Fall back to AMD extended CPUID leaves for socket width.
    // Expected: Both legacy NC and APIC-ID-width forms describe four non-SMT
    //       VPs per socket.
    #[test]
    fn cpuid_amd_fallback_decodes_socket_width() {
        for amd_ecx in [3, 0x200f] {
            let builder = TopologyBuilder::from_cpuid(&mut |leaf, subleaf| {
                assert_eq!(subleaf, 0);
                match leaf {
                    0 => [0xb, 0x68747541, 0x444d4163, 0x69746e65],
                    0xb => [0; 4],
                    0x80000000 => [0x80000008, 0, 0, 0],
                    0x80000008 => [0, 0, amd_ecx, 0],
                    _ => panic!("unexpected AMD query {leaf:#x}"),
                }
            })
            .unwrap();
            let topology = builder.build(5).unwrap();
            assert!(!topology.smt_enabled());
            assert_eq!(topology.vps_per_socket(), 4);
            let nodes: Vec<_> = topology.vps().map(|vp| vp.vnode).collect();
            assert_eq!(nodes, [0, 0, 0, 0, 1]);
        }
    }

    // Test: Fall back to Intel deterministic cache leaves for socket width.
    // Expected: L2 entries are skipped until L1 reports four non-SMT VPs per
    //       socket.
    #[test]
    fn cpuid_intel_cache_fallback_decodes_socket_width() {
        let mut calls = Vec::new();
        let builder = TopologyBuilder::from_cpuid(&mut |leaf, subleaf| {
            calls.push((leaf, subleaf));
            match (leaf, subleaf) {
                (0, 0) => [4, 0x756e6547, 0x6c65746e, 0x49656e69],
                (4, 0) => [0x43, 0, 0, 0], // L2: keep looking for L1.
                (4, 1) => [0x0c00_0021, 0, 0, 0],
                _ => panic!("unexpected cache query {leaf:#x}/{subleaf}"),
            }
        })
        .unwrap();
        let topology = builder.build(4).unwrap();
        assert_eq!(calls, [(0, 0), (4, 0), (4, 1)]);
        assert_eq!(topology.vps_per_socket(), 4);
        assert!(!topology.smt_enabled());
    }

    // Test: Supply absent topology data and an unsupported four-thread core.
    // Expected: Errors distinguish NotFound from UnsupportedThreadsPerCore(4).
    #[test]
    fn cpuid_errors_preserve_failure_kind() {
        assert!(matches!(
            TopologyBuilder::from_cpuid(&mut |_, _| [0; 4]),
            Err(HostTopologyError::NotFound)
        ));
        let result = TopologyBuilder::from_cpuid(&mut |leaf, subleaf| match (leaf, subleaf) {
            (0, 0) => [0xb, 0, 0, 0],
            (0xb, 0) => [2, 4, 0x100, 0],
            (0xb, 1) => [3, 8, 0x201, 0],
            _ => [0; 4],
        });
        assert!(matches!(
            result,
            Err(HostTopologyError::UnsupportedThreadsPerCore(4))
        ));
    }

    // Test: Build around the legacy APIC broadcast-ID boundary in every mode.
    // Expected: ID 254 fits xAPIC; ID 255 requires x2APIC or returns the
    //       offending ID when x2APIC is disabled.
    #[test]
    fn apic_modes_respect_legacy_broadcast_boundary() {
        for (state, id, expected) in [
            (X2ApicState::Unsupported, 254, ApicMode::XApic),
            (X2ApicState::Supported, 254, ApicMode::X2ApicSupported),
            (X2ApicState::Supported, 255, ApicMode::X2ApicEnabled),
            (X2ApicState::Enabled, 0, ApicMode::X2ApicEnabled),
            (X2ApicState::Enabled, u32::MAX, ApicMode::X2ApicEnabled),
        ] {
            let topology = TopologyBuilder::new_x86()
                .apic_id_offset(id)
                .x2apic(state)
                .build(1)
                .unwrap();
            assert_eq!(topology.max_apic_id(), id);
            assert_eq!(topology.vp_arch(VpIndex::BSP).apic_id, id);
            assert_eq!(topology.apic_mode(), expected);
        }
        assert!(matches!(
            TopologyBuilder::new_x86()
                .apic_id_offset(255)
                .x2apic(X2ApicState::Unsupported)
                .build(1),
            Err(InvalidTopology::ApicIdLimitExceeded(255))
        ));
    }

    // Test: Build zero VPs or import invalid index sequences.
    // Expected: Empty topologies return NoVps; nonzero-first, gapped, and
    //       reordered sequences return InvalidVpIndices.
    #[test]
    fn explicit_vp_information_rejects_invalid_indices() {
        let mut builder = TopologyBuilder::new_x86();
        builder.vps_per_socket(4);
        assert!(matches!(builder.build(0), Err(InvalidTopology::NoVps)));
        for vps in [
            vec![x86_vp(1, 0, 0)],
            vec![x86_vp(0, 0, 0), x86_vp(2, 1, 0)],
            vec![x86_vp(1, 0, 0), x86_vp(0, 1, 0)],
        ] {
            assert!(matches!(
                builder.build_with_vp_info(vps),
                Err(InvalidTopology::InvalidVpIndices)
            ));
        }
    }

    // Test: Import valid explicit VP identities with arbitrary APIC IDs.
    // Expected: Caller order, APIC IDs, NUMA labels, and derived topology
    //       coordinates are preserved without sorting.
    #[test]
    fn explicit_vp_information_preserves_caller_order_and_coordinates() {
        let mut builder = TopologyBuilder::new_x86();
        builder.vps_per_socket(4);
        let topology = builder
            .build_with_vp_info([x86_vp(0, 254, 9), x86_vp(1, 7, 3)])
            .unwrap();
        assert_eq!(topology.max_apic_id(), 254);
        let info: Vec<_> = topology
            .vps_arch()
            .map(|vp| (vp.base.vp_index.index(), vp.apic_id, vp.base.vnode))
            .collect();
        assert_eq!(info, [(0, 254, 9), (1, 7, 3)]);
        let coords: Vec<_> = topology
            .vps()
            .map(|vp| {
                let c = topology.vp_topology(vp.vp_index);
                (c.socket, c.core, c.thread)
            })
            .collect();
        assert_eq!(coords, [(63, 2, 0), (1, 3, 0)]);
    }

    // Test: Request socket sizes outside the supported range with SMT enabled.
    // Expected: Sizes clamp to 1..=32768 without changing VP population, and a
    //       one-VP socket cannot enable SMT.
    #[test]
    fn socket_size_clamping_preserves_population() {
        for (requested, expected, smt, nodes) in
            [(0, 1, false, [0, 1]), (u32::MAX, 32768, true, [0, 0])]
        {
            let topology = TopologyBuilder::new_x86()
                .vps_per_socket(requested)
                .smt_enabled(true)
                .build(2)
                .unwrap();
            assert_eq!(topology.vp_count(), 2);
            assert_eq!(topology.vps_per_socket(), expected);
            assert_eq!(topology.reserved_vps_per_socket(), expected);
            assert_eq!(topology.smt_enabled(), smt);
            let actual_nodes: Vec<_> = topology.vps().map(|vp| vp.vnode).collect();
            assert_eq!(actual_nodes, nodes);
        }
    }
}
