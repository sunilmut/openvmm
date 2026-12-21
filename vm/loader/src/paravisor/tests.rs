// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! OpenHCL paravisor x64 and ARM64 boot layout and confidential load tests.

use super::*;
use crate::importer::GuestArch;
use crate::importer::ParameterAreaIndex;
use crate::linux::boot_tests::test_arm64_image;
use crate::linux::boot_tests::test_elf;
use crate::linux::boot_tests::test_elf_for_arch;
use std::io::Cursor;
use test_with_tracing::test;
use zerocopy::FromBytes;

pub(crate) struct ImportedPages {
    pub(crate) base: u64,
    pub(crate) count: u64,
    pub(crate) tag: &'static str,
    pub(crate) acceptance: BootPageAcceptance,
    pub(crate) data: Vec<u8>,
}

pub(crate) struct ParameterArea {
    pub(crate) base: u64,
    pub(crate) count: u32,
    pub(crate) tag: String,
    pub(crate) data: Vec<u8>,
}

pub(crate) struct RecordingImporter<Register: GuestArch> {
    pub(crate) config: IsolationConfig,
    pub(crate) pages: Vec<ImportedPages>,
    pub(crate) registers: Vec<Register>,
    pub(crate) areas: Vec<ParameterArea>,
    pub(crate) parameters: Vec<(u32, u32, IgvmParameterType)>,
    pub(crate) vp_context_page: Option<u64>,
    imported_regions_config_page: Option<u64>,
    pub(crate) startup: Vec<(u64, u64, StartupMemoryType)>,
}

impl<Register: GuestArch> RecordingImporter<Register> {
    pub(crate) fn new() -> Self {
        Self {
            config: IsolationConfig {
                isolation_type: IsolationType::None,
                paravisor_present: true,
                shared_gpa_boundary_bits: None,
            },
            pages: Vec::new(),
            registers: Vec::new(),
            areas: Vec::new(),
            parameters: Vec::new(),
            vp_context_page: None,
            imported_regions_config_page: None,
            startup: Vec::new(),
        }
    }
}

// A later write must not hide behind an earlier matching boot value.
pub(crate) fn assert_register<Register: PartialEq + std::fmt::Debug>(
    registers: &[Register],
    expected: Register,
) {
    let actual = registers
        .iter()
        .rfind(|r| std::mem::discriminant(*r) == std::mem::discriminant(&expected));
    assert_eq!(actual, Some(&expected));
}

impl<Register: GuestArch> ImageLoad<Register> for RecordingImporter<Register> {
    fn isolation_config(&self) -> IsolationConfig {
        IsolationConfig {
            isolation_type: match self.config.isolation_type {
                IsolationType::None => IsolationType::None,
                IsolationType::Vbs => IsolationType::Vbs,
                IsolationType::Snp => IsolationType::Snp,
                IsolationType::Tdx => IsolationType::Tdx,
            },
            paravisor_present: self.config.paravisor_present,
            shared_gpa_boundary_bits: self.config.shared_gpa_boundary_bits,
        }
    }

    fn create_parameter_area(
        &mut self,
        base: u64,
        count: u32,
        tag: &str,
    ) -> anyhow::Result<ParameterAreaIndex> {
        self.create_parameter_area_with_data(base, count, tag, &[])
    }

    fn create_parameter_area_with_data(
        &mut self,
        base: u64,
        count: u32,
        tag: &str,
        data: &[u8],
    ) -> anyhow::Result<ParameterAreaIndex> {
        let index = ParameterAreaIndex(self.areas.len() as u32);
        self.areas.push(ParameterArea {
            base,
            count,
            tag: tag.to_owned(),
            data: data.to_vec(),
        });
        Ok(index)
    }

    fn import_parameter(
        &mut self,
        area: ParameterAreaIndex,
        offset: u32,
        kind: IgvmParameterType,
    ) -> anyhow::Result<()> {
        self.parameters.push((area.0, offset, kind));
        Ok(())
    }

    fn import_pages(
        &mut self,
        base: u64,
        count: u64,
        tag: &'static str,
        acceptance: BootPageAcceptance,
        data: &[u8],
    ) -> anyhow::Result<()> {
        self.pages.push(ImportedPages {
            base,
            count,
            tag,
            acceptance,
            data: data.to_vec(),
        });
        Ok(())
    }

    fn import_vp_register(&mut self, register: Register) -> anyhow::Result<()> {
        self.registers.push(register);
        Ok(())
    }

    fn verify_startup_memory_available(
        &mut self,
        base: u64,
        count: u64,
        kind: StartupMemoryType,
    ) -> anyhow::Result<()> {
        self.startup.push((base, count, kind));
        Ok(())
    }

    fn set_vp_context_page(&mut self, page: u64) -> anyhow::Result<()> {
        self.vp_context_page = Some(page);
        Ok(())
    }

    fn relocation_region(
        &mut self,
        _: u64,
        _: u64,
        _: u64,
        _: u64,
        _: u64,
        _: bool,
        _: bool,
        _: u16,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn page_table_relocation(&mut self, _: u64, _: u64, _: u64, _: u16) -> anyhow::Result<()> {
        Ok(())
    }

    fn set_imported_regions_config_page(&mut self, page_base: u64) {
        self.imported_regions_config_page = Some(page_base);
    }
}

fn assert_config_announcements<Register: GuestArch>(importer: &RecordingImporter<Register>) {
    let measured = importer
        .pages
        .iter()
        .find(|r| r.tag == "underhill-vtl2-measured-config")
        .unwrap();
    let config_base = measured.base - PARAVISOR_MEASURED_VTL2_CONFIG_PAGE_INDEX;
    assert_eq!(
        importer.imported_regions_config_page,
        Some(config_base + PARAVISOR_MEASURED_VTL2_CONFIG_ACCEPTED_MEMORY_PAGE_INDEX)
    );
}

fn no_vtl0() -> Vtl0Config<'static> {
    Vtl0Config {
        supports_pcat: false,
        supports_uefi: None,
        supports_linux: None,
    }
}

fn verify_x64_vtl0_linux(command: &std::ffi::CString, with_initrd: bool) {
    let mut importer = RecordingImporter::<X86Register>::new();
    let vtl0 = Vtl0Config {
        supports_pcat: true,
        supports_uefi: None,
        supports_linux: Some(Vtl0Linux {
            command_line: command,
            load_info: crate::linux::LoadInfo {
                kernel: KernelInfo {
                    gpa: 0x100000,
                    size: 0x2100,
                    entrypoint: 0x100080,
                },
                initrd: with_initrd.then_some(InitrdInfo {
                    gpa: 0x300000,
                    size: 0x1001,
                }),
                dtb: None,
                bzimage_setup_header: None,
            },
        }),
    };
    load_openhcl_x64(
        &mut importer,
        &mut test_elf(0x100000, &[(0x100000, HV_PAGE_SIZE)]),
        &mut test_elf(0, &[(0, HV_PAGE_SIZE)]),
        None,
        CommandLineType::Static(""),
        None,
        Some(0x400000 / HV_PAGE_SIZE),
        0x10000,
        vtl0,
    )
    .unwrap();
    let measured = importer
        .pages
        .iter()
        .find(|r| r.tag == "underhill-measured-config")
        .unwrap();
    let measured = ParavisorMeasuredVtl0Config::read_from_prefix(&measured.data)
        .unwrap()
        .0;
    assert!(measured.supported_vtl0.pcat_supported());
    assert!(measured.supported_vtl0.linux_direct_supported());
    assert!(!measured.supported_vtl0.uefi_supported());
    assert_eq!(
        (
            measured.linux_info.kernel_region.base_page_number,
            measured.linux_info.kernel_region.page_count
        ),
        (0x100, 3)
    );
    assert_eq!(measured.linux_info.kernel_entrypoint, 0x100080);
    assert_eq!(
        measured.linux_info.initrd_region.base_page_number,
        if with_initrd { 0x300 } else { 0 }
    );
    assert_eq!(
        measured.linux_info.initrd_region.page_count,
        if with_initrd { 2 } else { 0 }
    );
    assert_eq!(
        measured.linux_info.initrd_size,
        if with_initrd { 0x1001 } else { 0 }
    );
    let imported = importer
        .pages
        .iter()
        .find(|r| r.tag == "underhill-vtl0-linux-command-line")
        .unwrap();
    assert_eq!(imported.data, command.to_bytes_with_nul());
    assert!(matches!(imported.acceptance, BootPageAcceptance::Exclusive));
    assert_eq!(
        (
            measured.linux_info.command_line.base_page_number,
            measured.linux_info.command_line.page_count,
            imported.count
        ),
        (imported.base, 1, 1)
    );
}

// Test: Advertise PCAT and direct Linux VTL0 with non-page-sized lengths.
// Expected: Measured extents round up and command line imports exclusively.
#[test]
fn x64_vtl0_linux_measured_metadata_preserves_payload_extents_and_command() {
    let command = std::ffi::CString::new("root=/dev/vda console=ttyS0").unwrap();
    verify_x64_vtl0_linux(&command, false);
    verify_x64_vtl0_linux(&command, true);
}

fn find_page<'a, R: GuestArch>(importer: &'a RecordingImporter<R>, tag: &str) -> &'a ImportedPages {
    importer.pages.iter().find(|r| r.tag == tag).unwrap()
}

fn load_minimal_x64(
    sidecar: Option<&mut Cursor<Vec<u8>>>,
    command_line: CommandLineType<'_>,
    initrd: Option<(&mut Cursor<Vec<u8>>, u64)>,
) -> RecordingImporter<X86Register> {
    let mut importer = RecordingImporter::<X86Register>::new();
    let mut kernel = test_elf(0x100000, &[(0x100000, HV_PAGE_SIZE)]);
    let mut shim = test_elf(0, &[(0, HV_PAGE_SIZE)]);
    load_openhcl_x64(
        &mut importer,
        &mut kernel,
        &mut shim,
        sidecar,
        command_line,
        initrd.map(|(r, s)| (r as &mut dyn ReadSeek, s)),
        Some(0x400000 / HV_PAGE_SIZE),
        0x10000,
        no_vtl0(),
    )
    .unwrap();
    importer
}

// Test: Insert an optional sidecar ELF between OpenHCL kernel and boot shim.
// Expected: Sidecar aligns to 2 MiB, shim follows, params record sidecar size.
#[test]
fn x64_sidecar_alignment_and_shim_extent_follow_the_boot_abi() {
    let mut sidecar = test_elf(0x80, &[(0, HV_PAGE_SIZE)]);
    let importer = load_minimal_x64(Some(&mut sidecar), CommandLineType::Static(""), None);
    let sc = find_page(&importer, "sidecar-kernel");
    assert_eq!((sc.base * HV_PAGE_SIZE, sc.count), (0x800000, 1));
    assert!(matches!(sc.acceptance, BootPageAcceptance::Exclusive));
    assert!(sc.data.iter().all(|b| *b == 0));
    let shim = find_page(&importer, "underhill-boot-shim");
    assert_eq!(shim.base * HV_PAGE_SIZE, 0x801000);
    assert_register(&importer.registers, X86Register::Rip(0x801000));
    let params = find_page(&importer, "underhill-shim-params");
    let params = ShimParamsRaw::read_from_prefix(&params.data).unwrap().0;
    assert_eq!(
        (params.sidecar_size, params.kernel_entry_offset),
        (HV_PAGE_SIZE, -0x201000)
    );
}

// Test: Load OpenHCL with unaligned explicit memory base or non-2MiB size.
// Expected: Offending address/size returns before any guest import occurs.
#[test]
fn x64_unaligned_memory_is_rejected_before_guest_imports() {
    for (base, count, offending) in [
        (Some(1), 512, HV_PAGE_SIZE),
        (Some(512), 1, HV_PAGE_SIZE),
        (None, 513, 513 * HV_PAGE_SIZE),
    ] {
        let mut importer = RecordingImporter::<X86Register>::new();
        let res = load_openhcl_x64(
            &mut importer,
            &mut Cursor::new(Vec::<u8>::new()),
            &mut Cursor::new(Vec::<u8>::new()),
            None,
            CommandLineType::Static(""),
            None,
            base,
            count,
            no_vtl0(),
        );
        assert!(matches!(res, Err(Error::MemoryUnaligned(a)) if a == offending));
        assert!(importer.pages.is_empty() && importer.registers.is_empty());
        assert!(importer.areas.is_empty() && importer.parameters.is_empty());
    }
}

fn assert_non_overlapping_areas(importer: &RecordingImporter<X86Register>) {
    assert!(!importer.areas.is_empty());
    let mut ranges = Vec::new();
    for area in &importer.areas {
        assert!(!area.tag.is_empty() && area.count > 0);
        assert!(area.base >= 0x400000 / HV_PAGE_SIZE);
        assert!(area.base + u64::from(area.count) <= 0x400000 / HV_PAGE_SIZE + 0x10000);
        assert!(area.data.len() <= area.count as usize * HV_PAGE_SIZE as usize);
        ranges.push((area.base, area.base + u64::from(area.count)));
    }
    ranges.sort_unstable();
    assert!(ranges.windows(2).all(|pair| pair[0].1 <= pair[1].0));
    assert!(!importer.parameters.is_empty());
    for (area, offset, _) in &importer.parameters {
        assert!(
            u64::from(*offset) < u64::from(importer.areas[*area as usize].count) * HV_PAGE_SIZE
        );
    }
}

// Test: Load minimal kernel/shim ELFs into fixed OpenHCL memory with cmdline.
// Expected: ABI addresses, RIP, command bytes, parameter areas, and config OK.
#[test]
fn x64_fixed_load_places_images_boot_registers_command_and_parameter_areas() {
    let importer = load_minimal_x64(None, CommandLineType::Static("console=ttyS0"), None);
    for (tag, base) in [
        ("underhill-kernel", 0x600000),
        ("underhill-boot-shim", 0x601000),
    ] {
        let img = find_page(&importer, tag);
        assert_eq!((img.base * HV_PAGE_SIZE, img.count), (base, 1));
        assert!(matches!(img.acceptance, BootPageAcceptance::Exclusive));
    }
    assert_register(&importer.registers, X86Register::Rip(0x601000));
    let cmd_page = find_page(&importer, "underhill-command-line");
    assert_eq!(
        (cmd_page.base * HV_PAGE_SIZE, cmd_page.count),
        (0x604000, 1)
    );
    let cmd = ParavisorCommandLine::read_from_prefix(&cmd_page.data)
        .unwrap()
        .0;
    assert_eq!(
        (cmd.policy, cmd.static_command_line_len),
        (CommandLinePolicy::STATIC, 13)
    );
    assert_eq!(&cmd.static_command_line[..13], b"console=ttyS0");
    assert!(cmd.static_command_line[13..].iter().all(|b| *b == 0));
    assert_non_overlapping_areas(&importer);
    assert_config_announcements(&importer);
}

// Test: Load an initrd with the CRC32 test vector and appendable cmdline.
// Expected: Initrd bytes, length, relative offset, CRC, and policy match ABI.
#[test]
fn x64_initrd_bytes_crc_and_appendable_command_are_preserved() {
    let mut initrd = Cursor::new(b"123456789".to_vec());
    let imp = load_minimal_x64(
        None,
        CommandLineType::HostAppendable("root=/dev/vda"),
        Some((&mut initrd, 9)),
    );
    let r = find_page(&imp, "underhill-initrd");
    assert_eq!((r.base * HV_PAGE_SIZE, r.count), (0x602000, 1));
    assert!(matches!(r.acceptance, BootPageAcceptance::Exclusive));
    assert_eq!(&r.data[..9], b"123456789");
    assert!(r.data[9..].iter().all(|b| *b == 0));
    let p_bytes = &find_page(&imp, "underhill-shim-params").data;
    let p = ShimParamsRaw::read_from_prefix(p_bytes).unwrap().0;
    assert_eq!(
        (p.initrd_size, p.initrd_offset, p.initrd_crc),
        (9, HV_PAGE_SIZE as i64, 0xcbf43926)
    );
    assert_eq!(p.kernel_entry_offset, -(HV_PAGE_SIZE as i64));
    let c_bytes = &find_page(&imp, "underhill-command-line").data;
    let cmd = ParavisorCommandLine::read_from_prefix(c_bytes).unwrap().0;
    assert_eq!(
        (cmd.policy, cmd.static_command_line_len),
        (CommandLinePolicy::APPEND_CHOSEN, 13)
    );
    assert_eq!(&cmd.static_command_line[..13], b"root=/dev/vda");
}

fn verify_x64_confidential_load(isolation: IsolationType) {
    let is_snp = isolation == IsolationType::Snp;
    let mut importer = RecordingImporter::<X86Register>::new();
    importer.config.isolation_type = isolation;
    importer.config.shared_gpa_boundary_bits = Some(47);
    load_openhcl_x64(
        &mut importer,
        &mut test_elf(0x100000, &[(0x100000, HV_PAGE_SIZE)]),
        &mut test_elf(0, &[(0, HV_PAGE_SIZE)]),
        None,
        CommandLineType::Static(""),
        None,
        Some(0x400000 / HV_PAGE_SIZE),
        0x10000,
        no_vtl0(),
    )
    .unwrap();
    let kernel = importer
        .pages
        .iter()
        .find(|r| r.tag == "underhill-kernel")
        .unwrap();
    assert_eq!(kernel.base * HV_PAGE_SIZE, 0x800000);
    assert!(matches!(kernel.acceptance, BootPageAcceptance::Shared));
    for tag in [
        "underhill-boot-shim",
        "underhill-command-line",
        "underhill-shim-params",
        "underhill-page-tables",
    ] {
        let region = importer.pages.iter().find(|r| r.tag == tag).unwrap();
        assert!(matches!(region.acceptance, BootPageAcceptance::Exclusive));
    }
    let p = importer
        .pages
        .iter()
        .find(|r| r.tag == "underhill-shim-params")
        .unwrap();
    let p = ShimParamsRaw::read_from_prefix(&p.data).unwrap().0;
    assert_eq!(
        (p.bounce_buffer_size, p.bounce_buffer_start),
        (0x200000, 0x600000 - 0x801000)
    );
    let expected_iso = if is_snp {
        loader_defs::shim::SupportedIsolationType::SNP
    } else {
        loader_defs::shim::SupportedIsolationType::TDX
    };
    assert_eq!(p.supported_isolation_type, expected_iso);
    let secrets = importer
        .pages
        .iter()
        .find(|r| r.tag == "underhill-snp-secrets-page");
    let cpuid = importer
        .pages
        .iter()
        .find(|r| r.tag == "underhill-snp-cpuid-page");
    assert_eq!((secrets.is_some(), cpuid.is_some()), (is_snp, is_snp));
    if let (Some(secrets), Some(cpuid)) = (secrets, cpuid) {
        assert!(matches!(
            secrets.acceptance,
            BootPageAcceptance::SecretsPage
        ));
        assert!(matches!(cpuid.acceptance, BootPageAcceptance::CpuidPage));
        assert_eq!(cpuid.data.len(), size_of::<HV_PSP_CPUID_PAGE>());
    }
    assert_config_announcements(&importer);
}

// Test: Load OpenHCL image for SNP and TDX confidential isolation modes.
// Expected: Kernel is shared, metadata exclusive, bounce and SNP pages match.
#[test]
fn x64_confidential_loads_use_shared_kernel_and_isolation_specific_pages() {
    verify_x64_confidential_load(IsolationType::Snp);
    verify_x64_confidential_load(IsolationType::Tdx);
}

// Test: Supply a command line one byte larger than bootshim command-line size.
// Expected: CommandLineSize returns without publishing areas or registers.
#[test]
fn x64_oversized_command_line_fails_before_boot_configuration_is_published() {
    let mut importer = RecordingImporter::<X86Register>::new();
    let command = "x".repeat(COMMAND_LINE_SIZE + 1);
    let res = load_openhcl_x64(
        &mut importer,
        &mut test_elf(0x100000, &[(0x100000, HV_PAGE_SIZE)]),
        &mut test_elf(0, &[(0, HV_PAGE_SIZE)]),
        None,
        CommandLineType::Static(&command),
        None,
        Some(0x400000 / HV_PAGE_SIZE),
        0x10000,
        no_vtl0(),
    );
    assert!(matches!(res, Err(Error::CommandLineSize(a)) if a == COMMAND_LINE_SIZE + 1));
    assert!(
        importer
            .pages
            .iter()
            .all(|r| ["underhill-kernel", "underhill-boot-shim"].contains(&r.tag))
    );
    assert!(
        importer.areas.is_empty()
            && importer.parameters.is_empty()
            && importer.registers.is_empty()
    );
}

fn arm_vtl0() -> Vtl0Config<'static> {
    Vtl0Config {
        supports_pcat: false,
        supports_uefi: Some((
            crate::uefi::LoadInfo {
                firmware_base: 0x100000,
                firmware_size: 0x10000,
                total_size: 0x20000,
            },
            vec![0xa6; HV_PAGE_SIZE as usize],
        )),
        supports_linux: None,
    }
}

fn verify_arm64_openhcl_load(with_initrd: bool) {
    let mut importer = RecordingImporter::<Aarch64Register>::new();
    let mut kernel = test_arm64_image();
    let expected_kernel = kernel.get_ref().clone();
    let mut initrd = Cursor::new(b"123456789".to_vec());
    let initrd_cfg = with_initrd.then_some((&mut initrd as &mut dyn ReadSeek, 9));
    load_openhcl_arm64(
        &mut importer,
        &mut kernel,
        &mut test_elf_for_arch(object::elf::EM_AARCH64, 0, &[(0, HV_PAGE_SIZE)]),
        CommandLineType::Static("console=ttyAMA0"),
        initrd_cfg,
        Some(0x400000 / HV_PAGE_SIZE),
        0x10000,
        arm_vtl0(),
    )
    .unwrap();
    let k = importer
        .pages
        .iter()
        .find(|r| r.tag == "linux-kernel")
        .unwrap();
    assert_eq!((k.base * HV_PAGE_SIZE, k.count), (0x600000, 1));
    assert_eq!(k.data, expected_kernel);
    assert!(matches!(k.acceptance, BootPageAcceptance::Exclusive));
    let shim_base = if with_initrd { 0x801000 } else { 0x601000 };
    assert_register(&importer.registers, Aarch64Register::Pc(shim_base));
    assert_register(&importer.registers, Aarch64Register::X0(8192));
    let p = importer
        .pages
        .iter()
        .find(|r| r.tag == "underhill-shim-params")
        .unwrap();
    let p = ShimParamsRaw::read_from_prefix(&p.data).unwrap().0;
    assert_eq!(
        (p.initrd_size, p.initrd_crc),
        if with_initrd { (9, 0xcbf43926) } else { (0, 0) }
    );
    assert_eq!(
        importer.pages.iter().any(|r| r.tag == "linux-initrd"),
        with_initrd
    );
    if with_initrd {
        assert_eq!(p.initrd_offset, -(HV_PAGE_SIZE as i64));
        let r = importer
            .pages
            .iter()
            .find(|r| r.tag == "linux-initrd")
            .unwrap();
        assert_eq!(
            (r.base * HV_PAGE_SIZE, r.count, r.acceptance),
            (0x800000, 1, BootPageAcceptance::Exclusive)
        );
        assert_eq!(&r.data[..9], b"123456789");
        assert!(r.data[9..].iter().all(|b| *b == 0));
    }
    assert_eq!(
        (p.bounce_buffer_size, p.sidecar_size, p.memory_size),
        (0, 0, 0x10000 * HV_PAGE_SIZE)
    );
    let ctx = importer
        .pages
        .iter()
        .find(|r| r.tag == "openhcl-uefi-vp-context")
        .unwrap();
    assert_eq!(
        (ctx.count, ctx.data.as_slice()),
        (1, vec![0xa6; HV_PAGE_SIZE as usize].as_slice())
    );
    let m = importer
        .pages
        .iter()
        .find(|r| r.tag == "underhill-measured-config")
        .unwrap();
    let m = ParavisorMeasuredVtl0Config::read_from_prefix(&m.data)
        .unwrap()
        .0;
    assert!(m.supported_vtl0.uefi_supported() && !m.supported_vtl0.pcat_supported());
    assert_eq!(
        (
            m.uefi_info.firmware.base_page_number,
            m.uefi_info.firmware.page_count
        ),
        (0x100000 / HV_PAGE_SIZE, 0x20000 / HV_PAGE_SIZE)
    );
    assert_config_announcements(&importer);
}

// Test: Load ARM64 OpenHCL with and without initrd and with VTL0 UEFI.
// Expected: Kernel, context, PC/X0, CRC, UEFI metadata, and config match ABI.
#[test]
fn arm64_load_preserves_kernel_initrd_boot_registers_and_uefi_context() {
    verify_arm64_openhcl_load(false);
    verify_arm64_openhcl_load(true);
}

// Test: Supply unaligned ARM64 OpenHCL base or size with valid VTL0 config.
// Expected: MemoryUnaligned returns without importing pages or registers.
#[test]
fn arm64_unaligned_memory_is_rejected_before_guest_imports() {
    for (base, count, offending) in [
        (Some(1), 512, HV_PAGE_SIZE),
        (Some(512), 513, 513 * HV_PAGE_SIZE),
    ] {
        let mut importer = RecordingImporter::<Aarch64Register>::new();
        let res = load_openhcl_arm64(
            &mut importer,
            &mut Cursor::new(Vec::<u8>::new()),
            &mut Cursor::new(Vec::<u8>::new()),
            CommandLineType::Static(""),
            None,
            base,
            count,
            arm_vtl0(),
        );
        assert!(matches!(res, Err(Error::MemoryUnaligned(a)) if a == offending));
        assert!(
            importer.pages.is_empty() && importer.areas.is_empty() && importer.registers.is_empty()
        );
    }
}
