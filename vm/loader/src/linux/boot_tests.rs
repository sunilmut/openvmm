// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Additional bzImage, ARM64 flat kernel, and direct boot register tests.

use super::*;
use crate::paravisor::tests::RecordingImporter;
use std::io::Cursor;
use test_with_tracing::test;

pub(crate) fn test_elf(entrypoint: u64, load_segments: &[(u64, u64)]) -> Cursor<Vec<u8>> {
    test_elf_for_arch(object::elf::EM_X86_64, entrypoint, load_segments)
}

pub(crate) fn test_elf_for_arch(
    machine: u16,
    entrypoint: u64,
    load_segments: &[(u64, u64)],
) -> Cursor<Vec<u8>> {
    use object::LittleEndian;
    use object::U16;
    use object::U32;
    use object::U64;
    use object::elf;

    let header_size = size_of::<elf::FileHeader64<LittleEndian>>();
    let header = elf::FileHeader64::<LittleEndian> {
        e_ident: elf::Ident {
            magic: elf::ELFMAG,
            class: elf::ELFCLASS64,
            data: elf::ELFDATA2LSB,
            version: elf::EV_CURRENT,
            os_abi: elf::ELFOSABI_NONE,
            abi_version: 0,
            padding: [0; 7],
        },
        e_type: U16::new(LittleEndian, elf::ET_EXEC),
        e_machine: U16::new(LittleEndian, machine),
        e_version: U32::new(LittleEndian, elf::EV_CURRENT.into()),
        e_entry: U64::new(LittleEndian, entrypoint),
        e_phoff: U64::new(LittleEndian, header_size as u64),
        e_shoff: U64::new(LittleEndian, 0),
        e_flags: U32::new(LittleEndian, 0),
        e_ehsize: U16::new(LittleEndian, header_size as u16),
        e_phentsize: U16::new(
            LittleEndian,
            size_of::<elf::ProgramHeader64<LittleEndian>>() as u16,
        ),
        e_phnum: U16::new(LittleEndian, load_segments.len().try_into().unwrap()),
        e_shentsize: U16::new(
            LittleEndian,
            size_of::<elf::SectionHeader64<LittleEndian>>() as u16,
        ),
        e_shnum: U16::new(LittleEndian, 0),
        e_shstrndx: U16::new(LittleEndian, 0),
    };
    let mut image = object::pod::bytes_of(&header).to_vec();
    for &(paddr, memsz) in load_segments {
        let ph = elf::ProgramHeader64::<LittleEndian> {
            p_type: U32::new(LittleEndian, elf::PT_LOAD),
            p_flags: U32::new(LittleEndian, elf::PF_R | elf::PF_X),
            p_offset: U64::new(LittleEndian, 0),
            p_vaddr: U64::new(LittleEndian, paddr),
            p_paddr: U64::new(LittleEndian, paddr),
            p_filesz: U64::new(LittleEndian, 0),
            p_memsz: U64::new(LittleEndian, memsz),
            p_align: U64::new(LittleEndian, HV_PAGE_SIZE),
        };
        image.extend_from_slice(object::pod::bytes_of(&ph));
    }
    Cursor::new(image)
}

pub(crate) fn test_arm64_image() -> Cursor<Vec<u8>> {
    let header = Aarch64ImageHeader {
        image_size: HV_PAGE_SIZE,
        flags: Aarch64ImageFlags::new()
            .with_page_size(Aarch64ImagePageSize::PAGE4_K)
            .with_any_start_address(true)
            .into(),
        magic: *b"ARM\x64",
        ..FromZeros::new_zeroed()
    };
    let mut image = vec![0x5a; HV_PAGE_SIZE as usize];
    image[..size_of::<Aarch64ImageHeader>()].copy_from_slice(header.as_bytes());
    Cursor::new(image)
}

fn make_test_bzimage() -> Vec<u8> {
    let setup_sects: u8 = 1;
    let pm_offset = (setup_sects as u32 + 1) * 512;
    let pm_code = vec![0xcc; 1024];
    let mut image = vec![0u8; pm_offset as usize + pm_code.len()];
    image[0x1f1] = setup_sects;
    image[0x1fe..0x200].copy_from_slice(&0xaa55u16.to_le_bytes());
    image[0x202..0x206].copy_from_slice(b"HdrS");
    image[0x206..0x208].copy_from_slice(&0x020fu16.to_le_bytes());
    image[0x211] = 0x01; // LOADED_HIGH
    image[0x236..0x238].copy_from_slice(&0x0001u16.to_le_bytes()); // XLF_KERNEL_64
    image[0x258..0x260].copy_from_slice(&0x1000000u64.to_le_bytes());
    image[0x1f4..0x1f8].copy_from_slice(&((pm_code.len() as u32) / 16).to_le_bytes());
    image[0x260..0x264].copy_from_slice(&0x1000000u32.to_le_bytes());
    image[pm_offset as usize..].copy_from_slice(&pm_code);
    image
}

fn run_bzimage_case(with_initrd: bool) {
    let mut importer = RecordingImporter::<X86Register>::new();
    let mut kernel = Cursor::new(make_test_bzimage());
    let mut initrd = Cursor::new(b"initrd-data".to_vec());
    let config = with_initrd.then_some(InitrdConfig {
        initrd: &mut initrd,
        size: 11,
        initrd_address: InitrdAddressType::AfterKernel,
    });
    let info = load_kernel_and_initrd_x64(&mut importer, &mut kernel, 0x400000, config).unwrap();
    assert_eq!(
        (info.kernel.gpa, info.kernel.size, info.kernel.entrypoint),
        (0x400000, HV_PAGE_SIZE, 0x400200)
    );
    assert!(info.bzimage_setup_header.is_some());
    let payload = importer
        .pages
        .iter()
        .find(|r| r.tag == "linux-kernel")
        .unwrap();
    assert_eq!((payload.base * HV_PAGE_SIZE, payload.count), (0x400000, 1));
    assert_eq!(&payload.data[..1024], &[0xcc; 1024]);
    assert!(payload.data[1024..].iter().all(|b| *b == 0));
    if with_initrd {
        let initrd = info.initrd.unwrap();
        assert_eq!((initrd.gpa, initrd.size), (0x2000000, 11));
        let imported = importer
            .pages
            .iter()
            .find(|r| r.tag == "linux-initrd")
            .unwrap();
        assert_eq!(imported.base * HV_PAGE_SIZE, initrd.gpa);
        assert_eq!(&imported.data[..11], b"initrd-data");
    } else {
        assert!(info.initrd.is_none());
    }
}

// Test: Load a bzImage whose decompression region exceeds its short payload.
// Expected: Protected-mode payload lands at kernel GPA and initrd follows.
#[test]
fn bzimage_payload_and_initrd_respect_the_decompression_region() {
    run_bzimage_case(false);
    run_bzimage_case(true);
}

fn mutate_arm64_header(case: usize) -> Cursor<Vec<u8>> {
    let mut image = test_arm64_image();
    let mut header = Aarch64ImageHeader::read_from_prefix(image.get_ref())
        .unwrap()
        .0;
    match case {
        0 => header.magic = *b"BAD!",
        1 => {
            header.flags = Aarch64ImageFlags::from(header.flags)
                .with_big_endian(true)
                .into()
        }
        2 => {
            header.flags = Aarch64ImageFlags::from(header.flags)
                .with_page_size(Aarch64ImagePageSize::PAGE16_K)
                .into()
        }
        3 => {
            header.flags = Aarch64ImageFlags::from(header.flags)
                .with_any_start_address(false)
                .into()
        }
        4 => {}
        _ => unreachable!(),
    }
    image.get_mut()[..size_of::<Aarch64ImageHeader>()].copy_from_slice(header.as_bytes());
    if case == 4 {
        image.get_mut().truncate(10);
    }
    image
}

// Test: Reject ARM64 flat images with invalid magic, endian, page, or size.
// Expected: Each returns its exact flat-loader error before any import.
#[test]
fn arm64_flat_image_validation_rejects_unsupported_header_contracts() {
    for case in 0..5 {
        let mut image = mutate_arm64_header(case);
        let mut importer = RecordingImporter::<Aarch64Register>::new();
        let err = load_kernel_and_initrd_arm64(&mut importer, &mut image, 0x600000, None, None)
            .unwrap_err();
        assert!(matches!(
            (case, err),
            (0, Error::FlatLoader(FlatLoaderError::BadImageMagic))
                | (1, Error::FlatLoader(FlatLoaderError::BigEndianKernelImage))
                | (
                    2,
                    Error::FlatLoader(FlatLoaderError::FourKibPageImageIsRequired)
                )
                | (3, Error::FlatLoader(FlatLoaderError::LowMemoryKernel))
                | (4, Error::FlatLoader(FlatLoaderError::ReadKernelImage))
        ));
        assert!(importer.pages.is_empty() && importer.registers.is_empty());
    }
}

// Test: Load an ARM64 image with zero image_size and an opaque DTB payload.
// Expected: File size supplies extent and DTB imports at the next page.
#[test]
fn arm64_flat_image_uses_file_size_and_places_device_tree_after_kernel() {
    let mut image = test_arm64_image();
    let mut header = Aarch64ImageHeader::read_from_prefix(image.get_ref())
        .unwrap()
        .0;
    header.image_size = 0;
    image.get_mut()[..size_of::<Aarch64ImageHeader>()].copy_from_slice(header.as_bytes());
    let blob = b"opaque-device-tree";
    let mut importer = RecordingImporter::<Aarch64Register>::new();
    let info = load_kernel_and_initrd_arm64(&mut importer, &mut image, 0x600000, None, Some(blob))
        .unwrap();
    assert_eq!(
        (info.kernel.gpa, info.kernel.size, info.kernel.entrypoint),
        (0x600000, HV_PAGE_SIZE, 0x600000)
    );
    assert_eq!(info.dtb, Some(0x601000..0x601000 + blob.len() as u64));
    let imported = importer
        .pages
        .iter()
        .find(|r| r.tag == "linux-device-tree")
        .unwrap();
    assert_eq!(
        (imported.base * HV_PAGE_SIZE, imported.count),
        (0x601000, 1)
    );
    assert_eq!(imported.data, blob);
    assert!(matches!(imported.acceptance, BootPageAcceptance::Exclusive));
}

fn verify_arm64_boot_registers(with_dtb: bool) {
    let mut importer = RecordingImporter::<Aarch64Register>::new();
    let info = LoadInfo {
        kernel: KernelInfo {
            gpa: 0x400000,
            size: 0x1000,
            entrypoint: 0x400080,
        },
        initrd: None,
        dtb: with_dtb.then_some(0x600000..0x601000),
        bzimage_setup_header: None,
    };
    set_direct_boot_registers_arm64(&mut importer, &info).unwrap();
    assert!(importer.registers.contains(&Aarch64Register::Pc(0x400080)));
    assert!(importer.registers.contains(&Aarch64Register::Cpsr(0x3c5)));
    assert!(importer.registers.contains(&Aarch64Register::Ttbr0El1(0)));
    assert!(importer.registers.contains(&Aarch64Register::Ttbr1El1(0)));
    assert!(importer.registers.contains(&Aarch64Register::VbarEl1(0)));
    assert_eq!(
        importer.registers.contains(&Aarch64Register::X0(0x600000)),
        with_dtb
    );
    for reg in &importer.registers {
        match reg {
            Aarch64Register::SctlrEl1(v) => assert_eq!(v & 0x1005, 0x1004),
            Aarch64Register::TcrEl1(v) => {
                assert_eq!(v & ((1 << 7) | (1 << 23)), (1 << 7) | (1 << 23))
            }
            _ => {}
        }
    }
}

// Test: Set direct ARM64 Linux boot registers with and without a DTB range.
// Expected: PC, optional X0, CPSR, SCTLR, and TCR match the boot contract.
#[test]
fn arm64_direct_boot_registers_match_linux_entry_and_mmu_contract() {
    verify_arm64_boot_registers(false);
    verify_arm64_boot_registers(true);
}
