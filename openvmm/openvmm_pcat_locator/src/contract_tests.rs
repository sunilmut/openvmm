// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::RomFileLocation;
use crate::find_pcat_bios;
use crate::find_svga_bios;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use test_with_tracing::test;

fn verify_location(mut location: RomFileLocation, start: u64, expected: &[u8]) {
    assert_eq!(location.start, start);
    assert_eq!(location.len, expected.len());
    location.file.seek(SeekFrom::Start(location.start)).unwrap();
    let mut data = Vec::new();
    location
        .file
        .take(location.len as u64)
        .read_to_end(&mut data)
        .unwrap();
    assert_eq!(data, expected);
}

fn resource_dll(resource_type: &[u8; 4], id: u32, data: &[u8]) -> Vec<u8> {
    let mut image = vec![0; 0x300 + data.len()];
    let u16_at = |image: &mut [u8], offset, value: u16| {
        image[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    };
    let u32_at = |image: &mut [u8], offset, value: u32| {
        image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    // A PE32+ image with one resource section and type/id/language directories.
    u16_at(&mut image, 0, 0x5a4d);
    u32_at(&mut image, 0x3c, 0x80);
    u32_at(&mut image, 0x80, 0x4550);
    u16_at(&mut image, 0x84, 0x8664);
    u16_at(&mut image, 0x86, 1);
    u16_at(&mut image, 0x94, 240);
    u16_at(&mut image, 0x96, 0x2022);
    u16_at(&mut image, 0x98, 0x20b);
    u32_at(&mut image, 0x98 + 108, 16);
    u32_at(&mut image, 0x98 + 128, 0x1000);
    u32_at(&mut image, 0x98 + 132, (0x100 + data.len()) as u32);
    let section = 0x188;
    image[section..section + 5].copy_from_slice(b".rsrc");
    u32_at(&mut image, section + 8, (0x100 + data.len()) as u32);
    u32_at(&mut image, section + 12, 0x1000);
    u32_at(&mut image, section + 16, (0x100 + data.len()) as u32);
    u32_at(&mut image, section + 20, 0x200);
    u32_at(&mut image, section + 36, 0x4000_0040);
    u16_at(&mut image, 0x20c, 1);
    u32_at(&mut image, 0x210, 0x8000_0080);
    u32_at(&mut image, 0x214, 0x8000_0020);
    u16_at(&mut image, 0x22e, 1);
    u32_at(&mut image, 0x230, id);
    u32_at(&mut image, 0x234, 0x8000_0040);
    u16_at(&mut image, 0x24e, 1);
    u32_at(&mut image, 0x250, 0x409);
    u32_at(&mut image, 0x254, 0x60);
    u32_at(&mut image, 0x260, 0x1100);
    u32_at(&mut image, 0x264, data.len() as u32);
    u16_at(&mut image, 0x280, 4);
    for (i, byte) in resource_type.iter().enumerate() {
        u16_at(&mut image, 0x282 + i * 2, u16::from(*byte));
    }
    image[0x300..].copy_from_slice(data);
    image
}

// Test: Explicit raw BIOS/VGA files have normal sizes or a documented size warning.
// Expected: The opened ROM owns the original file bytes and exposes the whole blob,
//       including nonstandard length; a missing explicit file never falls back.
#[test]
fn explicit_raw_roms_and_missing_path() {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    for len in [256 * 1024, 48 * 1024, 13] {
        let path = directory.path().join(format!("raw-{len}.bin"));
        let data = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        std::fs::write(&path, &data).unwrap();
        verify_location(find_pcat_bios(Some(&path)).unwrap(), 0, &data);
        verify_location(find_svga_bios(Some(&path)).unwrap(), 0, &data);
    }
    let missing = directory.path().join("missing.bin");
    for error in [
        find_pcat_bios(Some(&missing)).unwrap_err(),
        find_svga_bios(Some(&missing)).unwrap_err(),
    ] {
        assert!(error.to_string().contains("missing.bin"));
        assert!(error.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        }));
    }
}

// Test: BIOS and VGA PE resources have independent type/ID descriptors.
// Expected: Each locator returns the resource byte range rather than PE headers;
//       a recognized DLL containing only the other resource is not treated as raw.
#[test]
fn explicit_dll_resources_are_not_whole_file_roms() {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let bios_path = directory.path().join("original-bios.dll");
    let bios = vec![0xab; 256 * 1024];
    std::fs::write(&bios_path, resource_dll(b"VMFW", 13500, &bios)).unwrap();
    verify_location(find_pcat_bios(Some(&bios_path)).unwrap(), 0x300, &bios);
    assert!(find_svga_bios(Some(&bios_path)).is_err());

    let vga_path = directory.path().join("original-vga.dll");
    let vga = vec![0xcd; 48 * 1024];
    std::fs::write(&vga_path, resource_dll(b"BIOS", 13501, &vga)).unwrap();
    verify_location(find_svga_bios(Some(&vga_path)).unwrap(), 0x300, &vga);
    assert!(find_pcat_bios(Some(&vga_path)).is_err());
}

// Test: Empty and truncated PE-like blobs and short PE resources use explicit paths.
// Expected: Raw detection ignores extensions; valid resources retain their declared
//       range, including zero length, without including headers or trailing bytes.
#[test]
fn explicit_probe_boundaries_and_resource_lengths() {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = directory.path().join("raw.dll");
    for data in [
        vec![],
        b"MZ".to_vec(),
        [b"MZ".as_slice(), &[0; 62]].concat(),
    ] {
        std::fs::write(&path, &data).unwrap();
        verify_location(find_pcat_bios(Some(&path)).unwrap(), 0, &data);
        verify_location(find_svga_bios(Some(&path)).unwrap(), 0, &data);
    }

    let path = directory.path().join("resource.bin");
    for len in [0, 1, 17] {
        let data = (0..len).map(|i| (i * 13 + 7) as u8).collect::<Vec<_>>();
        // Even an empty resource must point inside its mapped section.
        let stored = if data.is_empty() {
            vec![0xfe]
        } else {
            data.clone()
        };
        let mut bios_image = resource_dll(b"VMFW", 13500, &stored);
        bios_image[0x264..0x268].copy_from_slice(&(len as u32).to_le_bytes());
        bios_image.extend_from_slice(b"not part of the ROM");
        std::fs::write(&path, &bios_image).unwrap();
        verify_location(find_pcat_bios(Some(&path)).unwrap(), 0x300, &data);

        let mut vga_image = resource_dll(b"BIOS", 13501, &stored);
        vga_image[0x264..0x268].copy_from_slice(&(len as u32).to_le_bytes());
        vga_image.extend_from_slice(b"not part of the ROM");
        std::fs::write(&path, &vga_image).unwrap();
        verify_location(find_svga_bios(Some(&path)).unwrap(), 0x300, &data);
    }
}

// Test: Recognized DLLs have a wrong resource ID or malformed resource directories.
// Expected: Neither locator silently falls back to raw bytes or a default file;
//       failures leave an opened peer intact and a corrected explicit file works.
#[test]
fn explicit_resource_errors_preserve_peers_and_recover() {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = directory.path().join("candidate.dll");
    let peer_path = directory.path().join("peer.bin");
    let peer_data = b"unaffected peer";
    std::fs::write(&peer_path, peer_data).unwrap();

    for (resource_type, id) in [(b"VMFW", 13500u32), (b"BIOS", 13501)] {
        let locator: fn(Option<&std::path::Path>) -> anyhow::Result<RomFileLocation> =
            if resource_type == b"VMFW" {
                find_pcat_bios
            } else {
                find_svga_bios
            };
        for defect in 0..4 {
            let peer = find_pcat_bios(Some(&peer_path)).unwrap();
            let data = b"corrected resource";
            let mut image = resource_dll(resource_type, id, data);
            match defect {
                0 => image[0x230..0x234].copy_from_slice(&(id + 1).to_le_bytes()),
                1 => image[0x98 + 128..0x98 + 136].fill(0),
                2 => image[0x24e..0x250].fill(0),
                3 => image[0x260..0x264].copy_from_slice(&0x9000_0000u32.to_le_bytes()),
                _ => unreachable!(),
            }
            std::fs::write(&path, image).unwrap();
            assert!(locator(Some(&path)).is_err(), "resource defect {defect}");
            verify_location(peer, 0, peer_data);

            std::fs::write(&path, resource_dll(resource_type, id, data)).unwrap();
            verify_location(locator(Some(&path)).unwrap(), 0x300, data);
        }
    }
}

// Test: Multiple returned ROM handles outlive replacement of their explicit path.
// Expected: Each opened handle retains its original file and independent cursor;
//       subsequent lookup returns only the replacement bytes and resource range.
#[test]
fn returned_handles_are_independent_of_path_replacement() {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = directory.path().join("firmware.bin");
    let replacement = directory.path().join("replacement.bin");
    let original = b"original ROM bytes";
    let updated = b"replacement ROM bytes with a different length";

    for resource in [false, true] {
        let (old_image, new_image, start) = if resource {
            (
                resource_dll(b"VMFW", 13500, original),
                resource_dll(b"VMFW", 13500, updated),
                0x300,
            )
        } else {
            (original.to_vec(), updated.to_vec(), 0)
        };
        std::fs::write(&path, old_image).unwrap();
        let mut first = find_pcat_bios(Some(&path)).unwrap();
        let mut second = find_pcat_bios(Some(&path)).unwrap();
        let second_position = second.file.stream_position().unwrap();
        first.file.seek(SeekFrom::Start(start + 3)).unwrap();
        let mut byte = [0];
        first.file.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [original[3]]);
        assert_eq!(second.file.stream_position().unwrap(), second_position);
        std::fs::write(&replacement, new_image).unwrap();
        std::fs::rename(&replacement, &path).unwrap();

        verify_location(first, start, original);
        verify_location(second, start, original);
        verify_location(find_pcat_bios(Some(&path)).unwrap(), start, updated);
    }
}
