// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Additional C API unit tests for plain, encrypted, and invalid VMGS calls.

use super::*;
use std::ffi::CString;
use std::ptr::null;
use std::ptr::null_mut;

const KEY: &[u8; VMGS_ENCRYPTION_KEY_SIZE] = b"0123456789abcdef0123456789ABCDEF";
const WRONG_KEY: &[u8; VMGS_ENCRYPTION_KEY_SIZE] = b"ffffffffffffffffffffffffffffffff";

fn c(s: impl AsRef<std::ffi::OsStr>) -> CString {
    CString::new(s.as_ref().to_str().unwrap()).unwrap()
}

fn code(e: VmgsError) -> u32 {
    e as u32
}

fn create(path: &CString, size: u64, force: bool, key: Option<&CString>) -> u32 {
    // SAFETY: all pointers are valid NUL-terminated strings or null.
    code(unsafe {
        create_vmgs(
            path.as_ptr(),
            size,
            force,
            key.map_or(null(), |k| k.as_ptr()),
            key.is_some(),
        )
    })
}

fn write(path: &CString, data: &CString, id: FileId, key: Option<&CString>) -> u32 {
    // SAFETY: all pointers are valid NUL-terminated strings or null.
    code(unsafe {
        write_vmgs(
            path.as_ptr(),
            data.as_ptr(),
            id,
            key.map_or(null(), |k| k.as_ptr()),
            key.is_some(),
        )
    })
}

fn read(path: &CString, id: FileId, key: Option<&CString>, buf: &mut [u8]) -> u32 {
    // SAFETY: pointers are valid strings or null and `buf` holds `buf.len()`
    // writable bytes.
    code(unsafe {
        read_vmgs(
            path.as_ptr(),
            id,
            key.map_or(null(), |k| k.as_ptr()),
            key.is_some(),
            buf.as_mut_ptr(),
            buf.len() as u64,
        )
    })
}

fn size(path: &CString, id: FileId) -> Result<u64, u32> {
    let mut out = 0;
    // SAFETY: `path` is a valid string and `out` is a valid u64.
    match code(unsafe { query_size_vmgs(path.as_ptr(), id, &mut out) }) {
        0 => Ok(out),
        e => Err(e),
    }
}

fn write_fixture_file(dir: &tempfile::TempDir, name: &str, bytes: &[u8]) -> CString {
    let path = dir.path().join(name);
    std::fs::write(&path, bytes).unwrap();
    c(path)
}

// Test: Create a default-size VMGS file, write a multi-block payload, query
//       its size, and read it back through the C API.
// Expected: Default size includes the 512-byte VHD footer, unwritten IDs fail
//       query, and the read returns the exact written bytes.
#[test]
fn plain_files_round_trip_through_the_c_api() {
    let dir = tempfile::tempdir().unwrap();
    let vmgs_path = dir.path().join("a.vmgs");
    let vmgs = c(&vmgs_path);
    let payload: Vec<u8> = (0..=255u8).cycle().take(10_000).collect();
    let data = write_fixture_file(&dir, "data.bin", &payload);

    assert_eq!(create(&vmgs, 0, false, None), code(VmgsError::Ok));
    assert_eq!(
        std::fs::metadata(&vmgs_path).unwrap().len(),
        VMGS_DEFAULT_CAPACITY + 512
    );
    let id = FileId::BIOS_NVRAM;
    assert_eq!(size(&vmgs, id), Err(code(VmgsError::FileInfoNotAllocated)));
    assert_eq!(write(&vmgs, &data, id, None), code(VmgsError::Ok));
    assert_eq!(size(&vmgs, id), Ok(payload.len() as u64));

    let mut buf = vec![0u8; payload.len()];
    assert_eq!(read(&vmgs, id, None, &mut buf), code(VmgsError::Ok));
    assert_eq!(buf, payload);
}

// Test: Read with a too-small buffer and read an unwritten FileId.
// Expected: Too-small buffers fail with InvalidBufSize without modifying the
//       buffer, and unwritten FileIds fail with FileInfoNotAllocated.
#[test]
fn read_rejects_short_buffer_and_unwritten_file_id() {
    let dir = tempfile::tempdir().unwrap();
    let vmgs = c(dir.path().join("short.vmgs"));
    let payload: Vec<u8> = (0..=255u8).cycle().take(10_000).collect();
    let data = write_fixture_file(&dir, "data.bin", &payload);

    assert_eq!(create(&vmgs, 0, false, None), code(VmgsError::Ok));
    assert_eq!(
        write(&vmgs, &data, FileId::BIOS_NVRAM, None),
        code(VmgsError::Ok)
    );
    let mut short = vec![0xeeu8; payload.len() - 1];
    assert_eq!(
        read(&vmgs, FileId::BIOS_NVRAM, None, &mut short),
        code(VmgsError::InvalidBufSize)
    );
    assert!(short.iter().all(|&b| b == 0xee));
    let mut buf = vec![0xddu8; payload.len()];
    assert_eq!(
        read(&vmgs, FileId::TPM_PPI, None, &mut buf),
        code(VmgsError::FileInfoNotAllocated)
    );
    assert!(buf.iter().all(|&b| b == 0xdd));
}

// Test: Create an encrypted VMGS file, write a secret, and read it back.
// Expected: Reading with the matching encryption key returns the plaintext.
#[test]
fn encrypted_files_round_trip_with_matching_key() {
    let dir = tempfile::tempdir().unwrap();
    let vmgs = c(dir.path().join("e.vmgs"));
    let data = write_fixture_file(&dir, "secret.bin", b"secret payload");
    let key = CString::new(KEY.as_slice()).unwrap();
    let id = FileId::GUEST_SECRET_KEY;

    assert_eq!(create(&vmgs, 0, false, Some(&key)), code(VmgsError::Ok));
    assert_eq!(write(&vmgs, &data, id, Some(&key)), code(VmgsError::Ok));
    let mut buf = vec![0u8; 14];
    assert_eq!(read(&vmgs, id, Some(&key), &mut buf), code(VmgsError::Ok));
    assert_eq!(&buf, b"secret payload");
}

// Test: Read and write an encrypted VMGS entry with wrong or short keys.
// Expected: Wrong keys fail with DecryptionFailed without touching output
//       buffers, and short keys fail with InvalidString.
#[test]
fn encrypted_files_reject_wrong_and_short_keys() {
    let dir = tempfile::tempdir().unwrap();
    let vmgs = c(dir.path().join("e_wrong.vmgs"));
    let data = write_fixture_file(&dir, "secret.bin", b"secret payload");
    let key = CString::new(KEY.as_slice()).unwrap();
    let wrong = CString::new(WRONG_KEY.as_slice()).unwrap();
    let short = CString::new(b"short".as_slice()).unwrap();
    let id = FileId::GUEST_SECRET_KEY;

    assert_eq!(create(&vmgs, 0, false, Some(&key)), code(VmgsError::Ok));
    assert_eq!(write(&vmgs, &data, id, Some(&key)), code(VmgsError::Ok));
    let mut untouched = vec![0xbbu8; 14];
    assert_eq!(
        read(&vmgs, id, Some(&wrong), &mut untouched),
        code(VmgsError::DecryptionFailed)
    );
    assert!(untouched.iter().all(|&b| b == 0xbb));
    assert_eq!(
        read(&vmgs, id, Some(&short), &mut untouched),
        code(VmgsError::InvalidString)
    );
    assert_eq!(
        write(&vmgs, &data, id, Some(&wrong)),
        code(VmgsError::DecryptionFailed)
    );
}

// Test: Read an encrypted VMGS entry without providing an encryption key.
// Expected: The read fails with CantReadFile and leaves the buffer intact.
#[test]
fn encrypted_file_read_without_key_leaves_buffer_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let vmgs = c(dir.path().join("e_nokey.vmgs"));
    let data_path = dir.path().join("secret.bin");
    std::fs::write(&data_path, b"secret payload").unwrap();
    let key = CString::new(KEY.as_slice()).unwrap();

    assert_eq!(create(&vmgs, 0, false, Some(&key)), code(VmgsError::Ok));
    assert_eq!(
        write(&vmgs, &c(&data_path), FileId::GUEST_SECRET_KEY, Some(&key)),
        code(VmgsError::Ok)
    );
    let mut plain = vec![0xaau8; 14];
    assert_eq!(
        read(&vmgs, FileId::GUEST_SECRET_KEY, None, &mut plain),
        code(VmgsError::CantReadFile)
    );
    assert!(plain.iter().all(|&b| b == 0xaa));
}

// Test: Create VMGS files with invalid sizes, valid explicit size, and
//       overwrite with force false versus true.
// Expected: Unaligned or too-small sizes fail; existing files are preserved
//       unless force is true.
#[test]
fn create_validates_file_sizes_and_force_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let vmgs = c(dir.path().join("x.vmgs"));
    for bad_size in [512u64, (VMGS_BYTES_PER_BLOCK * 4) as u64 + 1, 1] {
        assert_eq!(
            create(&vmgs, bad_size, false, None),
            code(VmgsError::InvalidFileSize),
            "{bad_size}"
        );
    }
    let valid_size = (VMGS_BYTES_PER_BLOCK * 4) as u64 * 64;
    assert_eq!(create(&vmgs, valid_size, false, None), code(VmgsError::Ok));
    assert_eq!(create(&vmgs, 0, false, None), code(VmgsError::FileExists));
    assert_eq!(create(&vmgs, 0, true, None), code(VmgsError::Ok));
}

// Test: Pass null pointers to C API entry points.
// Expected: Every required null pointer returns NullParam before disk access.
#[test]
fn c_api_rejects_null_pointers() {
    let dir = tempfile::tempdir().unwrap();
    let vmgs = c(dir.path().join("nulls.vmgs"));
    assert_eq!(create(&vmgs, 0, false, None), code(VmgsError::Ok));
    let mut out = 0;
    let mut buf = [0u8; 4];
    // SAFETY: null pointers are rejected before any access; `vmgs`, `out`,
    // and `buf` are valid for the duration of each call.
    let results = unsafe {
        let (p, id) = (vmgs.as_ptr(), FileId::BIOS_NVRAM);
        [
            create_vmgs(null(), 0, false, null(), false),
            query_size_vmgs(p, id, null_mut()),
            query_size_vmgs(null(), id, &mut out),
            read_vmgs(p, id, null(), false, null_mut(), 4),
            read_vmgs(p, id, null(), true, buf.as_mut_ptr(), 4),
            write_vmgs(p, null(), id, null(), false),
            write_vmgs(p, p, id, null(), true),
        ]
    };
    for err in results {
        assert_eq!(code(err), code(VmgsError::NullParam));
    }
}

// Test: Pass non-UTF-8 C strings as VMGS file paths.
// Expected: Non-UTF-8 paths fail with InvalidString.
#[test]
fn c_api_rejects_non_utf8_paths() {
    let non_utf8 = CString::new(vec![0xff, 0xfe]).unwrap();
    assert_eq!(
        create(&non_utf8, 0, false, None),
        code(VmgsError::InvalidString)
    );
    assert_eq!(
        size(&non_utf8, FileId::BIOS_NVRAM),
        Err(code(VmgsError::InvalidString))
    );
}

// Test: Access missing files and a zero-filled non-VMGS disk file.
// Expected: Missing source data returns CantOpenFile, and missing or invalid
//       VMGS disks return FileDisk.
#[test]
fn missing_and_non_vmgs_files_return_specific_errors() {
    let dir = tempfile::tempdir().unwrap();
    let vmgs = c(dir.path().join("valid.vmgs"));
    assert_eq!(create(&vmgs, 0, false, None), code(VmgsError::Ok));
    let missing = c(dir.path().join("missing"));
    assert_eq!(
        write(&vmgs, &missing, FileId::BIOS_NVRAM, None),
        code(VmgsError::CantOpenFile)
    );
    assert_eq!(
        size(&missing, FileId::BIOS_NVRAM),
        Err(code(VmgsError::FileDisk))
    );
    let junk = dir.path().join("junk.vmgs");
    std::fs::write(&junk, vec![0u8; 1024 * 1024]).unwrap();
    assert_eq!(
        size(&c(&junk), FileId::BIOS_NVRAM),
        Err(code(VmgsError::FileDisk))
    );
}
