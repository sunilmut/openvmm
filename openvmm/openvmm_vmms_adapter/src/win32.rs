// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Minimal Windows API helpers for process handle duplication, named-pipe
//! security descriptors, and `HRESULT` conversion.

// UNSAFETY: Calling Windows C APIs (`DuplicateHandle`, `SetNamedSecurityInfoW`,
// `ConvertStringSecurityDescriptorToSecurityDescriptorW`, `LocalFree`).
#![expect(unsafe_code)]

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::AsHandle as _;
use std::os::windows::io::AsRawHandle as _;
use std::os::windows::io::BorrowedHandle;
use std::os::windows::io::FromRawHandle as _;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::process::Child;
use std::ptr;
use windows_sys::Win32::Foundation::DUPLICATE_SAME_ACCESS;
use windows_sys::Win32::Foundation::DuplicateHandle;
use windows_sys::Win32::Foundation::E_FAIL;
use windows_sys::Win32::Foundation::E_INVALIDARG;
use windows_sys::Win32::Foundation::E_NOINTERFACE;
use windows_sys::Win32::Foundation::E_POINTER;
use windows_sys::Win32::Foundation::E_UNEXPECTED;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Foundation::S_OK;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::Authorization::SDDL_REVISION_1;
use windows_sys::Win32::Security::Authorization::SE_FILE_OBJECT;
use windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW;
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::GetSecurityDescriptorDacl;
use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;
use windows_sys::Win32::Storage::FileSystem::SECURITY_ANONYMOUS;
use windows_sys::Win32::Storage::FileSystem::SECURITY_SQOS_PRESENT;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::core::HRESULT;

/// Windows `S_OK`.
pub const HR_OK: HRESULT = S_OK;
/// Windows `E_POINTER`.
pub const HR_POINTER: HRESULT = E_POINTER;
/// Windows `E_INVALIDARG`.
pub const HR_INVALIDARG: HRESULT = E_INVALIDARG;
/// Windows `E_NOINTERFACE`.
pub const HR_NOINTERFACE: HRESULT = E_NOINTERFACE;
/// Windows `E_FAIL`.
pub const HR_FAIL: HRESULT = E_FAIL;
/// Windows `E_UNEXPECTED`.
pub const HR_UNEXPECTED: HRESULT = E_UNEXPECTED;
/// Process creation flag suppressing a console window.
pub const FLAG_CREATE_NO_WINDOW: u32 = CREATE_NO_WINDOW;
/// Security Quality of Service flags preventing a named-pipe server from
/// impersonating the calling `vmms.exe` service account.
pub const PIPE_CLIENT_SQOS_FLAGS: u32 = SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS;

const PIPE_PREFIX: &str = r"\\.\pipe\";
const MAX_PIPE_NAME_CHARS: usize = 256;

/// Validates that `pipe_path` is a local Win32 named pipe path (`\\.\pipe\<name>`)
/// with a single safe pipe name segment and no path traversal characters.
pub fn validate_named_pipe_path(pipe_path: &Path) -> io::Result<()> {
    let raw = pipe_path.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "named pipe path is not valid UTF-8",
        )
    })?;
    if raw.len() <= PIPE_PREFIX.len() || !raw[..PIPE_PREFIX.len()].eq_ignore_ascii_case(PIPE_PREFIX)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "named pipe path must start with '\\\\.\\pipe\\'",
        ));
    }
    let name = &raw[PIPE_PREFIX.len()..];
    if name.is_empty()
        || name.len() > MAX_PIPE_NAME_CHARS
        || name.contains('\\')
        || name.contains('/')
        || name.contains('\0')
        || name.contains("..")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "named pipe name contains disallowed path characters",
        ));
    }
    Ok(())
}

/// Converts a Win32 error code into an `HRESULT` matching `HRESULT_FROM_WIN32`.
pub const fn hr_from_win32(code: u32) -> HRESULT {
    if code == 0 {
        HR_OK
    } else {
        ((code & 0x0000_FFFF) | (7 << 16) | 0x8000_0000) as HRESULT
    }
}

/// Maps an `anyhow::Error` to an `HRESULT`, preserving Win32 OS error codes when present.
pub fn hr_from_error(err: &anyhow::Error) -> HRESULT {
    for cause in err.chain() {
        if let Some(io_err) = cause.downcast_ref::<io::Error>() {
            if let Some(raw) = io_err.raw_os_error() {
                return hr_from_win32(raw as u32);
            }
        }
    }
    HR_FAIL
}

/// Duplicates a borrowed Windows handle into the current process.
///
/// The caller takes ownership of the returned raw `HANDLE` and is responsible
/// for closing it via `CloseHandle`.
pub fn duplicate_handle_raw(source: BorrowedHandle<'_>) -> io::Result<HANDLE> {
    let raw = source.as_raw_handle() as HANDLE;
    let mut duplicated: HANDLE = ptr::null_mut();

    // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle, `source` is
    // borrowed from a live handle, and `duplicated` is a valid out-pointer.
    let ok = unsafe {
        let current = GetCurrentProcess();
        DuplicateHandle(
            current,
            raw,
            current,
            &mut duplicated,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(duplicated)
}

/// Duplicates the process handle of a spawned child into an [`OwnedHandle`]
/// so it can be stored independently of [`Child`] and duplicated lock-free.
pub fn duplicate_process_handle_owned(child: &Child) -> io::Result<OwnedHandle> {
    let raw = duplicate_handle_raw(child.as_handle())?;
    // SAFETY: `raw` is a newly duplicated handle owned exclusively by this caller.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

/// RAII guard for buffers allocated by `LocalAlloc` (such as security descriptors).
struct LocalAllocGuard(PSECURITY_DESCRIPTOR);

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`
            // and has not yet been freed.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// Grants read/write access on an existing Win32 named pipe to
/// `BUILTIN\Administrators` (while keeping full control for `LocalSystem`) so
/// interactive tools such as `hvc.exe serial` can connect when `openvmm.exe`
/// runs under the `vmms` service account.
pub fn grant_pipe_access_to_admins(pipe_path: &Path) -> io::Result<()> {
    // Defense in depth: never invoke SetNamedSecurityInfoW(SE_FILE_OBJECT) on
    // anything other than a validated local Win32 named pipe path.
    validate_named_pipe_path(pipe_path)?;

    let sddl = encode_wide_nul(OsStr::new("D:(A;;GA;;;SY)(A;;GRGW;;;BA)"));
    let mut raw_sd: PSECURITY_DESCRIPTOR = ptr::null_mut();

    // SAFETY: `sddl` is a NUL-terminated UTF-16 string and `raw_sd` is a valid
    // out-pointer; on success `LocalAllocGuard` frees `raw_sd`.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut raw_sd,
            ptr::null_mut(),
        )
    };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    let _sd_guard = LocalAllocGuard(raw_sd);

    let mut dacl_present = 0;
    let mut dacl_defaulted = 0;
    let mut dacl = ptr::null_mut();

    // SAFETY: `raw_sd` is a valid security descriptor owned by `_sd_guard` for
    // the remainder of this function.
    let got_dacl = unsafe {
        GetSecurityDescriptorDacl(raw_sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
    };
    if got_dacl == 0 || dacl_present == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut wide_path = encode_wide_nul(pipe_path.as_os_str());
    // SAFETY: `wide_path` is a NUL-terminated mutable UTF-16 buffer and `dacl`
    // remains valid while `_sd_guard` is alive.
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

/// Encodes an `OsStr` as a NUL-terminated UTF-16 vector.
pub fn encode_wide_nul(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hr_from_win32_matches_standard_mapping() {
        assert_eq!(hr_from_win32(0), HR_OK);
        assert_eq!(hr_from_win32(2), 0x8007_0002u32 as HRESULT);
        assert_eq!(hr_from_win32(5), 0x8007_0005u32 as HRESULT);
    }

    #[test]
    fn validate_named_pipe_path_accepts_valid_and_rejects_traversal() {
        assert!(validate_named_pipe_path(Path::new(r"\\.\pipe\UbuntuOpenVmmL2-com1")).is_ok());
        assert!(validate_named_pipe_path(Path::new(r"\\.\PIPE\vmms-test_01")).is_ok());

        assert!(validate_named_pipe_path(Path::new(r"C:\Windows\System32\cmd.exe")).is_err());
        assert!(validate_named_pipe_path(Path::new(r"\\.\pipe\")).is_err());
        assert!(validate_named_pipe_path(Path::new(r"\\.\pipe\..\escape")).is_err());
        assert!(validate_named_pipe_path(Path::new(r"\\.\pipe\nested\name")).is_err());
        assert!(validate_named_pipe_path(Path::new(r"\\.\pipe\slash/name")).is_err());
    }
}
