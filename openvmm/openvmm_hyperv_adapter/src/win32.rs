// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Windows helpers for the adapter, layered on `pal::windows`.
//!
//! This is the only module in the crate that calls raw Win32 APIs. It
//! provides:
//!
//! - `HRESULT` constants and conversions for the C ABI boundary.
//! - Validation and probing of named-pipe paths (`\\.\pipe\...`).
//! - Token helpers: reading a token's user SID and duplicating a token for
//!   `CreateProcessAsUserW`.
//! - Directory and file helpers that keep a `LocalSystem` service away from
//!   attacker-controlled locations: protected DACLs, atomic directory
//!   creation, and reparse-point rejection.
//! - Launching the `openvmm.exe` worker in a Job Object with process
//!   mitigations.

// UNSAFETY: Calling Windows C APIs not wrapped directly by `pal::windows`
// (`WaitNamedPipeW`, `GetTokenInformation`, `ConvertSidToStringSidW`,
// `SetNamedSecurityInfoW`, `GetSecurityDescriptorDacl`, `GetFileAttributesW`,
// `DuplicateTokenEx`, `AdjustTokenPrivileges`, `GetExitCodeProcess`,
// `TerminateProcess`).
#![expect(unsafe_code)]

use pal::windows::BorrowedHandleExt as _;
use pal::windows::job::Job;
use pal::windows::process::Builder as ProcessBuilder;
use pal::windows::process::ChildProcessPolicy;
use pal::windows::process::MitigationPolicy;
use pal::windows::process::MitigationPolicyAction;
use pal::windows::process::Stdio;
use pal::windows::security::LocalSecurityDescriptor;
use pal::windows::security::create_directory_with_security;
use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::AsHandle as _;
use std::os::windows::io::AsRawHandle as _;
use std::os::windows::io::BorrowedHandle;
use std::os::windows::io::FromRawHandle as _;
use std::os::windows::io::IntoRawHandle as _;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::path::PathBuf;
use std::ptr;
use thiserror::Error;
use windows_sys::Win32::Foundation::E_FAIL;
use windows_sys::Win32::Foundation::E_INVALIDARG;
use windows_sys::Win32::Foundation::E_NOINTERFACE;
use windows_sys::Win32::Foundation::E_POINTER;
use windows_sys::Win32::Foundation::E_UNEXPECTED;
use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows_sys::Win32::Foundation::ERROR_SEM_TIMEOUT;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Foundation::LUID;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Foundation::S_OK;
use windows_sys::Win32::Foundation::STILL_ACTIVE;
use windows_sys::Win32::Security::ACL;
use windows_sys::Win32::Security::AdjustTokenPrivileges;
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::Authorization::SE_FILE_OBJECT;
use windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW;
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::DuplicateTokenEx;
use windows_sys::Win32::Security::GetSecurityDescriptorDacl;
use windows_sys::Win32::Security::GetTokenInformation;
use windows_sys::Win32::Security::LUID_AND_ATTRIBUTES;
use windows_sys::Win32::Security::LookupPrivilegeValueW;
use windows_sys::Win32::Security::PROTECTED_DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::PSID;
use windows_sys::Win32::Security::SE_PRIVILEGE_ENABLED;
use windows_sys::Win32::Security::SecurityImpersonation;
use windows_sys::Win32::Security::TOKEN_ADJUST_DEFAULT;
use windows_sys::Win32::Security::TOKEN_ADJUST_PRIVILEGES;
use windows_sys::Win32::Security::TOKEN_ADJUST_SESSIONID;
use windows_sys::Win32::Security::TOKEN_ASSIGN_PRIMARY;
use windows_sys::Win32::Security::TOKEN_DUPLICATE;
use windows_sys::Win32::Security::TOKEN_PRIVILEGES;
use windows_sys::Win32::Security::TOKEN_QUERY;
use windows_sys::Win32::Security::TOKEN_USER;
use windows_sys::Win32::Security::TokenPrimary;
use windows_sys::Win32::Security::TokenUser;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
use windows_sys::Win32::Storage::FileSystem::GetFileAttributesW;
use windows_sys::Win32::Storage::FileSystem::INVALID_FILE_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::SECURITY_ANONYMOUS;
use windows_sys::Win32::Storage::FileSystem::SECURITY_SQOS_PRESENT;
use windows_sys::Win32::System::Pipes::NMPWAIT_NOWAIT;
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
use windows_sys::Win32::System::Threading::GetExitCodeProcess;
use windows_sys::Win32::System::Threading::TerminateProcess;
use windows_sys::core::HRESULT;
use windows_sys::core::PWSTR;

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
/// Security Quality of Service flags preventing a named-pipe server from
/// impersonating the host process's account.
pub const PIPE_CLIENT_SQOS_FLAGS: u32 = SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS;

/// Prefix of every local Win32 named-pipe path.
const PIPE_PREFIX: &str = r"\\.\pipe\";

/// Longest accepted pipe name (the part after [`PIPE_PREFIX`]). It is counted
/// in UTF-8 bytes, which is never fewer than the UTF-16 units Windows counts.
const MAX_PIPE_NAME_BYTES: usize = 256;

/// Failure that a helper in this module detects itself, rather than one that a
/// Win32 call reports. Helpers return it inside an [`io::Error`] with the
/// matching [`io::ErrorKind`].
#[derive(Debug, Error)]
enum HelperError {
    #[error("named pipe path is not valid UTF-8")]
    PipePathNotUtf8,
    #[error("named pipe path must start with '\\\\.\\pipe\\'")]
    PipePathPrefix,
    #[error("named pipe name is too long")]
    PipeNameTooLong,
    #[error("named pipe name contains disallowed path characters")]
    PipeNameCharacters,
    #[error("invalid Windows handle")]
    InvalidHandle,
    #[error("invalid VM SID string")]
    InvalidVmSid,
    #[error("TokenUser returned null SID")]
    NullTokenSid,
    #[error("unexpected SID format from token")]
    UnexpectedSidFormat,
    #[error("unexpected TokenUser buffer size")]
    TokenUserBufferSize,
    #[error("SID string contained invalid UTF-16")]
    SidStringNotUtf16,
    #[error("security descriptor has no DACL")]
    NoDacl,
    #[error("refusing to operate on reparse point '{}'", .0.display())]
    ReparsePoint(PathBuf),
}

impl HelperError {
    fn kind(&self) -> io::ErrorKind {
        match self {
            Self::PipePathNotUtf8
            | Self::PipePathPrefix
            | Self::PipeNameTooLong
            | Self::PipeNameCharacters
            | Self::InvalidHandle
            | Self::InvalidVmSid => io::ErrorKind::InvalidInput,
            Self::ReparsePoint(_) => io::ErrorKind::PermissionDenied,
            Self::NullTokenSid
            | Self::UnexpectedSidFormat
            | Self::TokenUserBufferSize
            | Self::SidStringNotUtf16
            | Self::NoDacl => io::ErrorKind::Other,
        }
    }
}

impl From<HelperError> for io::Error {
    fn from(err: HelperError) -> Self {
        io::Error::new(err.kind(), err)
    }
}

/// Returns the name after the `\\.\pipe\` prefix (compared case-insensitively),
/// or `None` if `raw` does not start with that prefix.
///
/// Splits with `split_at_checked` because the prefix boundary can fall inside a
/// multi-byte character, and slicing there would panic.
fn strip_pipe_prefix(raw: &str) -> Option<&str> {
    let (prefix, name) = raw.split_at_checked(PIPE_PREFIX.len())?;
    prefix.eq_ignore_ascii_case(PIPE_PREFIX).then_some(name)
}

/// Validates that `pipe_path` is a local Win32 named pipe path (`\\.\pipe\<name>`)
/// with a single safe pipe name segment and no path traversal characters.
pub fn validate_named_pipe_path(pipe_path: &Path) -> io::Result<()> {
    let raw = pipe_path.to_str().ok_or(HelperError::PipePathNotUtf8)?;

    let name = strip_pipe_prefix(raw)
        .filter(|name| !name.is_empty())
        .ok_or(HelperError::PipePathPrefix)?;

    // The name must be a single segment: no separators, NULs, or `..`.
    if name.len() > MAX_PIPE_NAME_BYTES {
        return Err(HelperError::PipeNameTooLong.into());
    }
    if name.contains(['\\', '/', '\0']) || name.contains("..") {
        return Err(HelperError::PipeNameCharacters.into());
    }

    Ok(())
}

/// Checks whether a local Windows named pipe server already exists at
/// `pipe_path` without consuming a server instance or opening the pipe.
///
/// Mirrors Hyper-V's `CreateSerialNamedPipe` auto-detection: returns `Ok(true)`
/// when another process already serves the pipe (for example, a host agent that
/// exposes the guest serial port), and `Ok(false)` when no pipe exists yet so
/// the worker should create a new server atomically via `FILE_CREATE`.
pub fn named_pipe_exists(pipe_path: &Path) -> io::Result<bool> {
    validate_named_pipe_path(pipe_path)?;

    let wide = encode_wide_nul(pipe_path.as_os_str());
    // SAFETY: `wide` is a NUL-terminated UTF-16 pipe path. `NMPWAIT_NOWAIT`
    // makes this a probe that opens nothing and waits about 1 ms. A time-out of
    // `0` would instead wait for the server's default time-out, which the
    // server chooses and may make long.
    if unsafe { WaitNamedPipeW(wide.as_ptr(), NMPWAIT_NOWAIT) } != 0 {
        return Ok(true);
    }

    let err = io::Error::last_os_error();
    match err.raw_os_error().map(|c| c as u32) {
        Some(ERROR_FILE_NOT_FOUND) => Ok(false),
        // The name is owned by a pipe server: every instance is busy
        // (`ERROR_SEM_TIMEOUT`), or this caller may not connect
        // (`ERROR_ACCESS_DENIED`).
        Some(ERROR_SEM_TIMEOUT | ERROR_ACCESS_DENIED) => Ok(true),
        _ => Err(err),
    }
}

/// Facility code that marks an `HRESULT` as wrapping a Win32 error code.
const FACILITY_WIN32: u32 = 7;

/// Converts a Win32 error code into an `HRESULT`, like the
/// `HRESULT_FROM_WIN32` macro does.
///
/// Zero is success. A value with the high bit set is already an `HRESULT` and
/// is returned unchanged. Masking it would turn a failure into a different
/// error.
pub const fn hr_from_win32(code: u32) -> HRESULT {
    if (code as HRESULT) <= 0 {
        code as HRESULT
    } else {
        ((code & 0x0000_FFFF) | (FACILITY_WIN32 << 16) | 0x8000_0000) as HRESULT
    }
}

/// Maps an error to an `HRESULT`.
///
/// Returns the `HRESULT` of the first Win32 OS error in the `source()`
/// chain of `err`, or `E_FAIL` when the chain has none.
pub fn hr_from_error(err: &(dyn std::error::Error + 'static)) -> HRESULT {
    let mut cause = Some(err);
    while let Some(err) = cause {
        if let Some(raw) = err
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error)
        {
            return hr_from_win32(raw as u32);
        }
        cause = err.source();
    }
    HR_FAIL
}

/// Duplicates a borrowed Windows handle into an [`OwnedHandle`] in the current
/// process.
pub fn duplicate_handle_owned(source: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    source.duplicate(false, None)
}

/// Duplicates a borrowed Windows handle into the current process and returns
/// the raw `HANDLE`.
///
/// The caller takes ownership of the returned raw `HANDLE` and is responsible
/// for closing it via `CloseHandle`.
pub fn duplicate_handle_raw(source: BorrowedHandle<'_>) -> io::Result<HANDLE> {
    Ok(duplicate_handle_owned(source)?.into_raw_handle() as HANDLE)
}

/// Duplicates a caller-supplied raw `HANDLE` into an [`OwnedHandle`].
///
/// # Safety
///
/// `raw` must be a valid Windows handle in the current process.
pub unsafe fn duplicate_raw_handle_owned(raw: HANDLE) -> io::Result<OwnedHandle> {
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(HelperError::InvalidHandle.into());
    }
    // SAFETY: Caller guarantees `raw` is a valid live handle for this call.
    let borrowed = unsafe { BorrowedHandle::borrow_raw(raw) };
    duplicate_handle_owned(borrowed)
}

/// Longest SID string accepted before it is spliced into SDDL text. Real SIDs
/// are far shorter: a domain user SID is about 50 characters.
const MAX_SID_STRING_LEN: usize = 128;

/// Validates that `sid` is a canonical SDDL SID string (`S-1-...`).
fn is_valid_sid_string(sid: &str) -> bool {
    sid.starts_with("S-1-")
        && sid.len() > 4
        && sid.len() <= MAX_SID_STRING_LEN
        && sid[4..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
}

/// RAII guard for strings allocated by Win32 `LocalAlloc` (`ConvertSidToStringSidW`).
struct LocalAllocGuard(*mut core::ffi::c_void);

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `LocalAlloc` via `ConvertSidToStringSidW`
            // and has not yet been freed.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// Extracts the string SID (e.g., `S-1-5-83-1-...`) of the user represented by
/// `token` via `GetTokenInformation(TokenUser)`.
pub fn get_token_user_sid_string(token: BorrowedHandle<'_>) -> io::Result<String> {
    let buf = query_token_user(token)?;

    // SAFETY: `query_token_user` returns a buffer that begins with a valid
    // `TOKEN_USER`.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    if sid.is_null() {
        return Err(HelperError::NullTokenSid.into());
    }

    // SAFETY: `sid` points into `buf`, which outlives this call.
    let sid_str = unsafe { sid_to_string(sid) }?;
    if !is_valid_sid_string(&sid_str) {
        return Err(HelperError::UnexpectedSidFormat.into());
    }

    Ok(sid_str)
}

/// Reads `TokenUser` for `token` into a buffer that begins with a `TOKEN_USER`.
///
/// The buffer is `u64`-aligned so it can be viewed as a `TOKEN_USER`, and the
/// SID that structure points to lives inside the same buffer.
fn query_token_user(token: BorrowedHandle<'_>) -> io::Result<Vec<u64>> {
    let raw_token = token.as_raw_handle() as HANDLE;

    // The first call is expected to fail with `ERROR_INSUFFICIENT_BUFFER` and
    // report the size to allocate.
    let mut needed: u32 = 0;
    // SAFETY: Querying the required buffer length for `TokenUser`.
    let ok = unsafe { GetTokenInformation(raw_token, TokenUser, ptr::null_mut(), 0, &mut needed) };
    if ok == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(err);
        }
    }
    if needed < size_of::<TOKEN_USER>() as u32 {
        return Err(HelperError::TokenUserBufferSize.into());
    }

    let words = (needed as usize).div_ceil(size_of::<u64>());
    let mut buf = vec![0u64; words];
    let mut returned: u32 = 0;
    // SAFETY: `buf` is at least `needed` bytes and aligned for `TOKEN_USER`.
    let ok = unsafe {
        GetTokenInformation(
            raw_token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut returned,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(buf)
}

/// Converts a binary SID to its string form (`S-1-...`).
///
/// # Safety
///
/// `sid` must point to a valid SID that stays alive for the duration of the call.
unsafe fn sid_to_string(sid: PSID) -> io::Result<String> {
    let mut sid_wstr: PWSTR = ptr::null_mut();
    // SAFETY: The caller guarantees `sid` is valid. `LocalAllocGuard` frees
    // `sid_wstr`.
    let converted = unsafe { ConvertSidToStringSidW(sid, &mut sid_wstr) };
    if converted == 0 || sid_wstr.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _guard = LocalAllocGuard(sid_wstr.cast());

    let mut len = 0usize;
    // SAFETY: `ConvertSidToStringSidW` returns a NUL-terminated UTF-16 string.
    unsafe {
        while *sid_wstr.add(len) != 0 {
            len += 1;
        }
    }
    // SAFETY: `sid_wstr` has `len` valid UTF-16 units.
    let units = unsafe { std::slice::from_raw_parts(sid_wstr, len) };

    String::from_utf16(units).map_err(|_| HelperError::SidStringNotUtf16.into())
}

/// Rejects an existing filesystem path if it is an NTFS symlink, junction, or
/// other reparse point, preventing symlink redirection attacks under `LocalSystem`.
///
/// This is a check-then-use guard: the caller opens the path afterwards. It is
/// sound only because the parent directory is writable by `LocalSystem` and
/// administrators alone (see [`set_protected_directory_dacl`]), so no
/// untrusted principal can swap in a link between the check and the use. Only
/// the final path component is inspected, so the caller must trust the
/// ancestors of `path`.
pub fn reject_reparse_point(path: &Path) -> io::Result<()> {
    // TODO: also reject reparse points in the ancestors of `path`, or open the
    // final handle with `FILE_FLAG_OPEN_REPARSE_POINT` and verify it, so callers
    // do not have to trust every ancestor directory.
    let wide = encode_wide_nul(path.as_os_str());
    // SAFETY: `wide` is a NUL-terminated UTF-16 path string.
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        // Path does not exist yet (or is inaccessible); not an existing reparse point.
        return Ok(());
    }

    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(HelperError::ReparsePoint(path.to_owned()).into());
    }

    Ok(())
}

/// Builds the SDDL for a protected (`D:P`), inheritable DACL that grants full
/// access to `LocalSystem` and to `vm_sid`, or to `BUILTIN\Administrators` when
/// `vm_sid` is `None`.
///
/// `vm_sid` is spliced into the SDDL text, so it is validated first.
fn build_protected_directory_sddl(vm_sid: Option<&str>) -> io::Result<String> {
    match vm_sid {
        Some(sid) => {
            if !is_valid_sid_string(sid) {
                return Err(HelperError::InvalidVmSid.into());
            }
            Ok(format!("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;{sid})"))
        }
        None => Ok("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)".to_owned()),
    }
}

/// Atomically creates a new directory at `dir_path` with a protected DACL
/// (`D:P`) granting access only to `LocalSystem` and `vm_sid` (or
/// `BUILTIN\Administrators` when `vm_sid` is `None`).
///
/// Uses `CreateDirectoryW` with explicit `SECURITY_ATTRIBUTES` via
/// `pal::windows::security::create_directory_with_security`, avoiding any
/// create-then-ACL TOCTOU window and failing if the directory already exists.
pub fn create_protected_directory(dir_path: &Path, vm_sid: Option<&str>) -> io::Result<()> {
    let sddl = build_protected_directory_sddl(vm_sid)?;
    let sd: LocalSecurityDescriptor = sddl.parse()?;
    create_directory_with_security(dir_path, &sd)
}

/// Applies a protected DACL (`D:P`) to an existing directory so only
/// `LocalSystem` and `vm_sid` (or `BUILTIN\Administrators` when `vm_sid` is
/// `None`) can access it.
pub fn set_protected_directory_dacl(dir_path: &Path, vm_sid: Option<&str>) -> io::Result<()> {
    reject_reparse_point(dir_path)?;

    let sddl = build_protected_directory_sddl(vm_sid)?;
    let sd: LocalSecurityDescriptor = sddl.parse()?;
    let dacl = dacl_of(&sd)?;

    let mut wide_path = encode_wide_nul(dir_path.as_os_str());
    // SAFETY: `wide_path` is a NUL-terminated mutable UTF-16 buffer and `dacl`
    // remains valid while `sd` is alive.
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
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

/// Returns the DACL stored in `sd`. The pointer is valid only while `sd` is
/// alive.
fn dacl_of(sd: &LocalSecurityDescriptor) -> io::Result<*mut ACL> {
    let mut dacl_present = 0;
    let mut dacl_defaulted = 0;
    let mut dacl = ptr::null_mut();

    // SAFETY: `sd.as_ptr()` is a valid self-relative security descriptor owned by `sd`.
    let got_dacl = unsafe {
        GetSecurityDescriptorDacl(
            sd.as_ptr(),
            &mut dacl_present,
            &mut dacl,
            &mut dacl_defaulted,
        )
    };
    if got_dacl == 0 {
        return Err(io::Error::last_os_error());
    }
    if dacl_present == 0 {
        return Err(HelperError::NoDacl.into());
    }

    Ok(dacl)
}

/// Builds the DACL for a COM1 pipe server, allowing `LocalSystem`, the VM SID
/// when present, and read/write access for `BUILTIN\Administrators`.
pub fn build_com1_pipe_sddl(vm_sid: Option<&str>) -> io::Result<String> {
    match vm_sid {
        Some(sid) => {
            if !is_valid_sid_string(sid) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid VM SID string",
                ));
            }
            Ok(format!("D:P(A;;GA;;;SY)(A;;GA;;;{sid})(A;;GRGW;;;BA)"))
        }
        None => Ok("D:P(A;;GA;;;SY)(A;;GRGW;;;BA)".to_owned()),
    }
}

/// Builds the DACL for the internal COM2 pipe server, allowing `LocalSystem`
/// and the VM SID, or `BUILTIN\Administrators` when there is no VM SID.
pub fn build_com2_pipe_sddl(vm_sid: Option<&str>) -> io::Result<String> {
    match vm_sid {
        Some(sid) => {
            if !is_valid_sid_string(sid) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid VM SID string",
                ));
            }
            Ok(format!("D:P(A;;GA;;;SY)(A;;GA;;;{sid})"))
        }
        None => Ok("D:P(A;;GA;;;SY)(A;;GA;;;BA)".to_owned()),
    }
}

/// A spawned worker child process and its owning Job Object (`KILL_ON_JOB_CLOSE`).
pub struct SpawnedProcess {
    /// The child process; closing the last handle does not terminate it.
    pub process_handle: OwnedHandle,
    /// The child's process ID.
    pub process_id: u32,
    /// The Job Object that contains the child. Dropping it kills the child and
    /// any process it spawned.
    pub job_handle: Job,
}

/// Process mitigations applied to every worker: defense in depth, limited to
/// policies that work with unsigned development builds on Windows 10, Windows
/// 11, and Windows Server.
fn worker_mitigation_policy() -> MitigationPolicy {
    MitigationPolicy::new()
        .heap_terminate(MitigationPolicyAction::AlwaysOn)
        .bottom_up_aslr(MitigationPolicyAction::AlwaysOn)
        .high_entropy_aslr(MitigationPolicyAction::AlwaysOn)
        .strict_handle_checks(MitigationPolicyAction::AlwaysOn)
        .extension_point_disable(MitigationPolicyAction::AlwaysOn)
        .image_load_no_remote(MitigationPolicyAction::AlwaysOn)
        .image_load_no_low_label(MitigationPolicyAction::AlwaysOn)
}

/// Enables `privilege_name` on the current process token, best effort.
///
/// The result is deliberately not checked. If the privilege cannot be enabled,
/// `CreateProcessAsUserW` fails with `ERROR_PRIVILEGE_NOT_HELD`, and that error
/// reaches the caller of [`spawn_worker_process`].
fn enable_process_privilege(privilege_name: &str) {
    let Ok(token) =
        pal::windows::security::open_process_token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)
    else {
        return;
    };

    let wide_name = encode_wide_nul(OsStr::new(privilege_name));
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: `wide_name` is a NUL-terminated UTF-16 privilege name.
    if unsafe { LookupPrivilegeValueW(ptr::null(), wide_name.as_ptr(), &mut luid) } == 0 {
        return;
    }

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: `token` has `TOKEN_ADJUST_PRIVILEGES` and `tp` is valid.
    unsafe {
        AdjustTokenPrivileges(
            token.as_raw_handle() as HANDLE,
            0,
            &tp,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        );
    }
}

/// Duplicates `token` into a Primary token that `CreateProcessAsUserW` can use
/// to launch a process.
fn duplicate_primary_token(token: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    let mut primary_raw: HANDLE = ptr::null_mut();
    // SAFETY: Duplicating `token` into a Primary token for `CreateProcessAsUserW`.
    let dup_ok = unsafe {
        DuplicateTokenEx(
            token.as_raw_handle() as HANDLE,
            TOKEN_ASSIGN_PRIMARY
                | TOKEN_DUPLICATE
                | TOKEN_QUERY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut primary_raw,
        )
    };
    if dup_ok == 0 || primary_raw.is_null() {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `primary_raw` is a newly duplicated primary token owned exclusively here.
    Ok(unsafe { OwnedHandle::from_raw_handle(primary_raw) })
}

/// Duplicates `token` into a Primary token for launching the worker, first
/// enabling the two privileges that `CreateProcessAsUserW` requires.
fn primary_launch_token(token: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    // TODO: restore each privilege's previous state after the launch. These
    // adjustments currently stay in effect for the rest of the host process.
    enable_process_privilege("SeAssignPrimaryTokenPrivilege");
    enable_process_privilege("SeIncreaseQuotaPrivilege");
    duplicate_primary_token(token)
}

/// Quotes `arg` so that `CommandLineToArgvW` and the C runtime parse it back as
/// a single argument: backslashes are doubled only when they precede a quote
/// (or the closing quote), and embedded quotes are escaped.
fn quote_windows_arg(arg: &OsStr) -> String {
    let s = arg.to_string_lossy();
    if !s.is_empty() && !s.bytes().any(|b| b == b' ' || b == b'\t' || b == b'"') {
        return s.into_owned();
    }

    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');

    // Backslashes are buffered until the next character shows whether they
    // need escaping.
    let mut backslashes = 0usize;
    for ch in s.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }

    // Trailing backslashes would otherwise escape the closing quote.
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Builds the `CreateProcess` command line: `exe_path` followed by `args`, each
/// quoted with [`quote_windows_arg`].
fn build_command_line(exe_path: &Path, args: &[&OsStr]) -> String {
    let mut cmdline = quote_windows_arg(exe_path.as_os_str());
    for arg in args {
        cmdline.push(' ');
        cmdline.push_str(&quote_windows_arg(arg));
    }
    cmdline
}

/// Spawns `exe_path` with `args` inside a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
/// Job Object using `pal::windows::process::Builder`, inheriting only `NUL`
/// (stdin/stdout) and `stderr` (typically a per-launch log file, so no
/// parent-side reader has to stay alive), with `DETACHED_PROCESS`,
/// [`ChildProcessPolicy::Disallow`], and defense-in-depth process mitigations.
///
/// When `worker_token` is `Some`, duplicates it to a Primary token and launches
/// via `CreateProcessAsUserW` under that token (e.g., Hyper-V's per-VM
/// `NT VIRTUAL MACHINE\<VM-GUID>` token).
pub fn spawn_worker_process(
    exe_path: &Path,
    args: &[&OsStr],
    current_dir: &Path,
    worker_token: Option<BorrowedHandle<'_>>,
    stderr: BorrowedHandle<'_>,
) -> io::Result<SpawnedProcess> {
    let job = Job::new()?;
    job.set_terminate_on_close()?;

    let primary_token = worker_token.map(primary_launch_token).transpose()?;
    let cmdline = build_command_line(exe_path, args);

    // TODO: call `env_clear` and pass only the variables `openvmm.exe` needs.
    // The worker currently inherits the host environment, even when it runs
    // under a per-VM token.
    let mut builder = ProcessBuilder::new(&cmdline);
    builder
        .application_name(exe_path)
        .current_directory(current_dir)
        .detached_process(true)
        .stdin(Stdio::Null)
        .stdout(Stdio::Null)
        .stderr(Stdio::Handle(stderr))
        .job(job.as_handle())
        .mitigation_policy(worker_mitigation_policy())
        .child_process_policy(ChildProcessPolicy::Disallow);
    if let Some(token) = &primary_token {
        builder.token(token.as_handle());
    }

    let process = builder.spawn()?;
    let process_id = process.id();

    Ok(SpawnedProcess {
        process_handle: process.into(),
        process_id,
        job_handle: job,
    })
}

/// Creates (truncating) the per-launch `openvmm.exe` stderr log file after
/// rejecting reparse points. The returned handle is inherited as the child's
/// stderr; the parent closes its copy right after spawning.
pub fn create_worker_stderr_log(path: &Path) -> io::Result<std::fs::File> {
    // TODO: cap the worker stderr log size, here or in `openvmm.exe`. A noisy
    // or misbehaving worker can currently fill the disk.
    reject_reparse_point(path)?;
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
}

/// Returns `Ok(None)` if `process` is still running (`STILL_ACTIVE`), or
/// `Ok(Some(exit_code))` once it has exited.
pub fn try_get_exit_code(process: BorrowedHandle<'_>) -> io::Result<Option<u32>> {
    let mut code: u32 = 0;
    // SAFETY: `process` is a valid borrowed process handle.
    if unsafe { GetExitCodeProcess(process.as_raw_handle() as HANDLE, &mut code) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if code == STILL_ACTIVE as u32 {
        Ok(None)
    } else {
        Ok(Some(code))
    }
}

/// Forcefully terminates `process` with `exit_code`.
pub fn terminate_process(process: BorrowedHandle<'_>, exit_code: u32) -> io::Result<()> {
    // SAFETY: `process` is a valid borrowed process handle.
    if unsafe { TerminateProcess(process.as_raw_handle() as HANDLE, exit_code) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Encodes an `OsStr` as a NUL-terminated UTF-16 vector.
pub fn encode_wide_nul(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests;
