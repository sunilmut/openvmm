// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Minimal Windows API helpers built on `pal::windows` for process launch,
//! handle duplication, atomic security descriptors, named-pipe probing, and
//! `HRESULT` conversion.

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
use std::ptr;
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

/// Checks whether a local Windows named pipe server already exists at
/// `pipe_path` without consuming a server instance or opening the pipe.
///
/// Mirrors Hyper-V's `CreateSerialNamedPipe` auto-detection: returns `Ok(true)`
/// when a pipe server is already listening (e.g., Azure HostAgent's RDNPC
/// `SerialPort_Listen`), and `Ok(false)` when no pipe exists yet so the worker
/// should create a new server atomically via `FILE_CREATE`.
pub fn named_pipe_exists(pipe_path: &Path) -> io::Result<bool> {
    validate_named_pipe_path(pipe_path)?;
    let wide = encode_wide_nul(pipe_path.as_os_str());
    // SAFETY: `wide` is a NUL-terminated UTF-16 pipe path; timeout `0` performs
    // a non-blocking existence check without opening a handle.
    if unsafe { WaitNamedPipeW(wide.as_ptr(), 0) } != 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error().map(|c| c as u32) {
        Some(ERROR_FILE_NOT_FOUND) => Ok(false),
        // `ERROR_SEM_TIMEOUT` means the pipe exists but no instance was free in 0 ms.
        // `ERROR_ACCESS_DENIED` also proves a pipe object already exists at that name.
        Some(ERROR_SEM_TIMEOUT | ERROR_ACCESS_DENIED) => Ok(true),
        _ => Err(err),
    }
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
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Windows handle",
        ));
    }
    // SAFETY: Caller guarantees `raw` is a valid live handle for this call.
    let borrowed = unsafe { BorrowedHandle::borrow_raw(raw) };
    duplicate_handle_owned(borrowed)
}

/// Validates that `sid` is a canonical SDDL SID string (`S-1-...`).
fn is_valid_sid_string(sid: &str) -> bool {
    sid.starts_with("S-1-")
        && sid.len() > 4
        && sid.len() <= 128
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
    let raw_token = token.as_raw_handle() as HANDLE;
    let mut needed: u32 = 0;

    // SAFETY: Querying required buffer length for `TokenUser`.
    let ok = unsafe { GetTokenInformation(raw_token, TokenUser, ptr::null_mut(), 0, &mut needed) };
    if ok == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(err);
        }
    }
    if needed < size_of::<TOKEN_USER>() as u32 {
        return Err(io::Error::other("unexpected TokenUser buffer size"));
    }

    // Align storage for `TOKEN_USER` (`u64`-aligned vector).
    let words = (needed as usize).div_ceil(size_of::<u64>());
    let mut buf = vec![0u64; words];
    let mut returned: u32 = 0;

    // SAFETY: `buf` is at least `needed` bytes and properly aligned for `TOKEN_USER`.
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

    // SAFETY: `GetTokenInformation(TokenUser)` populated a valid `TOKEN_USER` at
    // the start of `buf`.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    if sid.is_null() {
        return Err(io::Error::other("TokenUser returned null SID"));
    }

    let mut sid_wstr: PWSTR = ptr::null_mut();
    // SAFETY: `sid` is valid while `buf` is alive; `sid_wstr` is freed by `LocalAllocGuard`.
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
    let slice = unsafe { std::slice::from_raw_parts(sid_wstr, len) };
    let sid_str = String::from_utf16(slice)
        .map_err(|_| io::Error::other("SID string contained invalid UTF-16"))?;
    if !is_valid_sid_string(&sid_str) {
        return Err(io::Error::other("unexpected SID format from token"));
    }
    Ok(sid_str)
}

/// Rejects an existing filesystem path if it is an NTFS symlink, junction, or
/// other reparse point, preventing symlink redirection attacks under `LocalSystem`.
pub fn reject_reparse_point(path: &Path) -> io::Result<()> {
    let wide = encode_wide_nul(path.as_os_str());
    // SAFETY: `wide` is a NUL-terminated UTF-16 path string.
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        // Path does not exist yet (or is inaccessible); not an existing reparse point.
        return Ok(());
    }
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to operate on reparse point '{}'", path.display()),
        ));
    }
    Ok(())
}

fn build_protected_directory_sddl(vm_sid: Option<&str>) -> io::Result<String> {
    match vm_sid {
        Some(sid) => {
            if !is_valid_sid_string(sid) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid VM SID string",
                ));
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
    if got_dacl == 0 || dacl_present == 0 {
        return Err(io::Error::last_os_error());
    }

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

/// Builds the Windows SDDL string applied atomically at `CreateNamedPipeW`
/// (`FILE_CREATE`) time for COM1, granting `LocalSystem` (and `vm_sid` when
/// `openvmm.exe` runs under `WpToken`) full control and `BUILTIN\Administrators`
/// read/write access for interactive `hvc.exe serial` connections.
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

/// Builds the Windows SDDL string applied atomically at `CreateNamedPipeW`
/// (`FILE_CREATE`) time for the internal COM2 diagnostic pipe, restricting
/// access strictly to `LocalSystem` and `vm_sid` (or `BUILTIN\Administrators`
/// when `vm_sid` is `None`).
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
    pub process_handle: OwnedHandle,
    pub process_id: u32,
    pub job_handle: Job,
}

fn worker_mitigation_policy() -> MitigationPolicy {
    // Defense-in-depth process mitigations compatible with unsigned dev builds
    // and Windows 10/11/Server.
    MitigationPolicy::new()
        .heap_terminate(MitigationPolicyAction::AlwaysOn)
        .bottom_up_aslr(MitigationPolicyAction::AlwaysOn)
        .high_entropy_aslr(MitigationPolicyAction::AlwaysOn)
        .strict_handle_checks(MitigationPolicyAction::AlwaysOn)
        .extension_point_disable(MitigationPolicyAction::AlwaysOn)
        .image_load_no_remote(MitigationPolicyAction::AlwaysOn)
        .image_load_no_low_label(MitigationPolicyAction::AlwaysOn)
}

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

fn quote_windows_arg(arg: &OsStr) -> String {
    let s = arg.to_string_lossy();
    if !s.is_empty() && !s.bytes().any(|b| b == b' ' || b == b'\t' || b == b'"') {
        return s.into_owned();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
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
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Spawns `exe_path` with `args` inside a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
/// Job Object using `pal::windows::process::Builder`, inheriting only `NUL`
/// (stdin/stdout) and `stderr` (typically an append-mode log file, so no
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

    let primary_token = if let Some(token) = worker_token {
        enable_process_privilege("SeAssignPrimaryTokenPrivilege");
        enable_process_privilege("SeIncreaseQuotaPrivilege");
        Some(duplicate_primary_token(token)?)
    } else {
        None
    };

    let mut cmdline = quote_windows_arg(exe_path.as_os_str());
    for arg in args {
        cmdline.push(' ');
        cmdline.push_str(&quote_windows_arg(arg));
    }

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

    #[test]
    fn pipe_sddl_builders_validate_sid_and_scope_access() {
        let vm_sid = "S-1-5-83-1-12345-67890";
        assert_eq!(
            build_com1_pipe_sddl(Some(vm_sid)).expect("com1 with sid"),
            "D:P(A;;GA;;;SY)(A;;GA;;;S-1-5-83-1-12345-67890)(A;;GRGW;;;BA)"
        );
        assert_eq!(
            build_com1_pipe_sddl(None).expect("com1 without sid"),
            "D:P(A;;GA;;;SY)(A;;GRGW;;;BA)"
        );
        assert_eq!(
            build_com2_pipe_sddl(Some(vm_sid)).expect("com2 with sid"),
            "D:P(A;;GA;;;SY)(A;;GA;;;S-1-5-83-1-12345-67890)"
        );
        assert_eq!(
            build_com2_pipe_sddl(None).expect("com2 without sid"),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
        );
        assert!(build_com1_pipe_sddl(Some("S-1-5-83)(A;;GA;;;WD")).is_err());
        assert!(build_com2_pipe_sddl(Some("not-a-sid")).is_err());
    }

    #[test]
    fn named_pipe_exists_detects_missing_and_active_pipe_servers() {
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_FIRST_PIPE_INSTANCE;
        use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
        use windows_sys::Win32::System::Pipes::CreateNamedPipeW;
        use windows_sys::Win32::System::Pipes::PIPE_READMODE_BYTE;
        use windows_sys::Win32::System::Pipes::PIPE_TYPE_BYTE;
        use windows_sys::Win32::System::Pipes::PIPE_WAIT;

        let mut raw = [0u8; 8];
        getrandom::fill(&mut raw).expect("random bytes");
        let suffix: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let pipe_path = std::path::PathBuf::from(format!(r"\\.\pipe\ov-test-exists-{suffix}"));

        assert!(
            !named_pipe_exists(&pipe_path).expect("missing pipe check"),
            "non-existent pipe must report false"
        );

        let wide = encode_wide_nul(pipe_path.as_os_str());
        // SAFETY: Creating a temporary named pipe server for existence testing;
        // closed when `_server` drops at end of scope.
        let server_raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                4096,
                4096,
                0,
                ptr::null(),
            )
        };
        assert_ne!(server_raw, INVALID_HANDLE_VALUE);
        // SAFETY: `server_raw` is a newly created pipe handle owned by this test.
        let _server = unsafe { OwnedHandle::from_raw_handle(server_raw) };

        assert!(
            named_pipe_exists(&pipe_path).expect("active pipe check"),
            "active pipe server must report true"
        );
    }

    #[test]
    fn token_sid_atomic_protected_dir_and_job_spawn_work() {
        use std::io::Read as _;

        // Verify current process token SID extraction.
        let token = pal::windows::security::open_process_token(TOKEN_QUERY).expect("open token");
        let sid = get_token_user_sid_string(token.as_handle()).expect("token user SID");
        assert!(sid.starts_with("S-1-"));

        // Verify atomic protected directory creation (fails if already exists)
        // and reparse-point check + post-hoc DACL update on an existing directory.
        let dir = tempfile::tempdir().expect("tempdir");
        reject_reparse_point(dir.path()).expect("normal dir is not a reparse point");
        let isolated = dir.path().join("atomic-vm-run");
        create_protected_directory(&isolated, Some(&sid)).expect("create protected dir");
        assert!(
            create_protected_directory(&isolated, Some(&sid)).is_err(),
            "creating an already-existing protected dir must fail atomically"
        );
        set_protected_directory_dacl(dir.path(), Some(&sid)).expect("set protected DACL");

        // Verify spawn_worker_process launches in a Job Object via
        // `pal::windows::process::Builder` under DETACHED_PROCESS + mitigations
        // + ChildProcessPolicy::Disallow and writes stderr to the inherited log file.
        let self_exe = std::env::current_exe().expect("current_exe");
        let stderr_log_path = dir.path().join("worker-stderr.log");
        let stderr_log = create_worker_stderr_log(&stderr_log_path).expect("create stderr log");
        let spawned = spawn_worker_process(
            &self_exe,
            &[OsStr::new("--invalid-option-for-stderr-test")],
            &isolated,
            None,
            stderr_log.as_handle(),
        )
        .expect("spawn child test binary");
        drop(stderr_log);
        assert!(spawned.process_id != 0);

        let mut exit_code = None;
        for _ in 0..500 {
            if let Some(code) =
                try_get_exit_code(spawned.process_handle.as_handle()).expect("get exit code")
            {
                exit_code = Some(code);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            matches!(exit_code, Some(code) if code != 0 && code < 0x8000_0000),
            "expected clean non-crash exit code, got {exit_code:?}"
        );

        let mut stderr_output = String::new();
        std::fs::File::open(&stderr_log_path)
            .expect("open stderr log")
            .read_to_string(&mut stderr_output)
            .expect("read stderr log");
        assert!(
            stderr_output.contains("invalid-option-for-stderr-test"),
            "unexpected stderr: {stderr_output:?}"
        );
    }
}
