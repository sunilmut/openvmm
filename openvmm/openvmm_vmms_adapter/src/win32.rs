// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Minimal Windows API helpers for process handle duplication, named-pipe
//! security descriptors, and `HRESULT` conversion.

// UNSAFETY: Calling Windows C APIs (`DuplicateHandle`, `CreateProcessAsUserW`,
// `CreateProcessW`, `CreateJobObjectW`, `GetTokenInformation`,
// `SetNamedSecurityInfoW`, `ConvertStringSecurityDescriptorToSecurityDescriptorW`,
// `LocalFree`, `GetFileAttributesW`).
#![expect(unsafe_code)]

use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::AsRawHandle as _;
use std::os::windows::io::BorrowedHandle;
use std::os::windows::io::FromRawHandle as _;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::ptr;
use windows_sys::Win32::Foundation::DUPLICATE_SAME_ACCESS;
use windows_sys::Win32::Foundation::DuplicateHandle;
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
use windows_sys::Win32::Foundation::HANDLE_FLAG_INHERIT;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Foundation::LUID;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Foundation::S_OK;
use windows_sys::Win32::Foundation::STILL_ACTIVE;
use windows_sys::Win32::Foundation::SetHandleInformation;
use windows_sys::Win32::Security::AdjustTokenPrivileges;
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::Authorization::SDDL_REVISION_1;
use windows_sys::Win32::Security::Authorization::SE_FILE_OBJECT;
use windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW;
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::DuplicateTokenEx;
use windows_sys::Win32::Security::GetSecurityDescriptorDacl;
use windows_sys::Win32::Security::GetTokenInformation;
use windows_sys::Win32::Security::LUID_AND_ATTRIBUTES;
use windows_sys::Win32::Security::LookupPrivilegeValueW;
use windows_sys::Win32::Security::PROTECTED_DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;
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
use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
use windows_sys::Win32::System::JobObjects::CreateJobObjectW;
use windows_sys::Win32::System::JobObjects::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
use windows_sys::Win32::System::JobObjects::JOBOBJECT_EXTENDED_LIMIT_INFORMATION;
use windows_sys::Win32::System::JobObjects::JobObjectExtendedLimitInformation;
use windows_sys::Win32::System::JobObjects::SetInformationJobObject;
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
use windows_sys::Win32::System::Threading::CREATE_SUSPENDED;
use windows_sys::Win32::System::Threading::CreateProcessAsUserW;
use windows_sys::Win32::System::Threading::CreateProcessW;
use windows_sys::Win32::System::Threading::DETACHED_PROCESS;
use windows_sys::Win32::System::Threading::DeleteProcThreadAttributeList;
use windows_sys::Win32::System::Threading::EXTENDED_STARTUPINFO_PRESENT;
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::System::Threading::GetExitCodeProcess;
use windows_sys::Win32::System::Threading::InitializeProcThreadAttributeList;
use windows_sys::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST;
use windows_sys::Win32::System::Threading::OpenProcessToken;
use windows_sys::Win32::System::Threading::PROC_THREAD_ATTRIBUTE_HANDLE_LIST;
use windows_sys::Win32::System::Threading::PROCESS_INFORMATION;
use windows_sys::Win32::System::Threading::ResumeThread;
use windows_sys::Win32::System::Threading::STARTF_USESTDHANDLES;
use windows_sys::Win32::System::Threading::STARTUPINFOEXW;
use windows_sys::Win32::System::Threading::TerminateProcess;
use windows_sys::Win32::System::Threading::UpdateProcThreadAttribute;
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

/// Duplicates a borrowed Windows handle into an [`OwnedHandle`] in the current
/// process.
pub fn duplicate_handle_owned(source: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    let raw = duplicate_handle_raw(source)?;
    // SAFETY: `raw` is a newly duplicated handle owned exclusively by this caller.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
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

/// RAII guard for buffers allocated by `LocalAlloc` (such as security descriptors
/// and string SIDs).
struct LocalAllocGuard(PSECURITY_DESCRIPTOR);

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `LocalAlloc` via Win32 security
            // APIs and has not yet been freed.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

fn apply_sddl_dacl(path: &Path, sddl_str: &str, protect: bool) -> io::Result<()> {
    let sddl = encode_wide_nul(OsStr::new(sddl_str));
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

    // SAFETY: `raw_sd` is a valid security descriptor owned by `_sd_guard`.
    let got_dacl = unsafe {
        GetSecurityDescriptorDacl(raw_sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
    };
    if got_dacl == 0 || dacl_present == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut wide_path = encode_wide_nul(path.as_os_str());
    let sec_info = if protect {
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        DACL_SECURITY_INFORMATION
    };

    // SAFETY: `wide_path` is a NUL-terminated mutable UTF-16 buffer and `dacl`
    // remains valid while `_sd_guard` is alive.
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_mut_ptr(),
            SE_FILE_OBJECT,
            sec_info,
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

/// Applies a protected DACL (`D:P`) to a per-VM runtime directory so only
/// `LocalSystem` and the VM's SID (`NT VIRTUAL MACHINE\<VM-GUID>` when running
/// under `WpToken`, or `BUILTIN\Administrators` otherwise) can access the
/// directory or its `AF_UNIX` TTRPC socket.
pub fn set_protected_directory_dacl(dir_path: &Path, vm_sid: Option<&str>) -> io::Result<()> {
    reject_reparse_point(dir_path)?;
    let sddl = match vm_sid {
        Some(sid) => {
            if !is_valid_sid_string(sid) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid VM SID string",
                ));
            }
            format!("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;{sid})")
        }
        None => "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)".to_owned(),
    };
    apply_sddl_dacl(dir_path, &sddl, true)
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

/// A spawned worker child process, its owning Job Object (`KILL_ON_JOB_CLOSE`),
/// and the parent read end of its redirected stderr pipe.
pub struct SpawnedProcess {
    pub process_handle: OwnedHandle,
    pub process_id: u32,
    pub job_handle: OwnedHandle,
    pub stderr_read: io::PipeReader,
}

// Win32 `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` and
// `PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY` constants (`WinBase.h`).
const ATTR_MITIGATION_POLICY: usize = 0x0002_0007;
const ATTR_CHILD_PROCESS_POLICY: usize = 0x0002_000E;
const CHILD_PROCESS_RESTRICTED: u32 = 0x0000_0001;

// Defense-in-depth 64-bit Windows process mitigation policy (compatible with
// unsigned dev builds and Windows 10/11/Server): Heap Terminate, Bottom-Up &
// High-Entropy ASLR, Strict Handle Checks, Extension Point Disable, and
// blocking remote / low-integrity DLL image loads.
const WORKER_MITIGATION_POLICY: u64 = (0x1 << 12) // HEAP_TERMINATE_ALWAYS_ON
    | (0x1 << 16) // BOTTOM_UP_ASLR_ALWAYS_ON
    | (0x1 << 20) // HIGH_ENTROPY_ASLR_ALWAYS_ON
    | (0x1 << 24) // STRICT_HANDLE_CHECKS_ALWAYS_ON
    | (0x1 << 32) // EXTENSION_POINT_DISABLE_ALWAYS_ON
    | (0x1 << 52) // IMAGE_LOAD_NO_REMOTE_ALWAYS_ON
    | (0x1 << 56); // IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON

struct ProcThreadAttrList {
    buf: Vec<u64>,
    initialized: bool,
}

impl ProcThreadAttrList {
    fn new(
        handles: &mut [HANDLE],
        mitigation_policy: &mut u64,
        child_process_policy: &mut u32,
    ) -> io::Result<Self> {
        let mut size: usize = 0;
        // SAFETY: First call queries required attribute-list byte count for 3 attributes.
        unsafe {
            InitializeProcThreadAttributeList(ptr::null_mut(), 3, 0, &mut size);
        }
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let words = size.div_ceil(size_of::<u64>());
        let mut list = Self {
            buf: vec![0u64; words],
            initialized: false,
        };
        // SAFETY: `list.buf` has at least `size` bytes and 8-byte alignment.
        let ok = unsafe { InitializeProcThreadAttributeList(list.as_mut_ptr(), 3, 0, &mut size) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        list.initialized = true;

        // SAFETY: `handles`, `mitigation_policy`, and `child_process_policy`
        // remain alive until after `CreateProcess*` returns.
        unsafe {
            if UpdateProcThreadAttribute(
                list.as_mut_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_mut_ptr().cast(),
                size_of_val(handles),
                ptr::null_mut(),
                ptr::null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            if UpdateProcThreadAttribute(
                list.as_mut_ptr(),
                0,
                ATTR_MITIGATION_POLICY,
                (&raw mut *mitigation_policy).cast(),
                size_of::<u64>(),
                ptr::null_mut(),
                ptr::null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            if UpdateProcThreadAttribute(
                list.as_mut_ptr(),
                0,
                ATTR_CHILD_PROCESS_POLICY,
                (&raw mut *child_process_policy).cast(),
                size_of::<u32>(),
                ptr::null_mut(),
                ptr::null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(list)
    }

    fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr().cast()
    }
}

impl Drop for ProcThreadAttrList {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: `self.buf` was initialized by `InitializeProcThreadAttributeList`.
            unsafe {
                DeleteProcThreadAttributeList(self.as_mut_ptr());
            }
        }
    }
}

fn enable_process_privilege(privilege_name: &str) {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: Opening current process token to adjust privileges best-effort.
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    };
    if opened == 0 || token.is_null() {
        return;
    }
    // SAFETY: `token` was returned by `OpenProcessToken`.
    let _token_guard = unsafe { OwnedHandle::from_raw_handle(token) };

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
        AdjustTokenPrivileges(token, 0, &tp, 0, ptr::null_mut(), ptr::null_mut());
    }
}

fn create_kill_on_close_job() -> io::Result<OwnedHandle> {
    // SAFETY: Creating an unnamed private Job Object.
    let raw_job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if raw_job.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_job` is owned exclusively by this caller.
    let job = unsafe { OwnedHandle::from_raw_handle(raw_job) };

    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION =
        // SAFETY: All-zero initialization is valid for this Win32 POD struct.
        unsafe { std::mem::zeroed() };
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

    // SAFETY: `info` has exact size for `JobObjectExtendedLimitInformation`.
    let ok = unsafe {
        SetInformationJobObject(
            raw_job,
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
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
/// Job Object, inheriting ONLY `NUL` (stdin/stdout) and a freshly created
/// stderr pipe via `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
///
/// When `worker_token` is `Some`, launches via `CreateProcessAsUserW` under
/// that token (e.g., Hyper-V's per-VM `NT VIRTUAL MACHINE\<VM-GUID>` token).
pub fn spawn_worker_process(
    exe_path: &Path,
    args: &[&OsStr],
    current_dir: &Path,
    worker_token: Option<BorrowedHandle<'_>>,
) -> io::Result<SpawnedProcess> {
    let (stderr_read, stderr_write) = io::pipe()?;

    // Open a distinct NUL handle for stdin and stdout so OpenVMM closing stdout
    // (`pal::close_stdout`) never closes stderr.
    let nul_file = OpenOptions::new().read(true).write(true).open(r"\\.\NUL")?;

    let nul_raw = nul_file.as_raw_handle() as HANDLE;
    let stderr_write_raw = stderr_write.as_raw_handle() as HANDLE;

    // SAFETY: Marking ONLY `nul_raw` and `stderr_write_raw` inheritable for the
    // explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
    unsafe {
        if SetHandleInformation(nul_raw, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) == 0 {
            return Err(io::Error::last_os_error());
        }
        if SetHandleInformation(stderr_write_raw, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) == 0 {
            return Err(io::Error::last_os_error());
        }
    }

    let mut inherit_handles = [nul_raw, stderr_write_raw];
    let mut mitigation_policy = WORKER_MITIGATION_POLICY;
    let mut child_process_policy = CHILD_PROCESS_RESTRICTED;
    let mut attr_list = ProcThreadAttrList::new(
        &mut inherit_handles,
        &mut mitigation_policy,
        &mut child_process_policy,
    )?;

    let job = create_kill_on_close_job()?;

    let mut cmdline = quote_windows_arg(exe_path.as_os_str());
    for arg in args {
        cmdline.push(' ');
        cmdline.push_str(&quote_windows_arg(arg));
    }

    let wide_app = encode_wide_nul(exe_path.as_os_str());
    let mut wide_cmd = encode_wide_nul(OsStr::new(&cmdline));
    let wide_dir = encode_wide_nul(current_dir.as_os_str());

    // SAFETY: Zero-initializing Win32 POD structs `STARTUPINFOEXW` and `PROCESS_INFORMATION`.
    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = nul_raw;
    si.StartupInfo.hStdOutput = nul_raw;
    si.StartupInfo.hStdError = stderr_write_raw;
    si.lpAttributeList = attr_list.as_mut_ptr();

    // SAFETY: Zero-initializing Win32 POD struct `PROCESS_INFORMATION`.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // Use `DETACHED_PROCESS` rather than `CREATE_NO_WINDOW`: `CREATE_NO_WINDOW`
    // spawns a hidden `conhost.exe` child, which `CHILD_PROCESS_RESTRICTED`
    // blocks. All stdio handles are redirected (`NUL` + stderr pipe), so no
    // console host is needed.
    let creation_flags = EXTENDED_STARTUPINFO_PRESENT | DETACHED_PROCESS | CREATE_SUSPENDED;

    let created = if let Some(token) = worker_token {
        enable_process_privilege("SeAssignPrimaryTokenPrivilege");
        enable_process_privilege("SeIncreaseQuotaPrivilege");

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
        // SAFETY: `primary_raw` is owned exclusively by this scope.
        let _primary_guard = unsafe { OwnedHandle::from_raw_handle(primary_raw) };

        // SAFETY: All pointers (`wide_app`, `wide_cmd`, `wide_dir`, `si`, `pi`)
        // are valid for the duration of `CreateProcessAsUserW`.
        unsafe {
            CreateProcessAsUserW(
                primary_raw,
                wide_app.as_ptr(),
                wide_cmd.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1,
                creation_flags,
                ptr::null(),
                wide_dir.as_ptr(),
                &si.StartupInfo,
                &mut pi,
            )
        }
    } else {
        // SAFETY: All pointers (`wide_app`, `wide_cmd`, `wide_dir`, `si`, `pi`)
        // are valid for the duration of `CreateProcessW`.
        unsafe {
            CreateProcessW(
                wide_app.as_ptr(),
                wide_cmd.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1,
                creation_flags,
                ptr::null(),
                wide_dir.as_ptr(),
                &si.StartupInfo,
                &mut pi,
            )
        }
    };

    if created == 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `pi.hProcess` is a newly created OS process handle owned by this caller.
    let process_handle = unsafe { OwnedHandle::from_raw_handle(pi.hProcess) };
    // SAFETY: `pi.hThread` is a newly created OS thread handle owned by this caller.
    let thread_handle = unsafe { OwnedHandle::from_raw_handle(pi.hThread) };

    // Assign to the Job Object while still suspended so the process can never
    // run outside the job boundary even briefly.
    // SAFETY: Both `job` and `process_handle` are valid live OS handles.
    let assigned = unsafe {
        AssignProcessToJobObject(
            job.as_raw_handle() as HANDLE,
            process_handle.as_raw_handle() as HANDLE,
        )
    };
    if assigned == 0 {
        let err = io::Error::last_os_error();
        // SAFETY: Process is suspended and failed job assignment; terminate cleanly.
        unsafe {
            TerminateProcess(process_handle.as_raw_handle() as HANDLE, 1);
        }
        return Err(err);
    }

    // Close parent copies of inherited handles before resuming so `stderr_read`
    // sees EOF immediately when the child exits.
    drop(attr_list);
    drop(stderr_write);
    drop(nul_file);

    // SAFETY: Resuming the newly created primary thread of the child process.
    if unsafe { ResumeThread(thread_handle.as_raw_handle() as HANDLE) } == u32::MAX {
        let err = io::Error::last_os_error();
        // SAFETY: Failed to resume child; terminate cleanly to avoid leaked process.
        unsafe {
            TerminateProcess(process_handle.as_raw_handle() as HANDLE, 1);
        }
        return Err(err);
    }
    drop(thread_handle);

    Ok(SpawnedProcess {
        process_handle,
        process_id: pi.dwProcessId,
        job_handle: job,
        stderr_read,
    })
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
    fn token_sid_protected_dir_and_job_spawn_work() {
        use std::io::Read as _;
        use std::os::windows::io::AsHandle as _;

        // Verify current process token SID extraction.
        let mut raw_token: HANDLE = ptr::null_mut();
        // SAFETY: Opening current process token with TOKEN_QUERY.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) };
        assert_ne!(opened, 0);
        // SAFETY: `raw_token` was returned by `OpenProcessToken`.
        let token = unsafe { OwnedHandle::from_raw_handle(raw_token) };
        let sid = get_token_user_sid_string(token.as_handle()).expect("token user SID");
        assert!(sid.starts_with("S-1-"));

        // Verify reparse-point check + protected directory DACL on a tempdir.
        let dir = tempfile::tempdir().expect("tempdir");
        reject_reparse_point(dir.path()).expect("normal dir is not a reparse point");
        set_protected_directory_dacl(dir.path(), Some(&sid)).expect("set protected DACL");

        // Verify spawn_worker_process launches in a Job Object under
        // DETACHED_PROCESS + mitigation policy + CHILD_PROCESS_RESTRICTED and
        // streams stderr over our anonymous pipe. Using the current Rust test
        // binary with an unknown flag exercises the Rust CRT directly without
        // recursing into any tests.
        let self_exe = std::env::current_exe().expect("current_exe");
        let spawned = spawn_worker_process(
            &self_exe,
            &[OsStr::new("--invalid-option-for-stderr-test")],
            dir.path(),
            None,
        )
        .expect("spawn child test binary");
        assert!(spawned.process_id != 0);

        let mut stderr_output = String::new();
        let mut reader = spawned.stderr_read;
        reader
            .read_to_string(&mut stderr_output)
            .expect("read stderr pipe");
        assert!(
            stderr_output.contains("invalid-option-for-stderr-test"),
            "unexpected stderr: {stderr_output:?}"
        );

        let mut exit_code = None;
        for _ in 0..50 {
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
    }
}
