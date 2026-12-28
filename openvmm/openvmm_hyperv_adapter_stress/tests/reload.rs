// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Reload-loop leak check for the Hyper-V adapter DLL.
//!
//! Each cycle loads `openvmm_hyperv_adapter.dll` by path, as vmms does,
//! creates a context, runs one worker against `mock_openvmm`, destroys it,
//! closes the context, and unloads the DLL. The test fails when an adapter
//! call fails, the DLL stays mapped after `FreeLibrary`, or a `mock_openvmm`
//! process outlives its cycle. It reports, but does not fail on, how handles,
//! threads, private memory, and loaded modules change across cycles, and how
//! many loader references the reloads leave on `ws2_32.dll` and `vmsif.dll`.
//!
//! Build the DLL first with
//! `cargo build --profile hyperv-adapter-dev -p openvmm_hyperv_adapter` (a build
//! with debug assertions, which accepts the unsigned `mock_openvmm` when the
//! test sets `OPENVMM_HYPERV_ADAPTER_ALLOW_UNSIGNED_WORKER`), then run
//! `cargo test -p openvmm_hyperv_adapter_stress --test reload -- --ignored
//! --nocapture`. `OPENVMM_HYPERV_RELOAD_CYCLES` (default 100) sets the number
//! of cycles, and `OPENVMM_HYPERV_ADAPTER_DLL` the DLL path (default: the
//! `hyperv-adapter-dev` directory beside the test's profile directory).

#![cfg(windows)]
// UNSAFETY: Loading the adapter DLL and calling its C ABI.
#![expect(unsafe_code)]

use guid::Guid;
use openvmm_hyperv_adapter::ALLOW_UNSIGNED_WORKER_ENV;
use openvmm_hyperv_adapter::abi::OPENVMM_HYPERV_ABI_VERSION_1;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVApiV1;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVContext;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVCreateParams;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVEvent;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVHostParams;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVVmState;
use openvmm_hyperv_adapter_stress::FAULTS_ENV;
use parking_lot::Condvar;
use parking_lot::Mutex;
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::MaybeUninit;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::AsRawHandle as _;
use std::os::windows::io::FromRawHandle as _;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;
use std::time::Instant;
use test_with_tracing::test;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Foundation::FreeLibrary;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Foundation::S_OK;
use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::System::Diagnostics::ToolHelp::CreateToolhelp32Snapshot;
use windows_sys::Win32::System::Diagnostics::ToolHelp::PROCESSENTRY32W;
use windows_sys::Win32::System::Diagnostics::ToolHelp::Process32FirstW;
use windows_sys::Win32::System::Diagnostics::ToolHelp::Process32NextW;
use windows_sys::Win32::System::Diagnostics::ToolHelp::TH32CS_SNAPPROCESS;
use windows_sys::Win32::System::Diagnostics::ToolHelp::TH32CS_SNAPTHREAD;
use windows_sys::Win32::System::Diagnostics::ToolHelp::THREADENTRY32;
use windows_sys::Win32::System::Diagnostics::ToolHelp::Thread32First;
use windows_sys::Win32::System::Diagnostics::ToolHelp::Thread32Next;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
use windows_sys::Win32::System::LibraryLoader::LoadLibraryExW;
use windows_sys::Win32::System::ProcessStatus::K32EnumProcessModules;
use windows_sys::Win32::System::ProcessStatus::K32GetModuleBaseNameW;
use windows_sys::Win32::System::ProcessStatus::K32GetProcessMemoryInfo;
use windows_sys::Win32::System::ProcessStatus::PROCESS_MEMORY_COUNTERS;
use windows_sys::Win32::System::ProcessStatus::PROCESS_MEMORY_COUNTERS_EX;
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::System::Threading::GetProcessHandleCount;
use windows_sys::Win32::System::Threading::WaitForSingleObject;
use windows_sys::core::HRESULT;

const CYCLES_ENV: &str = "OPENVMM_HYPERV_RELOAD_CYCLES";
const DLL_ENV: &str = "OPENVMM_HYPERV_ADAPTER_DLL";
const DEFAULT_CYCLES: u32 = 100;
const DLL_NAME: &str = "openvmm_hyperv_adapter.dll";
const MOCK_EXE_NAME: &str = "mock_openvmm.exe";
const FIRMWARE_PATH: &str = r"C:\openvmm-stress\MSVM.fd";
const PROVIDER_ID: Guid = guid::guid!("6c0ba1f4-4c37-4f0d-9a4e-2f4bd1b6f0a7");
const PROVIDER_NAME: &std::ffi::CStr = c"OpenVmmHyperVAdapterStress";
const HCS_JSON: &[u8] = br#"{"SchemaVersion":{"Major":2,"Minor":5},"VirtualMachine":{"ComputeTopology":{"Memory":{"SizeInMB":1024},"Processor":{"Count":2}}}}"#;
const OP_DEADLINE: Duration = Duration::from_secs(60);
const CLOSE_DEADLINE: Duration = Duration::from_secs(30);
const PROCESS_EXIT_DEADLINE: Duration = Duration::from_secs(10);
/// Modules the adapter loads through its delay-load imports. The loop counts
/// the references left on them.
const DELAY_LOADED: [&str; 2] = ["ws2_32.dll", "vmsif.dll"];
const REPORT_EVERY: u32 = 10;

const E_PENDING: HRESULT = 0x8000_000A_u32 as HRESULT;

type GetApiFn =
    unsafe extern "system" fn(requested_abi_version: u32, api: *mut OpenVmmHyperVApiV1) -> HRESULT;

fn wide(value: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain(Some(0)).collect()
}

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// Results reported by the callbacks of one cycle's worker.
#[derive(Default)]
struct Calls {
    inner: Mutex<CallsInner>,
    changed: Condvar,
}

#[derive(Default)]
struct CallsInner {
    completions: HashMap<u64, HRESULT>,
    state: Option<HRESULT>,
    destroyed: Option<HRESULT>,
}

impl Calls {
    fn context(&self) -> *mut c_void {
        std::ptr::from_ref(self).cast_mut().cast()
    }

    fn update(&self, f: impl FnOnce(&mut CallsInner)) {
        f(&mut self.inner.lock());
        self.changed.notify_all();
    }

    fn wait<T>(&self, mut get: impl FnMut(&CallsInner) -> Option<T>) -> Option<T> {
        let deadline = Instant::now() + OP_DEADLINE;
        let mut inner = self.inner.lock();
        loop {
            if let Some(value) = get(&inner) {
                return Some(value);
            }
            if self.changed.wait_until(&mut inner, deadline).timed_out() {
                return get(&inner);
            }
        }
    }
}

/// # Safety
///
/// `context` must point to a live [`Calls`].
unsafe fn calls<'a>(context: *mut c_void) -> &'a Calls {
    // SAFETY: Guaranteed by the caller.
    unsafe { &*context.cast::<Calls>() }
}

/// # Safety
///
/// `context` must point to the cycle's live [`Calls`].
unsafe extern "system" fn on_complete(context: *mut c_void, op_id: u64, hr: HRESULT, _seq: u64) {
    // SAFETY: `context` is the cycle's `Calls`, which outlives the worker.
    unsafe { calls(context) }.update(|inner| {
        inner.completions.insert(op_id, hr);
    });
}

/// # Safety
///
/// `context` must point to the cycle's live [`Calls`].
unsafe extern "system" fn on_destroyed(context: *mut c_void, _op_id: u64, hr: HRESULT, _seq: u64) {
    // SAFETY: As above.
    unsafe { calls(context) }.update(|inner| inner.destroyed = Some(hr));
}

/// # Safety
///
/// `context` must point to the cycle's live [`Calls`].
unsafe extern "system" fn on_state(
    context: *mut c_void,
    hr: HRESULT,
    _state: OpenVmmHyperVVmState,
) {
    // SAFETY: As above.
    unsafe { calls(context) }.update(|inner| inner.state = Some(hr));
}

/// # Safety
///
/// Ignores both arguments, so any values are allowed.
unsafe extern "system" fn on_event(_context: *mut c_void, _event: *const OpenVmmHyperVEvent) {}

/// Strings shared by every cycle.
struct Setup {
    dll_path: Vec<u16>,
    dll_name: Vec<u16>,
    openvmm_path: Vec<u16>,
    firmware_path: Vec<u16>,
    log_dir: Vec<u16>,
    run_id: u32,
}

/// Adapter calls made with the table and context of one loaded copy of the
/// DLL.
struct Cycle<'a> {
    number: u32,
    api: &'a OpenVmmHyperVApiV1,
    context: *mut OpenVmmHyperVContext,
    failures: &'a mut Vec<String>,
}

impl Cycle<'_> {
    fn fail(&mut self, message: String) {
        self.failures
            .push(format!("cycle {}: {message}", self.number));
    }

    fn check(&mut self, name: &str, hr: HRESULT) -> bool {
        if hr != S_OK {
            self.fail(format!("{name} returned {hr:#010x}"));
        }
        hr == S_OK
    }

    /// Submits an asynchronous operation and waits for its completion.
    fn op(
        &mut self,
        name: &str,
        calls: &Calls,
        call: impl FnOnce(*mut c_void, *mut u64) -> HRESULT,
    ) -> bool {
        let mut op_id = 0;
        if !self.check(name, call(calls.context(), &mut op_id)) {
            return false;
        }
        match calls.wait(|inner| inner.completions.get(&op_id).copied()) {
            Some(hr) => self.check(&format!("{name} completion"), hr),
            None => {
                self.fail(format!("{name} did not complete"));
                false
            }
        }
    }

    fn run_worker(&mut self, setup: &Setup) {
        let api = self.api;
        let calls = Calls::default();
        let vm_id = wide(format!(
            "{:08X}-524C-4000-8000-{:012X}",
            setup.run_id, self.number
        ));
        let params = OpenVmmHyperVCreateParams {
            struct_size: size_of::<OpenVmmHyperVCreateParams>() as u32,
            vm_id: vm_id.as_ptr(),
            openvmm_path: setup.openvmm_path.as_ptr(),
            firmware_path: setup.firmware_path.as_ptr(),
            log_directory: setup.log_dir.as_ptr(),
            vm_config_json: HCS_JSON.as_ptr(),
            vm_config_json_bytes: HCS_JSON.len() as u32,
            com1_pipe_mode: 0,
            reserved: [0; 3],
            worker_process_token: std::ptr::null_mut(),
            on_event: Some(on_event),
            on_event_context: calls.context(),
            restore_directory: std::ptr::null(),
        };
        let mut worker = std::ptr::null_mut();
        // SAFETY: The context is open, and `params` and its strings are valid
        // for the call.
        let hr = unsafe { (api.create_worker)(self.context, &params, &mut worker) };
        if !self.check("create_worker", hr) {
            return;
        }
        let started = self.op("initialize", &calls, |cx, id| {
            // SAFETY: `worker` is live, and `calls` outlives its callbacks.
            unsafe { (api.worker.initialize)(worker, Some(on_complete), cx, id) }
        }) && self.op("start", &calls, |cx, id| {
            // SAFETY: As above.
            unsafe { (api.worker.start)(worker, Some(on_complete), cx, id) }
        });
        if started {
            let mut pid = 0;
            // SAFETY: `worker` is live and `pid` is writable.
            let hr = unsafe { (api.worker.get_process_id)(worker, &mut pid) };
            self.check("get_process_id", hr);
            let mut process = std::ptr::null_mut();
            // SAFETY: `worker` is live and `process` is writable.
            let hr = unsafe { (api.worker.duplicate_process_handle)(worker, &mut process) };
            if self.check("duplicate_process_handle", hr) {
                // SAFETY: The caller owns the duplicated handle.
                unsafe { CloseHandle(process) };
            }
            // SAFETY: `worker` is live, and `calls` outlives its callbacks.
            let hr = unsafe { (api.worker.query_state)(worker, Some(on_state), calls.context()) };
            if self.check("query_state", hr) {
                match calls.wait(|inner| inner.state) {
                    Some(hr) => {
                        self.check("query_state completion", hr);
                    }
                    None => self.fail("query_state did not complete".into()),
                }
            }
        }
        // SAFETY: `worker` is live and is not used after this call.
        let hr = unsafe { (api.worker.destroy)(worker, Some(on_destroyed), calls.context()) };
        if self.check("worker.destroy", hr) {
            match calls.wait(|inner| inner.destroyed) {
                Some(hr) => {
                    self.check("worker.destroy completion", hr);
                }
                // `calls` must outlive the worker's callbacks.
                None => panic!("cycle {}: worker.destroy did not complete", self.number),
            }
        }
    }

    /// Calls `close_context` until it succeeds, waiting on each handle that a
    /// pending close returns. Returns the number of pending replies. The
    /// context is freed when this returns.
    fn close_context(&mut self) -> u32 {
        let deadline = Instant::now() + CLOSE_DEADLINE;
        let mut pending = 0;
        loop {
            let mut wait: HANDLE = std::ptr::null_mut();
            // SAFETY: The context is open, no other thread uses it, and
            // `wait` is writable.
            let hr = unsafe { (self.api.close_context)(self.context, &mut wait) };
            if hr == S_OK {
                assert!(wait.is_null());
                self.context = std::ptr::null_mut();
                return pending;
            }
            // Every worker is destroyed, so only an exiting thread can keep
            // the context open.
            assert!(
                hr == E_PENDING && !wait.is_null(),
                "cycle {}: close_context returned {hr:#010x} after {pending} pending replies",
                self.number
            );
            // SAFETY: A pending close hands over a new handle.
            let wait = unsafe { OwnedHandle::from_raw_handle(wait.cast()) };
            let remaining = deadline.saturating_duration_since(Instant::now());
            // SAFETY: `wait` is a valid handle.
            let status = unsafe {
                WaitForSingleObject(
                    wait.as_raw_handle().cast(),
                    remaining.as_millis().try_into().unwrap_or(u32::MAX),
                )
            };
            assert_eq!(
                status, WAIT_OBJECT_0,
                "cycle {}: runtime thread did not exit",
                self.number
            );
            pending += 1;
        }
    }
}

/// Loads the DLL, creates a context, runs one worker, closes the context, and
/// unloads the DLL. Returns the number of pending `close_context` replies.
fn run_cycle(number: u32, setup: &Setup, failures: &mut Vec<String>) -> u32 {
    // SAFETY: `dll_path` is a NUL-terminated absolute path.
    let module = unsafe { LoadLibraryExW(setup.dll_path.as_ptr(), std::ptr::null_mut(), 0) };
    assert!(
        !module.is_null(),
        "cycle {number}: LoadLibraryExW failed: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: `module` is loaded and the name is NUL-terminated.
    let proc = unsafe { GetProcAddress(module, c"OpenVmmHyperVGetApi".as_ptr().cast()) }
        .expect("OpenVmmHyperVGetApi export");
    // SAFETY: The export has the `OpenVmmHyperVGetApi` signature.
    let get_api =
        unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, GetApiFn>(proc) };
    let mut table = MaybeUninit::<OpenVmmHyperVApiV1>::uninit();
    // SAFETY: Writes the one field the adapter reads before filling the table.
    unsafe {
        std::ptr::addr_of_mut!((*table.as_mut_ptr()).struct_size)
            .write(size_of::<OpenVmmHyperVApiV1>() as u32);
    }
    // SAFETY: `table` is valid for the call.
    let hr = unsafe { get_api(OPENVMM_HYPERV_ABI_VERSION_1, table.as_mut_ptr()) };
    assert_eq!(hr, S_OK, "cycle {number}: OpenVmmHyperVGetApi");
    // SAFETY: The adapter filled the table.
    let api = unsafe { table.assume_init() };
    let host = OpenVmmHyperVHostParams {
        struct_size: size_of::<OpenVmmHyperVHostParams>() as u32,
        trace_provider_id: PROVIDER_ID,
        reserved: 0,
        trace_provider_name: PROVIDER_NAME.as_ptr(),
        trace_keyword: 0,
    };
    let mut context = std::ptr::null_mut();
    // SAFETY: `host` and `context` are valid for the call.
    let hr = unsafe { (api.create_context)(&host, &mut context) };
    assert_eq!(hr, S_OK, "cycle {number}: create_context");

    let mut cycle = Cycle {
        number,
        api: &api,
        context,
        failures,
    };
    cycle.run_worker(setup);
    let pending = cycle.close_context();

    // SAFETY: `module` came from `LoadLibraryExW`, `close_context` freed the
    // DLL's only context, and no pointer into the DLL is used after this call.
    unsafe { FreeLibrary(module) };
    // SAFETY: `dll_name` is NUL-terminated.
    if !unsafe { GetModuleHandleW(setup.dll_name.as_ptr()) }.is_null() {
        failures.push(format!(
            "cycle {number}: DLL still mapped after FreeLibrary"
        ));
    }
    let deadline = Instant::now() + PROCESS_EXIT_DEADLINE;
    while mock_process_count() != 0 {
        if Instant::now() > deadline {
            failures.push(format!("cycle {number}: mock_openvmm still running"));
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    pending
}

fn mock_process_count() -> usize {
    // SAFETY: Takes a snapshot of all processes.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    assert_ne!(snapshot, INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot");
    // SAFETY: `snapshot` is a valid handle that nothing else owns.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    // SAFETY: `PROCESSENTRY32W` is plain data; all-zero is valid.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    let me = std::process::id();
    let mut count = 0;
    // SAFETY: `entry.dwSize` is set and `entry` is writable.
    let mut more = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) } != 0;
    while more {
        let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(0);
        let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
        if entry.th32ParentProcessID == me && name.eq_ignore_ascii_case(MOCK_EXE_NAME) {
            count += 1;
        }
        // SAFETY: As above.
        more = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) } != 0;
    }
    count
}

fn thread_count() -> u32 {
    // SAFETY: Takes a snapshot of all threads.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    assert_ne!(snapshot, INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot");
    // SAFETY: `snapshot` is a valid handle that nothing else owns.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    // SAFETY: `THREADENTRY32` is plain data; all-zero is valid.
    let mut entry: THREADENTRY32 = unsafe { std::mem::zeroed() };
    entry.dwSize = size_of::<THREADENTRY32>() as u32;
    let me = std::process::id();
    let mut count = 0;
    // SAFETY: `entry.dwSize` is set and `entry` is writable.
    let mut more = unsafe { Thread32First(snapshot.as_raw_handle(), &mut entry) } != 0;
    while more {
        if entry.th32OwnerProcessID == me {
            count += 1;
        }
        // SAFETY: As above.
        more = unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) } != 0;
    }
    count
}

fn module_names() -> BTreeSet<String> {
    let mut modules: Vec<HMODULE> = vec![std::ptr::null_mut(); 512];
    loop {
        let bytes = (modules.len() * size_of::<HMODULE>()) as u32;
        let mut needed = 0;
        // SAFETY: `modules` holds `bytes` writable bytes.
        let ok = unsafe {
            K32EnumProcessModules(
                GetCurrentProcess(),
                modules.as_mut_ptr(),
                bytes,
                &mut needed,
            )
        };
        assert_ne!(ok, 0, "K32EnumProcessModules");
        if needed <= bytes {
            modules.truncate(needed as usize / size_of::<HMODULE>());
            break;
        }
        modules.resize(
            needed as usize / size_of::<HMODULE>() + 16,
            std::ptr::null_mut(),
        );
    }
    let mut names = BTreeSet::new();
    for module in modules {
        let mut name = [0u16; 260];
        // SAFETY: `name` holds `name.len()` writable code units.
        let len = unsafe {
            K32GetModuleBaseNameW(
                GetCurrentProcess(),
                module,
                name.as_mut_ptr(),
                name.len() as u32,
            )
        };
        if len != 0 {
            names.insert(String::from_utf16_lossy(&name[..len as usize]).to_ascii_lowercase());
        }
    }
    names
}

#[derive(Clone, Copy)]
struct Sample {
    handles: u32,
    threads: u32,
    private_bytes: usize,
    modules: usize,
}

impl Sample {
    fn now() -> Self {
        let mut handles = 0;
        // SAFETY: Queries the current process into a writable `u32`.
        let ok = unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut handles) };
        assert_ne!(ok, 0, "GetProcessHandleCount");
        // SAFETY: `PROCESS_MEMORY_COUNTERS_EX` is plain data; all-zero is valid.
        let mut counters: PROCESS_MEMORY_COUNTERS_EX = unsafe { std::mem::zeroed() };
        // SAFETY: Queries the current process into `counters`, which begins
        // with a `PROCESS_MEMORY_COUNTERS`.
        let ok = unsafe {
            K32GetProcessMemoryInfo(
                GetCurrentProcess(),
                (&raw mut counters).cast::<PROCESS_MEMORY_COUNTERS>(),
                size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
            )
        };
        assert_ne!(ok, 0, "K32GetProcessMemoryInfo");
        Self {
            handles,
            threads: thread_count(),
            private_bytes: counters.PrivateUsage,
            modules: module_names().len(),
        }
    }

    fn print(&self, label: &str) {
        println!(
            "{label:>14}: handles={:>5} threads={:>3} private={:>8} KiB modules={:>3}",
            self.handles,
            self.threads,
            self.private_bytes >> 10,
            self.modules
        );
    }
}

/// Releases `name` until the loader unmaps it. Returns the number of
/// references released, or `None` when it stays mapped after `limit`.
fn release_all(name: &str, limit: u32) -> Option<u32> {
    let name = wide(name);
    for released in 0..=limit {
        // SAFETY: `name` is NUL-terminated.
        let module = unsafe { GetModuleHandleW(name.as_ptr()) };
        if module.is_null() {
            return Some(released);
        }
        if released < limit {
            // SAFETY: Drops one reference that the adapter's delay-load
            // helper took. No adapter copy is loaded.
            unsafe { FreeLibrary(module) };
        }
    }
    None
}

fn adapter_dll_path() -> PathBuf {
    std::env::var_os(DLL_ENV).map_or_else(
        || {
            // target/<profile>/mock_openvmm.exe -> target/hyperv-adapter-dev/
            Path::new(env!("CARGO_BIN_EXE_mock_openvmm"))
                .parent()
                .and_then(Path::parent)
                .expect("mock_openvmm is in a target profile directory")
                .join("hyperv-adapter-dev")
                .join(DLL_NAME)
        },
        PathBuf::from,
    )
}

/// Lets the adapter launch the unsigned `mock_openvmm`. Only a DLL built with
/// debug assertions honors this, so this test runs only in such builds.
fn allow_unsigned_worker() {
    if !cfg!(debug_assertions) {
        panic!(
            "run without --release: only builds with debug assertions accept the \
             unsigned mock_openvmm"
        );
    }
    // SAFETY: Set before any thread of this test starts.
    unsafe { std::env::set_var(ALLOW_UNSIGNED_WORKER_ENV, "1") };
}

#[test]
#[ignore = "loads and unloads the adapter DLL; run explicitly with --ignored"]
fn adapter_reload() {
    let cycles = env_or(CYCLES_ENV, DEFAULT_CYCLES).max(1);
    let dll_path = adapter_dll_path();
    let age = std::fs::metadata(&dll_path)
        .and_then(|meta| meta.modified())
        .unwrap_or_else(|err| panic!("{}: {err}", dll_path.display()))
        .elapsed()
        .unwrap_or_default();
    println!(
        "reload: {cycles} cycles of {} (written {} s ago)",
        dll_path.display(),
        age.as_secs()
    );
    // SAFETY: Set before any thread of this test starts; `mock_openvmm`
    // inherits the environment and injects no faults without this variable.
    unsafe { std::env::remove_var(FAULTS_ENV) };
    allow_unsigned_worker();

    let log_dir = tempfile::Builder::new()
        .prefix("ovr")
        .tempdir()
        .expect("create log directory");
    let setup = Setup {
        dll_path: wide(&dll_path),
        dll_name: wide(DLL_NAME),
        openvmm_path: wide(Path::new(env!("CARGO_BIN_EXE_mock_openvmm"))),
        firmware_path: wide(FIRMWARE_PATH),
        log_dir: wide(log_dir.path()),
        run_id: std::process::id(),
    };

    let modules_before = module_names();
    let before = Sample::now();
    before.print("before loop");
    let warmup = (cycles / REPORT_EVERY).max(1);
    let mut after_warmup = before;
    let mut failures = Vec::new();
    let mut max_pending = 0;
    let start = Instant::now();
    for number in 1..=cycles {
        max_pending = max_pending.max(run_cycle(number, &setup, &mut failures));
        if number == 1 || number == warmup || number % REPORT_EVERY == 0 || number == cycles {
            let sample = Sample::now();
            sample.print(&format!("after cycle {number}"));
            if number == warmup {
                after_warmup = sample;
            }
        }
    }
    let elapsed = start.elapsed();
    let after = Sample::now();
    let modules_after = module_names();

    println!(
        "reload: {cycles} cycles in {:.1} s ({} ms per cycle), at most {max_pending} pending \
         close_context replies",
        elapsed.as_secs_f64(),
        elapsed.as_millis() / u128::from(cycles)
    );
    if cycles > warmup {
        let span = f64::from(cycles - warmup);
        println!(
            "growth per cycle, cycles {warmup}..{cycles}: handles {:+.3}, threads {:+.3}, \
             private {:+.2} KiB",
            (f64::from(after.handles) - f64::from(after_warmup.handles)) / span,
            (f64::from(after.threads) - f64::from(after_warmup.threads)) / span,
            (after.private_bytes as f64 - after_warmup.private_bytes as f64) / 1024.0 / span,
        );
    }
    let added: Vec<_> = modules_after.difference(&modules_before).collect();
    let removed: Vec<_> = modules_before.difference(&modules_after).collect();
    println!("modules added by the loop: {added:?}");
    println!("modules removed by the loop: {removed:?}");
    if !failures.is_empty() {
        println!("worker logs kept in {}", log_dir.keep().display());
        for failure in &failures {
            println!("FAIL {failure}");
        }
    }
    // Releasing references unloads these modules, so this runs last.
    let limit = cycles.saturating_mul(4) + 16;
    for name in DELAY_LOADED {
        let result = if modules_before.contains(name) {
            "loaded before the loop; not probed".to_string()
        } else if !modules_after.contains(name) {
            "not loaded".to_string()
        } else {
            match release_all(name, limit) {
                Some(count) => format!("{count} references left"),
                None => format!(
                    "still mapped after {limit} FreeLibrary calls \
                     (pinned, or another module imports it)"
                ),
            }
        };
        println!("{name}: {result}");
    }
    assert!(failures.is_empty(), "{} failures", failures.len());
}
