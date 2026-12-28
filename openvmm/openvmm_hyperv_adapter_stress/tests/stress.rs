// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Stress test for the Hyper-V adapter C ABI.
//!
//! Drives many workers backed by `mock_openvmm` with random operations,
//! cancellations, and destroys, plus periodic barriers that drain every
//! worker and close the context. Now and then several threads act on one
//! worker at once. `mock_openvmm` injects startup failures,
//! delays, RPC errors, hangs, dropped connections, guest halt, reset, and IC
//! storms, and crashes. The test checks the ABI contract:
//!
//! - An accepted call invokes its callback exactly once. A rejected call
//!   invokes none.
//! - The `worker.destroy` completion is the last callback of a worker.
//! - Sequence numbers are unique per worker, and successful operations
//!   complete in submission order.
//! - Operations and destroys finish within their deadlines, and some
//!   callback arrives at least every two minutes.
//! - `close_context` fails while a worker is live or on a callback thread.
//!   Once every worker is destroyed, it succeeds after the host waits on each
//!   handle that a pending close returns. No worker process leaks, and host
//!   handles, threads, and memory do not grow.
//! - A successful `save` leaves a snapshot, a failed one leaves nothing, and
//!   no save leaves a staging directory behind.
//! - Synchronous IC getters return values in range, and KVP calls invoke
//!   their callback exactly once with pointers that match the result.
//!
//! Run with `RUST_LOG=info cargo test -p openvmm_hyperv_adapter_stress --
//! --ignored --nocapture`. Without `RUST_LOG`, debug tracing floods the
//! output. `OPENVMM_HYPERV_STRESS_SECS` (default 10) sets the duration,
//! `OPENVMM_HYPERV_STRESS_WORKERS` (default 64) the number of concurrent
//! workers, and `OPENVMM_HYPERV_STRESS_SEED` the random seed. The seed fixes
//! the operation mix, but not the fault sequence, which also depends on
//! timing and on a random socket path.

#![cfg(windows)]
// UNSAFETY: Calling the adapter's C ABI and its callbacks.
#![expect(unsafe_code)]

use guid::Guid;
use openvmm_hyperv_adapter::ALLOW_UNSIGNED_WORKER_ENV;
use openvmm_hyperv_adapter::abi::OPENVMM_HYPERV_ABI_VERSION_1;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVApiV1;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVContext;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVCreateParams;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVEvent;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVEventKind;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVGetApi;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVGuestPowerOp;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVHeartbeatAppState;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVHeartbeatStatus;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVHostParams;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVKvpIpInfo;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVOnCompleteFn;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVVmState;
use openvmm_hyperv_adapter::abi::OpenVmmHyperVWorker;
use openvmm_hyperv_adapter_stress::CRASH_EXIT_CODE;
use openvmm_hyperv_adapter_stress::FAULTS_ENV;
use openvmm_hyperv_adapter_stress::Rng;
use parking_lot::Mutex;
use parking_lot::RwLock;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::collections::HashSet;
use std::ffi::c_void;
use std::mem::MaybeUninit;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::AsRawHandle as _;
use std::os::windows::io::FromRawHandle as _;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;
use test_with_tracing::test;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Foundation::E_ABORT;
use windows_sys::Win32::Foundation::E_INVALIDARG;
use windows_sys::Win32::Foundation::E_POINTER;
use windows_sys::Win32::Foundation::ERROR_BUSY;
use windows_sys::Win32::Foundation::ERROR_INVALID_STATE;
use windows_sys::Win32::Foundation::ERROR_NO_MORE_ITEMS;
use windows_sys::Win32::Foundation::ERROR_NOT_READY;
use windows_sys::Win32::Foundation::ERROR_TIMEOUT;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Foundation::RPC_E_WRONG_THREAD;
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
use windows_sys::Win32::System::ProcessStatus::K32GetProcessMemoryInfo;
use windows_sys::Win32::System::ProcessStatus::PROCESS_MEMORY_COUNTERS;
use windows_sys::Win32::System::ProcessStatus::PROCESS_MEMORY_COUNTERS_EX;
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::System::Threading::GetProcessHandleCount;
use windows_sys::Win32::System::Threading::WaitForSingleObject;
use windows_sys::core::HRESULT;

const SECS_ENV: &str = "OPENVMM_HYPERV_STRESS_SECS";
const WORKERS_ENV: &str = "OPENVMM_HYPERV_STRESS_WORKERS";
const SEED_ENV: &str = "OPENVMM_HYPERV_STRESS_SEED";
const DEFAULT_SECS: u64 = 10;
const DEFAULT_WORKERS: usize = 64;
const MAX_DRIVER_THREADS: usize = 16;
const MAX_BARRIER_INTERVAL: Duration = Duration::from_secs(60);
const MIN_BARRIER_INTERVAL: Duration = Duration::from_secs(5);
/// Graceful shutdown is the longest operation: a 30 s halt wait plus two
/// 60 s RPCs.
const OP_DEADLINE: Duration = Duration::from_secs(180);
/// Destroy tears down (5 s), quits (2 s), and waits for exit (5 s). A hung
/// or dead mock must not hold it for longer than this.
const DESTROY_DEADLINE: Duration = Duration::from_secs(60);
const CLOSE_DEADLINE: Duration = Duration::from_secs(30);
const PROCESS_EXIT_DEADLINE: Duration = Duration::from_secs(10);
const MAX_PENDING_OPS: usize = 8;
const MAX_OPS_PER_WORKER: u64 = 80;
const HANDLE_LEAK_SLACK: u32 = 64;
const THREAD_LEAK_SLACK: u32 = 16;
const MEMORY_LEAK_SLACK: usize = 128 << 20;
/// No completion or destroy callback for this long means the adapter is
/// stuck.
const NO_PROGRESS_DEADLINE: Duration = Duration::from_secs(120);
const PROGRESS_INTERVAL: Duration = Duration::from_secs(30);
const MOCK_SAMPLE_INTERVAL: Duration = Duration::from_secs(5);
const WRONG_THREAD_PROBE_INTERVAL: u64 = 509;
const MAX_RECORDED_VIOLATIONS: usize = 1000;
const PROVIDER_ID: Guid = guid::guid!("6c0ba1f4-4c37-4f0d-9a4e-2f4bd1b6f0a7");
const PROVIDER_NAME: &std::ffi::CStr = c"OpenVmmHyperVAdapterStress";
const MOCK_EXE_NAME: &str = "mock_openvmm.exe";
const FIRMWARE_PATH: &str = r"C:\openvmm-stress\MSVM.fd";
/// The file `mock_openvmm` writes into every saved snapshot.
const MANIFEST: &str = "manifest.json";
const STAGING_PREFIX: &str = ".save-staging-";
const MAX_SNAPSHOTS: usize = 64;
const KVP_KEYS: u64 = 8;
const KVP_POOLS: u64 = 4;
const ADAPTERS: [&str; 2] = ["00-15-5D-00-00-01", "00-15-5D-00-00-02"];
const HCS_JSON: &[u8] = br#"{"SchemaVersion":{"Major":2,"Minor":5},"VirtualMachine":{"ComputeTopology":{"Memory":{"SizeInMB":1024},"Processor":{"Count":2}}}}"#;

const fn hresult_from_win32(code: u32) -> HRESULT {
    (0x8007_0000 | (code & 0xFFFF)) as HRESULT
}

const HR_BUSY: HRESULT = hresult_from_win32(ERROR_BUSY);
/// `windows_sys` defines `E_PENDING` only under `Urlmon`.
const E_PENDING: HRESULT = 0x8000_000A_u32 as HRESULT;

struct Api(OpenVmmHyperVApiV1);

// SAFETY: The table holds function pointers and null reserved pointers only.
unsafe impl Send for Api {}
// SAFETY: The table is immutable after `OpenVmmHyperVGetApi` fills it.
unsafe impl Sync for Api {}

/// The open context, or null after it is closed.
struct Context(*mut OpenVmmHyperVContext);

// SAFETY: The ABI allows a context on any thread.
unsafe impl Send for Context {}
// SAFETY: As above. `CONTEXT` orders `close_context` against other uses.
unsafe impl Sync for Context {}

static API: OnceLock<Api> = OnceLock::new();
/// Like a host, take this lock shared to create a worker and exclusive to
/// call `close_context`: no other call may use the context while
/// `close_context` runs.
static CONTEXT: RwLock<Context> = RwLock::new(Context(std::ptr::null_mut()));
static VIOLATIONS: Mutex<Vec<String>> = Mutex::new(Vec::new());
static VIOLATION_COUNT: AtomicUsize = AtomicUsize::new(0);
static CALLBACKS: AtomicU64 = AtomicU64::new(0);
/// Completion and destroy callbacks so far.
static PROGRESS: AtomicU64 = AtomicU64::new(0);
/// Set when a wrong-thread probe is due, until a callback can take the
/// context lock without blocking.
static PROBE_PENDING: AtomicBool = AtomicBool::new(false);
static STATS: Stats = Stats::new();
/// Snapshots from successful saves, which later workers restore from.
static SNAPSHOTS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

fn api() -> &'static OpenVmmHyperVApiV1 {
    &API.get().expect("API loaded").0
}

fn violation(message: String) {
    eprintln!("VIOLATION: {message}");
    VIOLATION_COUNT.fetch_add(1, Ordering::Relaxed);
    let mut violations = VIOLATIONS.lock();
    if violations.len() < MAX_RECORDED_VIOLATIONS {
        violations.push(message);
    }
}

/// Reports a period of [`NO_PROGRESS_DEADLINE`] without a completion or
/// destroy callback.
struct Watchdog {
    progress: u64,
    since: Instant,
}

impl Watchdog {
    fn new() -> Self {
        Self {
            progress: PROGRESS.load(Ordering::Relaxed),
            since: Instant::now(),
        }
    }

    fn check(&mut self, now: Instant) {
        let progress = PROGRESS.load(Ordering::Relaxed);
        if progress != self.progress {
            self.progress = progress;
            self.since = now;
        } else if now.duration_since(self.since) > NO_PROGRESS_DEADLINE {
            violation(format!(
                "no completion or destroy callback for {NO_PROGRESS_DEADLINE:?}"
            ));
            self.since = now;
        }
    }
}

fn hr_name(hr: HRESULT) -> String {
    match hr {
        S_OK => "S_OK".into(),
        E_ABORT => "E_ABORT".into(),
        E_POINTER => "E_POINTER".into(),
        E_INVALIDARG => "E_INVALIDARG".into(),
        HR_BUSY => "ERROR_BUSY".into(),
        E_PENDING => "E_PENDING".into(),
        hr if hr == hresult_from_win32(ERROR_TIMEOUT) => "ERROR_TIMEOUT".into(),
        hr if hr == hresult_from_win32(ERROR_NOT_READY) => "ERROR_NOT_READY".into(),
        hr if hr == hresult_from_win32(ERROR_NO_MORE_ITEMS) => "ERROR_NO_MORE_ITEMS".into(),
        hr if hr == hresult_from_win32(ERROR_INVALID_STATE) => "ERROR_INVALID_STATE".into(),
        hr => format!("{:#010X}", hr as u32),
    }
}

struct Stats {
    workers_created: AtomicU64,
    create_failures: AtomicU64,
    workers_destroyed: AtomicU64,
    ops_submitted: AtomicU64,
    ops_rejected: AtomicU64,
    cancels: AtomicU64,
    queries: AtomicU64,
    guest_halted_events: AtomicU64,
    worker_exited_events: AtomicU64,
    guest_reset_events: AtomicU64,
    injected_crashes: AtomicU64,
    ic_reads: AtomicU64,
    restores: AtomicU64,
    wrong_thread_probes: AtomicU64,
    barriers: AtomicU64,
    races: AtomicU64,
    live_samples: AtomicU64,
    live_sum: AtomicU64,
    live_peak: AtomicU64,
    mock_samples: AtomicU64,
    mock_sum: AtomicU64,
    mock_peak: AtomicU64,
    completions: Mutex<BTreeMap<(&'static str, HRESULT), u64>>,
}

impl Stats {
    const fn new() -> Self {
        Self {
            races: AtomicU64::new(0),
            live_samples: AtomicU64::new(0),
            live_sum: AtomicU64::new(0),
            live_peak: AtomicU64::new(0),
            mock_samples: AtomicU64::new(0),
            mock_sum: AtomicU64::new(0),
            mock_peak: AtomicU64::new(0),
            workers_created: AtomicU64::new(0),
            create_failures: AtomicU64::new(0),
            workers_destroyed: AtomicU64::new(0),
            ops_submitted: AtomicU64::new(0),
            ops_rejected: AtomicU64::new(0),
            cancels: AtomicU64::new(0),
            queries: AtomicU64::new(0),
            guest_halted_events: AtomicU64::new(0),
            worker_exited_events: AtomicU64::new(0),
            guest_reset_events: AtomicU64::new(0),
            injected_crashes: AtomicU64::new(0),
            ic_reads: AtomicU64::new(0),
            restores: AtomicU64::new(0),
            wrong_thread_probes: AtomicU64::new(0),
            barriers: AtomicU64::new(0),
            completions: Mutex::new(BTreeMap::new()),
        }
    }

    fn print(&self) {
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        println!("workers created:        {}", load(&self.workers_created));
        println!("create_worker failures: {}", load(&self.create_failures));
        println!("workers destroyed:      {}", load(&self.workers_destroyed));
        println!("operations submitted:   {}", load(&self.ops_submitted));
        println!("operations rejected:    {}", load(&self.ops_rejected));
        println!("cancels:                {}", load(&self.cancels));
        println!("query_state calls:      {}", load(&self.queries));
        println!(
            "GuestHalted events:     {}",
            load(&self.guest_halted_events)
        );
        println!(
            "WorkerExited events:    {}",
            load(&self.worker_exited_events)
        );
        println!("GuestReset events:      {}", load(&self.guest_reset_events));
        println!("injected crashes:       {}", load(&self.injected_crashes));
        println!("IC status reads:        {}", load(&self.ic_reads));
        println!("restoring workers:      {}", load(&self.restores));
        println!("snapshots kept:         {}", SNAPSHOTS.lock().len());
        println!(
            "wrong-thread probes:    {}",
            load(&self.wrong_thread_probes)
        );
        println!("barriers:               {}", load(&self.barriers));
        println!("races:                  {}", load(&self.races));
        let average = |sum: &AtomicU64, samples: &AtomicU64| load(sum) / load(samples).max(1);
        println!(
            "live workers:           average {}, peak {}",
            average(&self.live_sum, &self.live_samples),
            load(&self.live_peak)
        );
        println!(
            "mock processes:         average {}, peak {}",
            average(&self.mock_sum, &self.mock_samples),
            load(&self.mock_peak)
        );
        println!("completions by operation and result:");
        for ((name, hr), count) in self.completions.lock().iter() {
            println!("  {name:<16} {:<16} {count}", hr_name(*hr));
        }
    }
}

struct Pending {
    name: &'static str,
    issued: Instant,
}

/// Per-worker bookkeeping. Every `Track` stays alive until the test ends, so
/// a callback that breaks the contract still finds valid memory.
struct Track {
    number: u64,
    inner: Mutex<TrackInner>,
}

#[derive(Default)]
struct TrackInner {
    pending: HashMap<u64, Pending>,
    unregistered: HashMap<u64, (HRESULT, u64)>,
    completed: HashSet<u64>,
    sequences: HashSet<u64>,
    successes: Vec<(u64, u64)>,
    queries: u32,
    /// Outstanding KVP callbacks by call name.
    aux: HashMap<&'static str, u32>,
    /// Destination of each `save` operation.
    saves: HashMap<u64, PathBuf>,
    exits: u32,
    destroy_started: Option<Instant>,
    destroy_done: bool,
    reported_stalls: HashSet<u64>,
    reported_destroy_stall: bool,
}

impl TrackInner {
    fn finish(&mut self, worker: u64, op_id: u64, name: &'static str, hr: HRESULT, seq: u64) {
        self.completed.insert(op_id);
        *STATS.completions.lock().entry((name, hr)).or_default() += 1;
        if let Some(dir) = self.saves.remove(&op_id) {
            check_saved(worker, &dir, hr);
        }
        if hr >= 0 {
            if seq == 0 {
                violation(format!(
                    "worker {worker}: {name} op {op_id} succeeded with sequence 0"
                ));
            } else if !self.sequences.insert(seq) {
                violation(format!(
                    "worker {worker}: {name} op {op_id} reused sequence {seq}"
                ));
            } else {
                self.successes.push((op_id, seq));
            }
        } else if seq != 0 {
            violation(format!(
                "worker {worker}: {name} op {op_id} failed with nonzero sequence {seq}"
            ));
        }
    }
}

impl Track {
    fn context(self: &Arc<Self>) -> *mut c_void {
        Arc::as_ptr(self).cast_mut().cast()
    }

    fn register(&self, op_id: u64, name: &'static str) {
        let mut inner = self.inner.lock();
        if inner.pending.contains_key(&op_id) || inner.completed.contains(&op_id) {
            violation(format!(
                "worker {}: {name} reused op id {op_id}",
                self.number
            ));
            return;
        }
        if let Some((hr, seq)) = inner.unregistered.remove(&op_id) {
            inner.finish(self.number, op_id, name, hr, seq);
        } else {
            inner.pending.insert(
                op_id,
                Pending {
                    name,
                    issued: Instant::now(),
                },
            );
        }
    }

    fn pending_ids(&self) -> Vec<(u64, &'static str)> {
        self.inner
            .lock()
            .pending
            .iter()
            .map(|(&id, p)| (id, p.name))
            .collect()
    }

    fn complete(&self, op_id: u64, hr: HRESULT, seq: u64) {
        let mut inner = self.inner.lock();
        if inner.destroy_done {
            violation(format!(
                "worker {}: op {op_id} completed after destroy",
                self.number
            ));
            return;
        }
        if let Some(pending) = inner.pending.remove(&op_id) {
            inner.finish(self.number, op_id, pending.name, hr, seq);
        } else if inner.completed.contains(&op_id) || inner.unregistered.contains_key(&op_id) {
            violation(format!(
                "worker {}: op {op_id} completed twice",
                self.number
            ));
        } else {
            inner.unregistered.insert(op_id, (hr, seq));
        }
    }

    fn event(&self, event: &OpenVmmHyperVEvent) {
        let mut inner = self.inner.lock();
        let number = self.number;
        if inner.destroy_done {
            violation(format!(
                "worker {number}: event {} after destroy",
                event.kind
            ));
            return;
        }
        if event.struct_size as usize != size_of::<OpenVmmHyperVEvent>() {
            violation(format!(
                "worker {number}: event struct_size {}",
                event.struct_size
            ));
        }
        if event.sequence == 0 || !inner.sequences.insert(event.sequence) {
            violation(format!(
                "worker {number}: event reused sequence {}",
                event.sequence
            ));
        }
        match event.kind {
            k if k == OpenVmmHyperVEventKind::GuestHalted as u32 => {
                STATS.guest_halted_events.fetch_add(1, Ordering::Relaxed);
            }
            k if k == OpenVmmHyperVEventKind::WorkerExited as u32 => {
                STATS.worker_exited_events.fetch_add(1, Ordering::Relaxed);
                if event.has_exit_code != 0 && event.exit_code == CRASH_EXIT_CODE as u32 {
                    STATS.injected_crashes.fetch_add(1, Ordering::Relaxed);
                }
                inner.exits += 1;
                if inner.exits > 1 {
                    violation(format!("worker {number}: WorkerExited reported twice"));
                }
            }
            k if k == OpenVmmHyperVEventKind::GuestReset as u32 => {
                STATS.guest_reset_events.fetch_add(1, Ordering::Relaxed);
            }
            kind => violation(format!("worker {number}: unknown event kind {kind}")),
        }
    }

    fn query_done(&self, hr: HRESULT, state: u32) {
        let mut inner = self.inner.lock();
        let number = self.number;
        if inner.destroy_done {
            violation(format!(
                "worker {number}: query_state completed after destroy"
            ));
            return;
        }
        if inner.queries == 0 {
            violation(format!("worker {number}: unexpected query_state callback"));
            return;
        }
        inner.queries -= 1;
        *STATS
            .completions
            .lock()
            .entry(("query_state", hr))
            .or_default() += 1;
        if hr >= 0 && state > OpenVmmHyperVVmState::Halted as u32 {
            violation(format!(
                "worker {number}: query_state returned state {state}"
            ));
        }
    }

    /// Records the callback of a KVP call.
    fn aux_done(&self, name: &'static str, hr: HRESULT) {
        let mut inner = self.inner.lock();
        let number = self.number;
        if inner.destroy_done {
            violation(format!("worker {number}: {name} completed after destroy"));
            return;
        }
        match inner.aux.get_mut(name) {
            Some(count) if *count > 0 => *count -= 1,
            _ => {
                violation(format!("worker {number}: unexpected {name} callback"));
                return;
            }
        }
        *STATS.completions.lock().entry((name, hr)).or_default() += 1;
    }

    fn destroyed(&self, op_id: u64, hr: HRESULT, seq: u64) {
        let mut inner = self.inner.lock();
        let number = self.number;
        if inner.destroy_done {
            violation(format!("worker {number}: destroy completed twice"));
            return;
        }
        inner.destroy_done = true;
        STATS.workers_destroyed.fetch_add(1, Ordering::Relaxed);
        if inner.destroy_started.is_none() {
            violation(format!(
                "worker {number}: destroy completed before it was called"
            ));
        }
        if op_id != 0 || seq != 0 || hr != S_OK {
            violation(format!(
                "worker {number}: destroy completed with op {op_id}, {}, sequence {seq}",
                hr_name(hr)
            ));
        }
        if !inner.pending.is_empty() {
            let names: Vec<_> = inner.pending.values().map(|p| p.name).collect();
            violation(format!(
                "worker {number}: destroy completed before {names:?}"
            ));
        }
        if !inner.unregistered.is_empty() {
            let ids: Vec<_> = inner.unregistered.keys().collect();
            violation(format!(
                "worker {number}: callbacks for unknown ops {ids:?}"
            ));
        }
        if inner.queries != 0 {
            violation(format!(
                "worker {number}: destroy completed before {} query_state callbacks",
                inner.queries
            ));
        }
        let outstanding: Vec<_> = inner.aux.iter().filter(|(_, n)| **n != 0).collect();
        if !outstanding.is_empty() {
            violation(format!(
                "worker {number}: destroy completed before KVP callbacks {outstanding:?}"
            ));
        }
        inner.successes.sort_unstable();
        for pair in inner.successes.windows(2) {
            if pair[1].1 <= pair[0].1 {
                violation(format!(
                    "worker {number}: op {} got sequence {} after op {} got {}",
                    pair[1].0, pair[1].1, pair[0].0, pair[0].1
                ));
            }
        }
        // Release the bookkeeping that is no longer needed.
        *inner = TrackInner {
            destroy_started: inner.destroy_started,
            destroy_done: true,
            ..Default::default()
        };
    }

    fn is_destroyed(&self) -> bool {
        self.inner.lock().destroy_done
    }

    fn check_stalls(&self, now: Instant) {
        let mut inner = self.inner.lock();
        let inner = &mut *inner;
        if inner.destroy_done {
            return;
        }
        let number = self.number;
        for (op_id, pending) in &inner.pending {
            if now.duration_since(pending.issued) > OP_DEADLINE
                && inner.reported_stalls.insert(*op_id)
            {
                violation(format!(
                    "worker {number}: {} op {op_id} pending for more than {OP_DEADLINE:?}",
                    pending.name
                ));
            }
        }
        if let Some(started) = inner.destroy_started {
            if now.duration_since(started) > DESTROY_DEADLINE && !inner.reported_destroy_stall {
                inner.reported_destroy_stall = true;
                violation(format!(
                    "worker {number}: destroy pending for more than {DESTROY_DEADLINE:?}"
                ));
            }
        }
    }
}

fn track_ref<'a>(context: *mut c_void) -> &'a Track {
    // SAFETY: Every context is a `Track` that `Shared::tracks` keeps alive
    // until a successful `close_context` after its worker is destroyed.
    unsafe { &*context.cast::<Track>() }
}

/// Calls `close_context` from an adapter callback now and then. It must fail
/// with `RPC_E_WRONG_THREAD`. A callback must not block, so a due probe waits
/// for a callback that finds the context lock free.
fn probe_wrong_thread() {
    if CALLBACKS
        .fetch_add(1, Ordering::Relaxed)
        .is_multiple_of(WRONG_THREAD_PROBE_INTERVAL)
    {
        PROBE_PENDING.store(true, Ordering::Relaxed);
    }
    if !PROBE_PENDING.load(Ordering::Relaxed) {
        return;
    }
    let Some(mut context) = CONTEXT.try_write() else {
        return;
    };
    if PROBE_PENDING.swap(false, Ordering::Relaxed) {
        STATS.wrong_thread_probes.fetch_add(1, Ordering::Relaxed);
        let (hr, _) = close_context(&mut context);
        if hr != RPC_E_WRONG_THREAD {
            violation(format!(
                "close_context in a callback returned {}",
                hr_name(hr)
            ));
        }
    }
}

/// # Safety
///
/// `context` must be a `Track` from [`Track::context`].
unsafe extern "system" fn on_complete(context: *mut c_void, op_id: u64, hr: HRESULT, seq: u64) {
    track_ref(context).complete(op_id, hr, seq);
    PROGRESS.fetch_add(1, Ordering::Relaxed);
    probe_wrong_thread();
}

/// # Safety
///
/// `context` must be a `Track` from [`Track::context`].
unsafe extern "system" fn on_destroyed(context: *mut c_void, op_id: u64, hr: HRESULT, seq: u64) {
    track_ref(context).destroyed(op_id, hr, seq);
    PROGRESS.fetch_add(1, Ordering::Relaxed);
}

/// # Safety
///
/// `context` must be a `Track` from [`Track::context`], and `event` must be
/// valid for the call.
unsafe extern "system" fn on_event(context: *mut c_void, event: *const OpenVmmHyperVEvent) {
    // SAFETY: The adapter passes a valid event for the duration of the call.
    let event = unsafe { &*event };
    track_ref(context).event(event);
    probe_wrong_thread();
}

/// # Safety
///
/// `context` must be a `Track` from [`Track::context`].
unsafe extern "system" fn on_state(context: *mut c_void, hr: HRESULT, state: OpenVmmHyperVVmState) {
    track_ref(context).query_done(hr, state as u32);
}

/// # Safety
///
/// `context` must be a `Track` from [`Track::context`].
unsafe extern "system" fn on_kvp_item(
    context: *mut c_void,
    hr: HRESULT,
    key: *const u16,
    value: *const u16,
) {
    let track = track_ref(context);
    if (hr >= 0) == (key.is_null() || value.is_null()) {
        violation(format!(
            "worker {}: kvp_enumerate {} with key {key:?}, value {value:?}",
            track.number,
            hr_name(hr)
        ));
    }
    track.aux_done("kvp_enumerate", hr);
    probe_wrong_thread();
}

/// # Safety
///
/// `context` must be a `Track` from [`Track::context`], and `info` must be
/// null or valid for the call.
unsafe extern "system" fn on_kvp_ip_info(
    context: *mut c_void,
    hr: HRESULT,
    info: *const OpenVmmHyperVKvpIpInfo,
) {
    let track = track_ref(context);
    if (hr >= 0) == info.is_null() {
        violation(format!(
            "worker {}: kvp_get_ip_info {} with info {info:?}",
            track.number,
            hr_name(hr)
        ));
    } else if !info.is_null() {
        // SAFETY: The adapter passes valid info for the duration of the call.
        let info = unsafe { &*info };
        let terminated = [
            &info.ip_addresses[..],
            &info.subnets[..],
            &info.gateways[..],
            &info.dns_servers[..],
        ]
        .iter()
        .all(|field| field.contains(&0));
        if info.struct_size as usize != size_of::<OpenVmmHyperVKvpIpInfo>()
            || usize::from(info.origin_count) > info.origins.len()
            || !terminated
        {
            violation(format!(
                "worker {}: kvp_get_ip_info returned malformed info",
                track.number
            ));
        }
    }
    track.aux_done("kvp_get_ip_info", hr);
    probe_wrong_thread();
}

/// # Safety
///
/// `context` must be a `Track` from [`Track::context`].
unsafe extern "system" fn on_kvp_set(context: *mut c_void, hr: HRESULT) {
    track_ref(context).aux_done("kvp_set", hr);
}

/// # Safety
///
/// `context` must be a `Track` from [`Track::context`].
unsafe extern "system" fn on_kvp_delete(context: *mut c_void, hr: HRESULT) {
    track_ref(context).aux_done("kvp_delete", hr);
}

/// # Safety
///
/// `context` must be a `Track` from [`Track::context`].
unsafe extern "system" fn on_kvp_set_ip_info(context: *mut c_void, hr: HRESULT) {
    track_ref(context).aux_done("kvp_set_ip_info", hr);
}

/// Checks that `save` left a snapshot on success and nothing on failure.
fn check_saved(worker: u64, dir: &Path, hr: HRESULT) {
    if hr >= 0 {
        if dir.join(MANIFEST).is_file() {
            let mut snapshots = SNAPSHOTS.lock();
            if snapshots.len() < MAX_SNAPSHOTS {
                snapshots.push(dir.to_owned());
            }
        } else {
            violation(format!(
                "worker {worker}: save succeeded without {}",
                dir.join(MANIFEST).display()
            ));
        }
    } else if dir.exists() {
        violation(format!(
            "worker {worker}: failed save left {}",
            dir.display()
        ));
    }
}

/// Fills a fixed-size, NUL-terminated UTF-16 field.
fn fill(field: &mut [u16], value: &str) {
    let len = value.len().min(field.len() - 1);
    for (dst, src) in field.iter_mut().zip(value.encode_utf16().take(len)) {
        *dst = src;
    }
    field[len] = 0;
}

/// Boxed, because the structure is about 7.4 KB.
fn ip_info(host: u8) -> Box<OpenVmmHyperVKvpIpInfo> {
    // SAFETY: The structure is plain data; all-zero is valid.
    let mut info: Box<OpenVmmHyperVKvpIpInfo> = Box::new(unsafe { std::mem::zeroed() });
    info.struct_size = size_of::<OpenVmmHyperVKvpIpInfo>() as u32;
    info.address_family = 1;
    fill(&mut info.ip_addresses, &format!("192.168.0.{host}"));
    fill(&mut info.subnets, "255.255.255.0");
    fill(&mut info.gateways, "192.168.0.1");
    fill(&mut info.dns_servers, "192.168.0.1");
    info
}

/// Makes an asynchronous KVP call. Accepted calls must call back once;
/// rejected calls must not call back.
fn kvp_call(live: &Live, name: &'static str, call: impl FnOnce() -> HRESULT) {
    STATS.ops_submitted.fetch_add(1, Ordering::Relaxed);
    *live.track.inner.lock().aux.entry(name).or_default() += 1;
    let hr = call();
    if hr != S_OK {
        *live.track.inner.lock().aux.entry(name).or_default() -= 1;
        violation(format!(
            "worker {}: {name} rejected with {}",
            live.track.number,
            hr_name(hr)
        ));
    }
}

/// Reads the cached IC status. The VM may be in any state, so
/// `ERROR_INVALID_STATE` is allowed.
fn read_ic(live: &Live) {
    STATS.ic_reads.fetch_add(1, Ordering::Relaxed);
    let number = live.track.number;
    let not_running = hresult_from_win32(ERROR_INVALID_STATE);
    let mut status = u32::MAX;
    let mut app = u32::MAX;
    // SAFETY: `live.handle` is live. Both enums are `repr(u32)`, so a `u32`
    // can hold any value the adapter writes.
    let hr = unsafe {
        (api().worker.get_heartbeat_status)(
            live.handle,
            (&raw mut status).cast::<OpenVmmHyperVHeartbeatStatus>(),
            (&raw mut app).cast::<OpenVmmHyperVHeartbeatAppState>(),
        )
    };
    if hr == S_OK {
        if status > 3 || app > 2 {
            violation(format!(
                "worker {number}: heartbeat status {status}, app state {app}"
            ));
        }
    } else if hr != not_running {
        violation(format!(
            "worker {number}: get_heartbeat_status returned {}",
            hr_name(hr)
        ));
    }
    let getters = [
        ("get_kvp_status", api().worker.get_kvp_status),
        (
            "get_shutdown_ic_status",
            api().worker.get_shutdown_ic_status,
        ),
    ];
    for (name, get) in getters {
        let mut connected = u8::MAX;
        // SAFETY: `live.handle` is live and `connected` is writable.
        let hr = unsafe { get(live.handle, &mut connected) };
        if (hr == S_OK && connected > 1) || (hr != S_OK && hr != not_running) {
            violation(format!(
                "worker {number}: {name} returned {} with {connected}",
                hr_name(hr)
            ));
        }
    }
}

fn wide(value: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain(Some(0)).collect()
}

struct Shared {
    log_dir: Vec<u16>,
    snapshot_dir: PathBuf,
    openvmm_path: Vec<u16>,
    firmware_path: Vec<u16>,
    run_id: u32,
    next_worker: AtomicU64,
    stop: AtomicBool,
    drain: AtomicBool,
    drained: AtomicUsize,
    tracks: Mutex<Vec<Arc<Track>>>,
}

/// A worker owned by one driver thread.
struct Live {
    handle: *mut OpenVmmHyperVWorker,
    track: Arc<Track>,
    ops_left: u64,
}

// SAFETY: The ABI allows a worker handle on any thread. Each `Live` belongs
// to one driver thread at a time.
unsafe impl Send for Live {}
// SAFETY: Every ABI call except `worker.destroy` takes the worker by shared
// reference, so racers may call it at once. The owner destroys the worker
// only after its racers have joined.
unsafe impl Sync for Live {}

struct Driver<'a> {
    shared: &'a Shared,
    rng: Rng,
    slots: Vec<Option<Live>>,
    destroying: Vec<Arc<Track>>,
    /// Set on a racer thread, which must not start another race.
    racer: bool,
}

impl Driver<'_> {
    fn run(mut self) {
        while !self.shared.stop.load(Ordering::Acquire) {
            if self.shared.drain.load(Ordering::Acquire) {
                self.drain_all();
                self.shared.drained.fetch_add(1, Ordering::AcqRel);
                while self.shared.drain.load(Ordering::Acquire)
                    && !self.shared.stop.load(Ordering::Acquire)
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                continue;
            }
            let slot = self.rng.below(self.slots.len() as u64) as usize;
            match self.slots[slot].take() {
                None => self.slots[slot] = self.create(),
                Some(live) if live.ops_left == 0 => self.destroy(live),
                Some(mut live) => {
                    live.ops_left -= 1;
                    self.act(&live);
                    self.slots[slot] = Some(live);
                }
            }
            self.destroying.retain(|track| !track.is_destroyed());
            std::thread::sleep(self.rng.millis(1, 5));
        }
        self.drain_all();
    }

    fn drain_all(&mut self) {
        for slot in 0..self.slots.len() {
            if let Some(live) = self.slots[slot].take() {
                self.destroy(live);
            }
        }
        let deadline = Instant::now() + 2 * DESTROY_DEADLINE;
        while !self.destroying.is_empty() {
            self.destroying.retain(|track| !track.is_destroyed());
            if Instant::now() > deadline {
                violation(format!(
                    "{} workers never completed destroy",
                    self.destroying.len()
                ));
                self.destroying.clear();
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn create(&mut self) -> Option<Live> {
        let shared = self.shared;
        let number = shared.next_worker.fetch_add(1, Ordering::Relaxed);
        let vm_id = wide(format!(
            "{:08X}-5354-4000-8000-{number:012X}",
            shared.run_id
        ));
        let track = Arc::new(Track {
            number,
            inner: Mutex::new(TrackInner::default()),
        });
        shared.tracks.lock().push(track.clone());
        let restore = if self.rng.chance(1, 10) {
            let snapshots = SNAPSHOTS.lock();
            (!snapshots.is_empty())
                .then(|| wide(&snapshots[self.rng.below(snapshots.len() as u64) as usize]))
        } else {
            None
        };
        if restore.is_some() {
            STATS.restores.fetch_add(1, Ordering::Relaxed);
        }
        let params = OpenVmmHyperVCreateParams {
            struct_size: size_of::<OpenVmmHyperVCreateParams>() as u32,
            vm_id: vm_id.as_ptr(),
            openvmm_path: shared.openvmm_path.as_ptr(),
            firmware_path: shared.firmware_path.as_ptr(),
            log_directory: shared.log_dir.as_ptr(),
            vm_config_json: HCS_JSON.as_ptr(),
            vm_config_json_bytes: HCS_JSON.len() as u32,
            com1_pipe_mode: 0,
            reserved: [0; 3],
            worker_process_token: std::ptr::null_mut(),
            on_event: Some(on_event),
            on_event_context: track.context(),
            restore_directory: restore
                .as_ref()
                .map_or(std::ptr::null(), |dir| dir.as_ptr()),
        };
        let mut handle = std::ptr::null_mut();
        let hr = {
            let context = CONTEXT.read();
            // SAFETY: The shared lock keeps the context open, `params` and
            // its strings are valid for the call, and `track` outlives every
            // callback.
            unsafe { (api().create_worker)(context.0, &params, &mut handle) }
        };
        STATS.workers_created.fetch_add(1, Ordering::Relaxed);
        if hr != S_OK || handle.is_null() {
            STATS.create_failures.fetch_add(1, Ordering::Relaxed);
            violation(format!(
                "worker {number}: create_worker returned {}",
                hr_name(hr)
            ));
            let mut inner = track.inner.lock();
            inner.destroy_started = Some(Instant::now());
            inner.destroy_done = true;
            return None;
        }
        let live = Live {
            handle,
            track,
            ops_left: self.rng.below(MAX_OPS_PER_WORKER),
        };
        if !self.rng.chance(1, 10) {
            self.submit(&live, "initialize", |w, cb, cx, id| {
                // SAFETY: `w` is live and `id` is writable.
                unsafe { (api().worker.initialize)(w, cb, cx, id) }
            });
            if !self.rng.chance(1, 5) {
                self.submit(&live, "start", |w, cb, cx, id| {
                    // SAFETY: `w` is live and `id` is writable.
                    unsafe { (api().worker.start)(w, cb, cx, id) }
                });
            }
        }
        Some(live)
    }

    fn destroy(&mut self, live: Live) {
        live.track.inner.lock().destroy_started = Some(Instant::now());
        // SAFETY: `live.handle` is live and no other thread uses it.
        let hr = unsafe {
            (api().worker.destroy)(live.handle, Some(on_destroyed), live.track.context())
        };
        if hr != S_OK {
            violation(format!(
                "worker {}: worker.destroy returned {}",
                live.track.number,
                hr_name(hr)
            ));
            live.track.inner.lock().destroy_done = true;
            return;
        }
        self.destroying.push(live.track);
    }

    fn submit(
        &mut self,
        live: &Live,
        name: &'static str,
        call: impl FnOnce(
            *mut OpenVmmHyperVWorker,
            Option<OpenVmmHyperVOnCompleteFn>,
            *mut c_void,
            *mut u64,
        ) -> HRESULT,
    ) {
        self.submit_to(live, name, None, call);
    }

    /// Like [`Self::submit`]; `save_dir` is the destination of a `save`.
    fn submit_to(
        &mut self,
        live: &Live,
        name: &'static str,
        save_dir: Option<PathBuf>,
        call: impl FnOnce(
            *mut OpenVmmHyperVWorker,
            Option<OpenVmmHyperVOnCompleteFn>,
            *mut c_void,
            *mut u64,
        ) -> HRESULT,
    ) {
        STATS.ops_submitted.fetch_add(1, Ordering::Relaxed);
        let mut op_id = 0;
        let hr = call(
            live.handle,
            Some(on_complete),
            live.track.context(),
            &mut op_id,
        );
        if hr == S_OK {
            if let Some(dir) = save_dir {
                live.track.inner.lock().saves.insert(op_id, dir);
            }
            live.track.register(op_id, name);
        } else {
            STATS.ops_rejected.fetch_add(1, Ordering::Relaxed);
            violation(format!(
                "worker {}: {name} was rejected with {}",
                live.track.number,
                hr_name(hr)
            ));
        }
    }

    fn act(&mut self, live: &Live) {
        let busy = live.track.inner.lock().pending.len() >= MAX_PENDING_OPS;
        let roll = if busy {
            self.rng.below(30)
        } else {
            self.rng.below(170)
        };
        match roll {
            0..4 => self.cancel(live),
            4..24 => self.query(live),
            24..27 => self.duplicate_handles(live),
            27 => self.probe_sync_rejections(live),
            28..30 => {
                let (hr, _) = close_context(&mut CONTEXT.write());
                if hr != HR_BUSY {
                    violation(format!(
                        "close_context with live workers returned {}",
                        hr_name(hr)
                    ));
                }
            }
            30..33 => self.submit(live, "initialize", |w, cb, cx, id| {
                // SAFETY: `w` is live and `id` is writable.
                unsafe { (api().worker.initialize)(w, cb, cx, id) }
            }),
            33..50 => self.submit(live, "start", |w, cb, cx, id| {
                // SAFETY: `w` is live and `id` is writable.
                unsafe { (api().worker.start)(w, cb, cx, id) }
            }),
            50..60 => self.submit(live, "pause", |w, cb, cx, id| {
                // SAFETY: `w` is live and `id` is writable.
                unsafe { (api().worker.pause)(w, cb, cx, id) }
            }),
            60..70 => self.submit(live, "resume", |w, cb, cx, id| {
                // SAFETY: `w` is live and `id` is writable.
                unsafe { (api().worker.resume)(w, cb, cx, id) }
            }),
            70..76 => self.submit(live, "shutdown", |w, cb, cx, id| {
                // SAFETY: `w` is live and `id` is writable.
                unsafe { (api().worker.shutdown)(w, 0, cb, cx, id) }
            }),
            76..81 => self.submit(live, "shutdown_force", |w, cb, cx, id| {
                // SAFETY: `w` is live and `id` is writable.
                unsafe { (api().worker.shutdown)(w, 1, cb, cx, id) }
            }),
            81..88 => {
                let op = match self.rng.below(3) {
                    0 => OpenVmmHyperVGuestPowerOp::PowerOff,
                    1 => OpenVmmHyperVGuestPowerOp::Reboot,
                    _ => OpenVmmHyperVGuestPowerOp::Hibernate,
                } as u32;
                let force = self.rng.below(2) as u8;
                self.submit(live, "guest_shutdown", |w, cb, cx, id| {
                    // SAFETY: `w` is live and `id` is writable.
                    unsafe { (api().worker.guest_shutdown)(w, op, force, cb, cx, id) }
                });
            }
            88..100 => self.submit(live, "power_off", |w, cb, cx, id| {
                // SAFETY: `w` is live and `id` is writable.
                unsafe { (api().worker.power_off)(w, cb, cx, id) }
            }),
            100..104 => self.submit(live, "reset", |w, cb, cx, id| {
                // SAFETY: `w` is live and `id` is writable.
                unsafe { (api().worker.reset)(w, cb, cx, id) }
            }),
            104..107 => self.save(live),
            107..113 => read_ic(live),
            113..128 => self.kvp(live),
            128..131 if !self.racer => self.race(live),
            // Idle, so that queued operations can finish.
            _ => {}
        }
    }

    /// Runs random actions on `live` from several threads at once.
    fn race(&mut self, live: &Live) {
        STATS.races.fetch_add(1, Ordering::Relaxed);
        let racers = 2 + self.rng.below(3) as usize;
        let start = std::sync::Barrier::new(racers);
        let shared = self.shared;
        std::thread::scope(|scope| {
            for _ in 0..racers {
                let mut racer = Driver {
                    shared,
                    rng: Rng::new(self.rng.next_u64()),
                    slots: Vec::new(),
                    destroying: Vec::new(),
                    racer: true,
                };
                let start = &start;
                std::thread::Builder::new()
                    .name("stress-racer".into())
                    .spawn_scoped(scope, move || {
                        start.wait();
                        for _ in 0..1 + racer.rng.below(4) {
                            racer.act(live);
                        }
                    })
                    .expect("spawn racer thread");
            }
        });
    }

    fn save(&mut self, live: &Live) {
        let dir = self.shared.snapshot_dir.join(format!(
            "w{}-{:016x}",
            live.track.number,
            self.rng.next_u64()
        ));
        let path = wide(&dir);
        self.submit_to(live, "save", Some(dir), |w, cb, cx, id| {
            // SAFETY: `w` is live, `path` is NUL-terminated, and `id` is
            // writable.
            unsafe { (api().worker.save)(w, path.as_ptr(), cb, cx, id) }
        });
    }

    fn kvp(&mut self, live: &Live) {
        let w = live.handle;
        let cx = live.track.context();
        let pool = self.rng.below(KVP_POOLS) as u32;
        let key = wide(format!("k{}", self.rng.below(KVP_KEYS)));
        let adapter = wide(ADAPTERS[self.rng.below(ADAPTERS.len() as u64) as usize]);
        match self.rng.below(5) {
            0 => {
                let index = self.rng.below(KVP_KEYS + 1) as u32;
                // SAFETY: `w` is live and `cx` outlives the callback.
                kvp_call(live, "kvp_enumerate", || unsafe {
                    (api().worker.kvp_enumerate)(w, pool, index, Some(on_kvp_item), cx)
                });
            }
            1 => {
                let value = wide(format!("v{}", self.rng.next_u64()));
                // SAFETY: As above; the strings are NUL-terminated.
                kvp_call(live, "kvp_set", || unsafe {
                    (api().worker.kvp_set)(
                        w,
                        pool,
                        key.as_ptr(),
                        value.as_ptr(),
                        Some(on_kvp_set),
                        cx,
                    )
                });
            }
            2 => {
                // SAFETY: As above.
                kvp_call(live, "kvp_delete", || unsafe {
                    (api().worker.kvp_delete)(w, pool, key.as_ptr(), Some(on_kvp_delete), cx)
                });
            }
            3 => {
                // SAFETY: As above.
                kvp_call(live, "kvp_get_ip_info", || unsafe {
                    (api().worker.kvp_get_ip_info)(w, adapter.as_ptr(), Some(on_kvp_ip_info), cx)
                });
            }
            _ => {
                let info = ip_info(self.rng.below(250) as u8 + 2);
                // SAFETY: As above; `info` is valid for the call.
                kvp_call(live, "kvp_set_ip_info", || unsafe {
                    (api().worker.kvp_set_ip_info)(
                        w,
                        adapter.as_ptr(),
                        &*info,
                        Some(on_kvp_set_ip_info),
                        cx,
                    )
                });
            }
        }
    }

    fn cancel(&mut self, live: &Live) {
        let pending = live.track.pending_ids();
        let target = if pending.is_empty() {
            None
        } else {
            Some(pending[self.rng.below(pending.len() as u64) as usize])
        };
        let op_id = match target {
            // Cancelling initialize ends the worker's useful life, so do it
            // rarely.
            Some((_, "initialize")) if !self.rng.chance(1, 5) => return,
            Some((id, _)) if !self.rng.chance(1, 10) => id,
            // An unknown or completed operation; cancel has no effect.
            _ => self.rng.below(1000),
        };
        STATS.cancels.fetch_add(1, Ordering::Relaxed);
        // SAFETY: `live.handle` is live.
        let hr = unsafe { (api().worker.cancel)(live.handle, op_id) };
        if hr != S_OK {
            violation(format!(
                "worker {}: cancel returned {}",
                live.track.number,
                hr_name(hr)
            ));
        }
    }

    fn query(&mut self, live: &Live) {
        STATS.queries.fetch_add(1, Ordering::Relaxed);
        live.track.inner.lock().queries += 1;
        // SAFETY: `live.handle` is live and the context outlives the callback.
        let hr = unsafe {
            (api().worker.query_state)(live.handle, Some(on_state), live.track.context())
        };
        if hr != S_OK {
            live.track.inner.lock().queries -= 1;
            violation(format!(
                "worker {}: query_state returned {}",
                live.track.number,
                hr_name(hr)
            ));
        }
    }

    fn duplicate_handles(&mut self, live: &Live) {
        let mut handle: HANDLE = std::ptr::null_mut();
        let hr = match self.rng.below(3) {
            // SAFETY: `live.handle` is live and `handle` is writable.
            0 => unsafe { (api().worker.duplicate_process_handle)(live.handle, &mut handle) },
            // SAFETY: `live.handle` is live and `handle` is writable.
            1 => unsafe { (api().worker.duplicate_job_handle)(live.handle, &mut handle) },
            _ => {
                let mut pid = 0;
                // SAFETY: `live.handle` is live and `pid` is writable.
                let hr = unsafe { (api().worker.get_process_id)(live.handle, &mut pid) };
                if hr == S_OK && pid == 0 {
                    violation(format!("worker {}: process id 0", live.track.number));
                }
                hr
            }
        };
        if hr == S_OK && !handle.is_null() {
            // SAFETY: The caller owns the duplicated handle.
            unsafe { CloseHandle(handle) };
        }
    }

    /// Calls that must fail synchronously without invoking a callback.
    fn probe_sync_rejections(&mut self, live: &Live) {
        let mut op_id = 0;
        let context = live.track.context();
        let checks = [
            ("start without callback", E_POINTER, {
                // SAFETY: `live.handle` is live and `op_id` is writable.
                unsafe { (api().worker.start)(live.handle, None, context, &mut op_id) }
            }),
            ("guest_shutdown with operation 0", E_INVALIDARG, {
                // SAFETY: `live.handle` is live and `op_id` is writable.
                unsafe {
                    (api().worker.guest_shutdown)(
                        live.handle,
                        0,
                        0,
                        Some(on_complete),
                        context,
                        &mut op_id,
                    )
                }
            }),
            ("pause without operation id", E_POINTER, {
                // SAFETY: `live.handle` is live; the null operation ID is the
                // case under test.
                unsafe {
                    (api().worker.pause)(
                        live.handle,
                        Some(on_complete),
                        context,
                        std::ptr::null_mut(),
                    )
                }
            }),
            ("save without destination", E_POINTER, {
                // SAFETY: `live.handle` is live; the null destination is the
                // case under test.
                unsafe {
                    (api().worker.save)(
                        live.handle,
                        std::ptr::null(),
                        Some(on_complete),
                        context,
                        &mut op_id,
                    )
                }
            }),
            ("kvp_set without key", E_POINTER, {
                let value = wide("v");
                // SAFETY: `live.handle` is live; the null key is the case
                // under test. A callback would be flagged as unexpected.
                unsafe {
                    (api().worker.kvp_set)(
                        live.handle,
                        0,
                        std::ptr::null(),
                        value.as_ptr(),
                        Some(on_kvp_set),
                        context,
                    )
                }
            }),
            ("kvp_enumerate with pool 4", E_INVALIDARG, {
                // SAFETY: `live.handle` is live; the pool is the case under
                // test.
                unsafe {
                    (api().worker.kvp_enumerate)(live.handle, 4, 0, Some(on_kvp_item), context)
                }
            }),
            ("kvp_get_ip_info without callback", E_POINTER, {
                let mac = wide(ADAPTERS[0]);
                // SAFETY: `live.handle` is live and `mac` is NUL-terminated.
                unsafe { (api().worker.kvp_get_ip_info)(live.handle, mac.as_ptr(), None, context) }
            }),
            ("kvp_set_ip_info with bad struct_size", E_INVALIDARG, {
                let mac = wide(ADAPTERS[0]);
                let mut info = ip_info(2);
                info.struct_size -= 2;
                // SAFETY: `live.handle` is live and `info` is valid; its size
                // is the case under test.
                unsafe {
                    (api().worker.kvp_set_ip_info)(
                        live.handle,
                        mac.as_ptr(),
                        &*info,
                        Some(on_kvp_set_ip_info),
                        context,
                    )
                }
            }),
            ("get_heartbeat_status without status", E_POINTER, {
                let mut app = 0u32;
                // SAFETY: `live.handle` is live; the null status is the case
                // under test.
                unsafe {
                    (api().worker.get_heartbeat_status)(
                        live.handle,
                        std::ptr::null_mut(),
                        (&raw mut app).cast(),
                    )
                }
            }),
            ("get_kvp_status without output", E_POINTER, {
                // SAFETY: `live.handle` is live; the null output is the case
                // under test.
                unsafe { (api().worker.get_kvp_status)(live.handle, std::ptr::null_mut()) }
            }),
        ];
        for (name, expected, hr) in checks {
            if hr != expected {
                violation(format!(
                    "worker {}: {name} returned {}, expected {}",
                    live.track.number,
                    hr_name(hr),
                    hr_name(expected)
                ));
            }
        }
    }
}

fn load_api() {
    let mut table = MaybeUninit::<OpenVmmHyperVApiV1>::uninit();
    // SAFETY: Writes the one field the adapter reads before filling the table.
    unsafe {
        std::ptr::addr_of_mut!((*table.as_mut_ptr()).struct_size)
            .write(size_of::<OpenVmmHyperVApiV1>() as u32);
    }
    // SAFETY: `table` is valid for the call.
    let hr = unsafe { OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION_1, table.as_mut_ptr()) };
    assert_eq!(hr, S_OK, "OpenVmmHyperVGetApi");
    // SAFETY: The adapter filled the table.
    let table = unsafe { table.assume_init() };
    assert!(API.set(Api(table)).is_ok(), "API loaded twice");
}

/// Creates the context for the next workers. If the last context could not
/// be closed, which is a reported violation, keeps using it.
fn open_context() {
    let mut context = CONTEXT.write();
    if !context.0.is_null() {
        return;
    }
    let host = OpenVmmHyperVHostParams {
        struct_size: size_of::<OpenVmmHyperVHostParams>() as u32,
        trace_provider_id: PROVIDER_ID,
        reserved: 0,
        trace_provider_name: PROVIDER_NAME.as_ptr(),
        trace_keyword: 0,
    };
    // SAFETY: `host` and the output pointer are valid for the call.
    let hr = unsafe { (api().create_context)(&host, &mut context.0) };
    assert_eq!(hr, S_OK, "create_context");
}

/// Calls `close_context` under the exclusive lock. Clears the pointer when the
/// context is freed, so a call that wrongly succeeds cannot lead to a use
/// after free. Returns the wait handle of a pending close, and reports a
/// violation if a handle comes with any other result.
fn close_context(context: &mut Context) -> (HRESULT, Option<OwnedHandle>) {
    let mut wait: HANDLE = std::ptr::null_mut();
    // SAFETY: The pointer is null or open, the exclusive lock keeps every
    // other call from using it, and `wait` is writable.
    let hr = unsafe { (api().close_context)(context.0, &mut wait) };
    if hr == S_OK {
        context.0 = std::ptr::null_mut();
    }
    // SAFETY: A non-null handle is new and owned by the caller.
    let wait = (!wait.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(wait) });
    if wait.is_some() != (hr == E_PENDING) {
        violation(format!(
            "close_context returned {} with wait handle {}",
            hr_name(hr),
            wait.is_some()
        ));
    }
    (hr, wait)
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

fn handle_count() -> u32 {
    let mut count = 0;
    // SAFETY: Queries the current process into a writable `u32`.
    let ok = unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) };
    assert_ne!(ok, 0, "GetProcessHandleCount");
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

fn private_bytes() -> usize {
    // SAFETY: `PROCESS_MEMORY_COUNTERS_EX` is plain data; all-zero is valid.
    let mut counters: PROCESS_MEMORY_COUNTERS_EX = unsafe { std::mem::zeroed() };
    let size = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
    // SAFETY: Queries the current process into `counters`, which is `size`
    // bytes and begins with a `PROCESS_MEMORY_COUNTERS`.
    let ok = unsafe {
        K32GetProcessMemoryInfo(
            GetCurrentProcess(),
            (&raw mut counters).cast::<PROCESS_MEMORY_COUNTERS>(),
            size,
        )
    };
    assert_ne!(ok, 0, "K32GetProcessMemoryInfo");
    counters.PrivateUsage
}

/// Resources of the test process when no worker exists.
#[derive(Clone, Copy)]
struct Usage {
    handles: u32,
    threads: u32,
    private_bytes: usize,
}

impl Usage {
    fn now() -> Self {
        Self {
            handles: handle_count(),
            threads: thread_count(),
            private_bytes: private_bytes(),
        }
    }

    fn check_growth(&self, label: &str, base: &Self) {
        if self.handles > base.handles + HANDLE_LEAK_SLACK {
            violation(format!(
                "{label}: handle count grew from {} to {}",
                base.handles, self.handles
            ));
        }
        if self.threads > base.threads + THREAD_LEAK_SLACK {
            violation(format!(
                "{label}: thread count grew from {} to {}",
                base.threads, self.threads
            ));
        }
        if self.private_bytes > base.private_bytes + MEMORY_LEAK_SLACK {
            violation(format!(
                "{label}: private memory grew from {} MiB to {} MiB",
                base.private_bytes >> 20,
                self.private_bytes >> 20
            ));
        }
    }
}

/// Runs once every worker is destroyed: `close_context` must succeed, every
/// `mock_openvmm` must exit, handles, threads, and memory must not grow, and
/// no save may leave a staging directory behind. Returns whether
/// `close_context` succeeded.
fn check_drained(label: &str, baseline: &mut Option<Usage>, snapshot_dir: &Path) -> bool {
    STATS.barriers.fetch_add(1, Ordering::Relaxed);
    for entry in std::fs::read_dir(snapshot_dir).expect("read snapshot directory") {
        let name = entry.expect("read snapshot entry").file_name();
        if name.to_string_lossy().starts_with(STAGING_PREFIX) {
            violation(format!(
                "{label}: save left staging directory {}",
                name.to_string_lossy()
            ));
        }
    }
    let deadline = Instant::now() + CLOSE_DEADLINE;
    let mut context = CONTEXT.write();
    let closed = loop {
        let (hr, wait) = close_context(&mut context);
        if hr == S_OK {
            break true;
        }
        // Every worker is destroyed, so only an exiting runtime thread can
        // keep the context open.
        let Some(wait) = wait.filter(|_| hr == E_PENDING) else {
            violation(format!("{label}: close_context returned {}", hr_name(hr)));
            break false;
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        // SAFETY: `wait` is a valid handle.
        let status = unsafe {
            WaitForSingleObject(
                wait.as_raw_handle(),
                remaining.as_millis().try_into().unwrap_or(u32::MAX),
            )
        };
        if status != WAIT_OBJECT_0 {
            violation(format!("{label}: runtime thread did not exit"));
            break false;
        }
    };
    drop(context);
    let deadline = Instant::now() + PROCESS_EXIT_DEADLINE;
    let mut processes = mock_process_count();
    while processes != 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
        processes = mock_process_count();
    }
    if processes != 0 {
        violation(format!(
            "{label}: {processes} mock_openvmm processes still running"
        ));
    }
    let usage = Usage::now();
    match baseline {
        None => *baseline = Some(usage),
        Some(base) => usage.check_growth(label, base),
    }
    println!(
        "{label}: closed={closed}, handles={}, threads={}, private={} MiB",
        usage.handles,
        usage.threads,
        usage.private_bytes >> 20
    );
    closed
}

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// Adds `value` to a running average and peak.
fn sample(samples: &AtomicU64, sum: &AtomicU64, peak: &AtomicU64, value: u64) {
    samples.fetch_add(1, Ordering::Relaxed);
    sum.fetch_add(value, Ordering::Relaxed);
    peak.fetch_max(value, Ordering::Relaxed);
}

#[test]
#[ignore = "spawns many processes; run explicitly with --ignored"]
fn adapter_stress() {
    let duration = Duration::from_secs(env_or(SECS_ENV, DEFAULT_SECS));
    let workers = env_or(WORKERS_ENV, DEFAULT_WORKERS).max(1);
    let seed = env_or(SEED_ENV, u64::from(std::process::id()));
    let threads = workers.min(MAX_DRIVER_THREADS);
    let barrier_interval = (duration / 4).clamp(MIN_BARRIER_INTERVAL, MAX_BARRIER_INTERVAL);
    println!(
        "stress: {duration:?}, {workers} workers on {threads} threads, seed {seed}, \
         barrier every {barrier_interval:?}"
    );

    // SAFETY: Set before any thread of this test starts. Child processes
    // inherit the environment.
    unsafe { std::env::set_var(FAULTS_ENV, seed.to_string()) };
    if !cfg!(debug_assertions) {
        panic!(
            "run without --release: only builds with debug assertions accept the \
             unsigned mock_openvmm"
        );
    }
    // SAFETY: As above. Lets the adapter launch the unsigned `mock_openvmm`.
    unsafe { std::env::set_var(ALLOW_UNSIGNED_WORKER_ENV, "1") };
    load_api();
    open_context();

    let log_dir = tempfile::Builder::new()
        .prefix("ovs")
        .tempdir()
        .expect("create log directory");
    let mut rng = Rng::new(seed);
    let snapshot_dir = log_dir.path().join("snapshots");
    std::fs::create_dir(&snapshot_dir).expect("create snapshot directory");
    let shared = Shared {
        log_dir: wide(log_dir.path()),
        snapshot_dir: snapshot_dir.clone(),
        openvmm_path: wide(Path::new(env!("CARGO_BIN_EXE_mock_openvmm"))),
        firmware_path: wide(FIRMWARE_PATH),
        run_id: rng.next_u64() as u32,
        next_worker: AtomicU64::new(0),
        stop: AtomicBool::new(false),
        drain: AtomicBool::new(false),
        drained: AtomicUsize::new(0),
        tracks: Mutex::new(Vec::new()),
    };

    let mut baseline = None;
    std::thread::scope(|scope| {
        for thread in 0..threads {
            let slots = workers / threads + usize::from(thread < workers % threads);
            let driver = Driver {
                shared: &shared,
                rng: Rng::new(rng.next_u64()),
                slots: (0..slots).map(|_| None).collect(),
                destroying: Vec::new(),
                racer: false,
            };
            std::thread::Builder::new()
                .name(format!("stress-driver-{thread}"))
                .spawn_scoped(scope, move || driver.run())
                .expect("spawn driver thread");
        }

        let start = Instant::now();
        let mut next_barrier = start + barrier_interval;
        let mut next_progress = start + PROGRESS_INTERVAL;
        let mut watchdog = Watchdog::new();
        let mut next_mock_sample = start;
        let mut mocks = 0;
        while start.elapsed() < duration {
            std::thread::sleep(Duration::from_millis(500));
            let now = Instant::now();
            let tracks = shared.tracks.lock().clone();
            let mut live = 0;
            for track in &tracks {
                track.check_stalls(now);
                live += u64::from(!track.is_destroyed());
            }
            sample(&STATS.live_samples, &STATS.live_sum, &STATS.live_peak, live);
            if now >= next_mock_sample {
                next_mock_sample = now + MOCK_SAMPLE_INTERVAL;
                mocks = mock_process_count() as u64;
                sample(
                    &STATS.mock_samples,
                    &STATS.mock_sum,
                    &STATS.mock_peak,
                    mocks,
                );
            }
            watchdog.check(now);
            if now >= next_progress {
                next_progress = now + PROGRESS_INTERVAL;
                println!(
                    "{:>4}s: {} workers, {} ops, {} races, {live} live, {mocks} mocks, \
                     {} violations",
                    start.elapsed().as_secs(),
                    STATS.workers_created.load(Ordering::Relaxed),
                    STATS.ops_submitted.load(Ordering::Relaxed),
                    STATS.races.load(Ordering::Relaxed),
                    VIOLATION_COUNT.load(Ordering::Relaxed)
                );
            }
            if now >= next_barrier && duration.saturating_sub(start.elapsed()) > barrier_interval {
                shared.drain.store(true, Ordering::Release);
                while shared.drained.load(Ordering::Acquire) < threads {
                    std::thread::sleep(Duration::from_millis(10));
                    let now = Instant::now();
                    for track in &tracks {
                        track.check_stalls(now);
                    }
                    watchdog.check(now);
                }
                drop(tracks);
                let closed = check_drained(
                    &format!("barrier at {}s", start.elapsed().as_secs()),
                    &mut baseline,
                    &snapshot_dir,
                );
                if closed {
                    // No callback can arrive for a destroyed worker after
                    // `close_context` succeeds, so its track can be freed.
                    shared.tracks.lock().retain(|track| !track.is_destroyed());
                }
                watchdog = Watchdog::new();
                open_context();
                shared.drained.store(0, Ordering::Release);
                shared.drain.store(false, Ordering::Release);
                next_barrier = Instant::now() + barrier_interval;
            }
        }
        shared.stop.store(true, Ordering::Release);
    });
    check_drained("final", &mut baseline, &snapshot_dir);

    STATS.print();
    let violations = VIOLATIONS.lock();
    let total = VIOLATION_COUNT.load(Ordering::Relaxed);
    if total != 0 {
        let kept = log_dir.keep();
        println!("worker logs kept in {}", kept.display());
    }
    assert!(
        violations.is_empty(),
        "{total} contract violations; first: {:#?}",
        &violations[..violations.len().min(20)]
    );
}
