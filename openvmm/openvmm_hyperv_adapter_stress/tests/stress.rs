// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Stress test for the Hyper-V adapter C ABI.
//!
//! Drives many workers backed by `mock_openvmm` with random operations,
//! cancellations, and destroys, plus periodic barriers that drain every
//! worker and close the context. Now and then several threads act on one
//! worker at once. `mock_openvmm` injects delays, RPC errors, hangs, guest
//! halts, and crashes. The test checks the ABI contract:
//!
//! - An accepted call invokes its callback exactly once. A rejected call
//!   invokes none.
//! - The `worker.destroy` completion is the last callback of a worker.
//! - Sequence numbers are unique per worker, and successful operations
//!   complete in submission order.
//! - Operations and destroys finish within their deadlines.
//! - `close_context` fails while a worker is live or on a callback thread.
//!   Once every worker is destroyed, it succeeds after the host waits on each
//!   handle that a pending close returns. No worker process or host handle
//!   leaks.
//!
//! Run with `cargo test -p openvmm_hyperv_adapter_stress -- --ignored
//! --nocapture`. `OPENVMM_HYPERV_STRESS_SECS` (default 10) sets the duration,
//! `OPENVMM_HYPERV_STRESS_WORKERS` (default 64) the number of concurrent
//! workers, and `OPENVMM_HYPERV_STRESS_SEED` the random seed.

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
use openvmm_hyperv_adapter::abi::OpenVmmHyperVHostParams;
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
/// Destroy tears down (5 s), quits (2 s), and waits for exit (5 s).
const DESTROY_DEADLINE: Duration = Duration::from_secs(30);
const CLOSE_DEADLINE: Duration = Duration::from_secs(30);
const PROCESS_EXIT_DEADLINE: Duration = Duration::from_secs(10);
const MAX_PENDING_OPS: usize = 8;
const MAX_OPS_PER_WORKER: u64 = 80;
const HANDLE_LEAK_SLACK: u32 = 64;
const PROGRESS_INTERVAL: Duration = Duration::from_secs(30);
const MOCK_SAMPLE_INTERVAL: Duration = Duration::from_secs(5);
const WRONG_THREAD_PROBE_INTERVAL: u64 = 509;
const MAX_RECORDED_VIOLATIONS: usize = 1000;
const PROVIDER_ID: Guid = guid::guid!("6c0ba1f4-4c37-4f0d-9a4e-2f4bd1b6f0a7");
const PROVIDER_NAME: &std::ffi::CStr = c"OpenVmmHyperVAdapterStress";
const MOCK_EXE_NAME: &str = "mock_openvmm.exe";
const FIRMWARE_PATH: &str = r"C:\openvmm-stress\MSVM.fd";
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
/// Set when a wrong-thread probe is due, until a callback can take the
/// context lock without blocking.
static PROBE_PENDING: AtomicBool = AtomicBool::new(false);
static STATS: Stats = Stats::new();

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
    injected_crashes: AtomicU64,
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
            injected_crashes: AtomicU64::new(0),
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
        println!("injected crashes:       {}", load(&self.injected_crashes));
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
    // until the test ends.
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
    probe_wrong_thread();
}

/// # Safety
///
/// `context` must be a `Track` from [`Track::context`].
unsafe extern "system" fn on_destroyed(context: *mut c_void, op_id: u64, hr: HRESULT, seq: u64) {
    track_ref(context).destroyed(op_id, hr, seq);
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

fn wide(value: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain(Some(0)).collect()
}

struct Shared {
    log_dir: Vec<u16>,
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
        STATS.ops_submitted.fetch_add(1, Ordering::Relaxed);
        let mut op_id = 0;
        let hr = call(
            live.handle,
            Some(on_complete),
            live.track.context(),
            &mut op_id,
        );
        if hr == S_OK {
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
            self.rng.below(140)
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
            100..103 if !self.racer => self.race(live),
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

/// Runs once every worker is destroyed: `close_context` must succeed, every
/// `mock_openvmm` must exit, and the handle count must not grow.
fn check_drained(label: &str, baseline: &mut Option<u32>) {
    STATS.barriers.fetch_add(1, Ordering::Relaxed);
    let deadline = Instant::now() + CLOSE_DEADLINE;
    let mut context = CONTEXT.write();
    loop {
        let (hr, wait) = close_context(&mut context);
        if hr == S_OK {
            break;
        }
        // Every worker is destroyed, so only an exiting runtime thread can
        // keep the context open.
        let Some(wait) = wait.filter(|_| hr == E_PENDING) else {
            violation(format!("{label}: close_context returned {}", hr_name(hr)));
            break;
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
            break;
        }
    }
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
    let handles = handle_count();
    match *baseline {
        None => *baseline = Some(handles),
        Some(base) if handles > base + HANDLE_LEAK_SLACK => {
            violation(format!(
                "{label}: handle count grew from {base} to {handles}"
            ));
        }
        Some(_) => {}
    }
    println!("{label}: closed the context, handles={handles}");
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
    unsafe { std::env::set_var(FAULTS_ENV, "1") };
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
    let shared = Shared {
        log_dir: wide(log_dir.path()),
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
                }
                check_drained(
                    &format!("barrier at {}s", start.elapsed().as_secs()),
                    &mut baseline,
                );
                open_context();
                shared.drained.store(0, Ordering::Release);
                shared.drain.store(false, Ordering::Release);
                next_barrier = Instant::now() + barrier_interval;
            }
        }
        shared.stop.store(true, Ordering::Release);
    });
    check_drained("final", &mut baseline);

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
