// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Per-VM IOCP threads, DLL quiescence and bounded COM2 capture.

use crate::trace::VmTrace;
use crate::win32;
use futures::AsyncReadExt as _;
use futures::FutureExt as _;
use pal_async::DefaultDriver;
use pal_async::DefaultPool;
use pal_async::pipe::PolledPipe;
use pal_async::task::Spawn as _;
use pal_async::task::Task;
use pal_async::timer::PolledTimer;
use parking_lot::Mutex;
use std::any::Any;
use std::cell::Cell;
use std::fs::OpenOptions;
use std::future::Future;
use std::io;
use std::io::Write as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::panic::AssertUnwindSafe;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;
use thiserror::Error;

const COM2_PIPE_CONNECT_ATTEMPTS: usize = 50;
const COM2_PIPE_RETRY_DELAY: Duration = Duration::from_millis(100);
/// Maximum bytes written to a per-VM COM2 capture log before discarding output.
pub(crate) const MAX_COM2_LOG_BYTES: u64 = 4 * 1024 * 1024;

thread_local! {
    /// A callback cannot quiesce the DLL from its own pool.
    static ON_RUNTIME_THREAD: Cell<bool> = const { Cell::new(false) };
}

// Count threads until join returns, not just until the pool stops. The DLL
// must stay loaded through thread exit even if two callers race to quiesce.
static UNJOINED: AtomicUsize = AtomicUsize::new(0);
// Take the handle under the lock and join after releasing it. The thread
// being joined may itself be waiting for this lock.
static RETIRED: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);

/// Each VM has its own pool. The driver and its outstanding tasks keep the
/// scheduler alive until the last callback returns.
pub(crate) fn start_vm_driver(trace: Arc<VmTrace>) -> io::Result<DefaultDriver> {
    let pool = DefaultPool::new();
    let driver = pool.driver();
    let (tx, rx) = mpsc::channel();
    let builder = std::thread::Builder::new().name(format!("openvmm-hyperv-{}", trace.vm_id));
    UNJOINED.fetch_add(1, Ordering::Relaxed);
    let thread = builder
        .spawn(move || {
            let _retire = RetireOnExit(rx);
            ON_RUNTIME_THREAD.set(true);
            // A task started without `spawn_contained` can still panic, which
            // ends the pool. Report it while this VM's trace is at hand.
            if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| pool.run())) {
                trace.error(format_args!(
                    "IOCP thread panicked: {}",
                    panic_payload_to_string(payload)
                ));
            }
        })
        .inspect_err(|_| {
            UNJOINED.fetch_sub(1, Ordering::Release);
        })?;
    tx.send(thread).expect("pool retains its join receiver");
    Ok(driver)
}

// A thread cannot join itself. Once its pool has stopped, leave its handle
// for the next exiting thread or quiesce. This bounds retained handles even
// when another VM keeps the DLL loaded indefinitely.
struct RetireOnExit(mpsc::Receiver<JoinHandle<()>>);

impl Drop for RetireOnExit {
    fn drop(&mut self) {
        let thread = self.0.recv().expect("creator sends the join handle");
        let previous = RETIRED.lock().replace(thread);
        join_retired(previous);
    }
}

fn join_retired(thread: Option<JoinHandle<()>>) {
    if let Some(thread) = thread {
        if thread.join().is_err() {
            VmTrace::new(String::new()).error("IOCP thread exited with a panic");
        }
        UNJOINED.fetch_sub(1, Ordering::Release);
    }
}

/// Why [`quiesce`] could not finish.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Error)]
pub(crate) enum QuiesceError {
    /// Called on the runtime thread.
    #[error("quiesce was called on an adapter runtime thread")]
    OnRuntimeThread,
    /// At least one pool is still running or being joined.
    #[error("an adapter runtime thread is still running")]
    Busy,
}

/// Joins every runtime thread that has shut down. Succeeds only when no
/// runtime is active, after which the DLL has no threads of its own left.
pub(crate) fn quiesce() -> Result<(), QuiesceError> {
    if ON_RUNTIME_THREAD.get() {
        return Err(QuiesceError::OnRuntimeThread);
    }
    let retired = RETIRED.lock().take();
    join_retired(retired);
    if UNJOINED.load(Ordering::Acquire) != 0 {
        return Err(QuiesceError::Busy);
    }
    Ok(())
}

pub(crate) fn panic_payload_to_string(payload: Box<dyn Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        format!("internal adapter panic: {s}")
    } else if let Some(s) = payload.downcast_ref::<String>() {
        format!("internal adapter panic: {s}")
    } else {
        "internal adapter panic".to_owned()
    }
}

/// Runs `fut` and returns `None` if it panics, so that the panic cannot
/// unwind out of the pool and stop the VM's IOCP thread.
pub(crate) async fn contain_panic<F: Future>(
    trace: &VmTrace,
    name: &str,
    fut: F,
) -> Option<F::Output> {
    let mut fut = Box::pin(AssertUnwindSafe(fut).catch_unwind());
    match (&mut fut).await {
        Ok(output) => Some(output),
        Err(payload) => {
            trace.error(format_args!(
                "task {name} panicked: {}",
                panic_payload_to_string(payload)
            ));
            // The panicked future is dropped here, and its drop can panic too.
            if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| drop(fut))) {
                trace.error(format_args!(
                    "task {name} panicked on drop: {}",
                    panic_payload_to_string(payload)
                ));
            }
            None
        }
    }
}

/// Spawns `fut` on `driver` under [`contain_panic`]. A panic ends only this
/// task; the VM's other tasks keep running.
pub(crate) fn spawn_contained(
    driver: &DefaultDriver,
    trace: Arc<VmTrace>,
    name: impl Into<Arc<str>>,
    fut: impl Future<Output = ()> + Send + 'static,
) -> Task<()> {
    let name: Arc<str> = name.into();
    driver.spawn(Arc::clone(&name), async move {
        contain_panic(&trace, &name, fut).await;
    })
}

/// Connects asynchronously to a VM's COM2 diagnostic named pipe (with
/// `SECURITY_ANONYMOUS` SQOS) and drains its output to `log_path` up to
/// [`MAX_COM2_LOG_BYTES`].
pub(crate) async fn drain_com2_pipe_async(
    driver: DefaultDriver,
    trace: Arc<VmTrace>,
    pipe_path: String,
    log_path: PathBuf,
) {
    let pipe = match connect_com2_pipe(&driver, &pipe_path).await {
        Ok(pipe) => pipe,
        Err(err) => {
            trace.warn(format_args!(
                "failed to attach async COM2 pipe reader to {pipe_path}: {err}"
            ));
            return;
        }
    };

    drain_polled_pipe_to_file_bounded(pipe, &log_path, MAX_COM2_LOG_BYTES, &trace).await;
}

async fn connect_com2_pipe(driver: &DefaultDriver, pipe_path: &str) -> io::Result<PolledPipe> {
    let mut timer = PolledTimer::new(driver);
    let mut attempt = 1;
    loop {
        // `PolledPipe::new` calls `SetNamedPipeHandleState(PIPE_NOWAIT)`, which
        // requires `FILE_WRITE_ATTRIBUTES` (`read(true).write(true)`).
        // Pass `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` so a pipe server
        // can never impersonate the host process.
        match OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(win32::PIPE_CLIENT_SQOS_FLAGS)
            .open(pipe_path)
            .and_then(|file| PolledPipe::new(driver, file))
        {
            Ok(polled) => return Ok(polled),
            Err(err) if attempt >= COM2_PIPE_CONNECT_ATTEMPTS => return Err(err),
            Err(_) => {
                attempt += 1;
                timer.sleep(COM2_PIPE_RETRY_DELAY).await;
            }
        }
    }
}

/// Drains `pipe` asynchronously into `log_path` up to `max_bytes`, continuing
/// to read and discard excess bytes so the child process never blocks on a full
/// pipe buffer.
pub(crate) async fn drain_polled_pipe_to_file_bounded(
    mut pipe: PolledPipe,
    log_path: &Path,
    max_bytes: u64,
    trace: &VmTrace,
) {
    let mut out = match open_pipe_log(log_path) {
        Ok(file) => file,
        Err(err) => {
            trace.warn(format_args!(
                "failed to open pipe log {}: {err}",
                log_path.display()
            ));
            return;
        }
    };

    if let Err(err) = drain_pipe_contents(&mut pipe, &mut out, log_path, max_bytes, trace).await {
        trace.warn(format_args!(
            "failed while draining pipe log {}: {err}",
            log_path.display()
        ));
    }
}

fn open_pipe_log(log_path: &Path) -> io::Result<std::fs::File> {
    win32::reject_reparse_point(log_path)?;
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(log_path)
}

async fn drain_pipe_contents(
    pipe: &mut PolledPipe,
    out: &mut std::fs::File,
    log_path: &Path,
    max_bytes: u64,
    trace: &VmTrace,
) -> io::Result<()> {
    let mut written: u64 = 0;
    let mut truncated_logged = false;
    let mut buf = [0u8; 4096];
    loop {
        let n = pipe.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        write_pipe_chunk(
            out,
            &buf[..n],
            log_path,
            trace,
            max_bytes,
            &mut written,
            &mut truncated_logged,
        )?;
    }
}

fn write_pipe_chunk(
    out: &mut std::fs::File,
    chunk: &[u8],
    log_path: &Path,
    trace: &VmTrace,
    max_bytes: u64,
    written: &mut u64,
    truncated_logged: &mut bool,
) -> io::Result<()> {
    if *written >= max_bytes {
        if !*truncated_logged {
            *truncated_logged = true;
            trace.warn(format_args!(
                "COM2 log {} reached {max_bytes} bytes; discarding further output",
                log_path.display()
            ));
        }
        return Ok(());
    }

    let allowed = (max_bytes - *written).min(chunk.len() as u64) as usize;
    out.write_all(&chunk[..allowed])?;
    *written += allowed as u64;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use test_with_tracing::test;

    const QUIESCE_TEST_TIMEOUT: Duration = Duration::from_secs(60);
    const CONTAINED_PANIC_TIMEOUT: Duration = Duration::from_secs(10);
    const TEST_COM2_LOG_CAP_BYTES: u64 = 16;
    const TEST_COM2_LOG_EXPECTED: &str = "0123456789ABCDEF";
    const TEST_COM2_LOG_PAYLOAD: &[u8] = b"0123456789ABCDEF_EXCESS_BYTES_THAT_MUST_BE_DROPPED";

    // Test: A task spawned with `spawn_contained` panics.
    // Expected: The VM's IOCP thread survives and runs the next task.
    #[test]
    fn contained_panic_leaves_pool_running() {
        let trace = Arc::new(VmTrace::new("contain".into()));
        let driver = start_vm_driver(Arc::clone(&trace)).expect("start driver");
        let (tx, rx) = mpsc::channel();
        spawn_contained(&driver, Arc::clone(&trace), "panics", async {
            panic!("contained test panic");
        })
        .detach();
        spawn_contained(&driver, trace, "runs-after", async move {
            tx.send(()).expect("receiver is alive");
        })
        .detach();
        rx.recv_timeout(CONTAINED_PANIC_TIMEOUT)
            .expect("pool runs a task after a panic");
    }

    // Test: Drop the driver while its last callback is still running.
    // Expected: The callback cannot join itself and external quiesce stays
    // busy until the callback returns and the pool exits.
    #[test]
    fn quiesce_refuses_runtime_thread_then_joins_once_idle() {
        let driver = start_vm_driver(test_trace("quiesce")).expect("start driver");
        let (tx, rx) = mesh::oneshot();
        let (resume, wait) = mesh::oneshot();
        driver
            .spawn("quiesce-on-runtime", async move {
                tx.send(quiesce());
                let _ = wait.await;
            })
            .detach();
        drop(driver);
        assert_eq!(
            futures::executor::block_on(rx).expect("result"),
            Err(QuiesceError::OnRuntimeThread)
        );
        assert_eq!(quiesce(), Err(QuiesceError::Busy));
        resume.send(());
        wait_for_quiescence();
    }

    // The pool is already stopped when thread-local destructors run. Even
    // competing quiesce calls must wait for those destructors before unload.
    #[test]
    fn quiesce_waits_for_concurrent_thread_exits() {
        thread_local! {
            static UNTIL_EXIT: std::cell::OnceCell<Arc<()>> = const { std::cell::OnceCell::new() };
        }

        let alive = Arc::new(());
        let mut drivers = Vec::new();
        for _ in 0..8 {
            let driver = start_vm_driver(test_trace("retire")).expect("start driver");
            let token = Arc::clone(&alive);
            futures::executor::block_on(driver.spawn("track-exit", async move {
                UNTIL_EXIT.with(|cell| cell.set(token).expect("new VM thread"));
            }));
            drivers.push(driver);
        }
        std::thread::scope(|scope| {
            let check = || {
                wait_for_quiescence();
                assert_eq!(Arc::strong_count(&alive), 1);
            };
            scope.spawn(check);
            drop(drivers);
            check();
        });
    }

    fn test_trace(vm_id: &str) -> Arc<VmTrace> {
        Arc::new(VmTrace::new(vm_id.into()))
    }

    fn wait_for_quiescence() {
        // Quiescence covers the entire DLL, including other tests' workers.
        let deadline = Instant::now() + QUIESCE_TEST_TIMEOUT;
        loop {
            match quiesce() {
                Ok(()) => break,
                Err(QuiesceError::Busy) if Instant::now() < deadline => {
                    std::thread::yield_now();
                }
                Err(err) => panic!("quiesce: {err:?}"),
            }
        }
    }

    // Test: Draining a pipe with more data than the log cap.
    // Expected: The log contains only the first capped bytes.
    #[pal_async::async_test]
    async fn polled_pipe_drains_to_log_file_and_enforces_byte_cap(driver: DefaultDriver) {
        use futures::AsyncWriteExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("com2-async.log");
        let (read_pipe, mut write_pipe) = PolledPipe::pair(&driver).expect("polled pipe pair");

        let log_path_clone = log_path.clone();
        let drain_task = driver.spawn("test-com2-drain", async move {
            drain_polled_pipe_to_file_bounded(
                read_pipe,
                &log_path_clone,
                TEST_COM2_LOG_CAP_BYTES,
                &VmTrace::new("test".into()),
            )
            .await;
        });

        write_pipe
            .write_all(TEST_COM2_LOG_PAYLOAD)
            .await
            .expect("write to pipe");
        drop(write_pipe);

        drain_task.await;
        let contents = std::fs::read_to_string(&log_path).expect("read com2 log");
        assert_eq!(contents, TEST_COM2_LOG_EXPECTED);
    }
}
