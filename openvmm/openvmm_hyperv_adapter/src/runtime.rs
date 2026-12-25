// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Per-VM IOCP threads, context close and bounded COM2 capture.

use crate::context::Adapter;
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
use std::fs::OpenOptions;
use std::future::Future;
use std::io;
use std::io::Write as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsHandle as _;
use std::panic::AssertUnwindSafe;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;
use thiserror::Error;

const COM2_PIPE_CONNECT_ATTEMPTS: usize = 50;
const COM2_PIPE_RETRY_DELAY: Duration = Duration::from_millis(100);
/// Maximum bytes written to a per-VM COM2 capture log before discarding output.
pub(crate) const MAX_COM2_LOG_BYTES: u64 = 4 * 1024 * 1024;

/// Tracks a context's IOCP threads, so that `closeContext` can tell when none
/// is left.
#[derive(Default)]
pub(crate) struct RuntimeTracker {
    state: Mutex<TrackerState>,
}

#[derive(Default)]
struct TrackerState {
    /// IDs of the threads whose pools can still run callbacks. A callback
    /// cannot close its own context.
    running: Vec<u32>,
    /// Count threads until join returns, not just until the pool stops. The
    /// DLL must stay loaded through thread exit even if two callers race to
    /// close the context.
    unjoined: usize,
    /// Take the handle under the lock and join after releasing it. The thread
    /// being joined may itself be waiting for this lock.
    retired: Option<JoinHandle<()>>,
}

/// Each VM has its own pool. The driver and its outstanding tasks keep the
/// scheduler alive until the last callback returns.
pub(crate) fn start_vm_driver(trace: Arc<VmTrace>) -> io::Result<DefaultDriver> {
    let pool = DefaultPool::new();
    let driver = pool.driver();
    let (tx, rx) = mpsc::channel();
    let builder = std::thread::Builder::new().name(format!("openvmm-hyperv-{}", trace.vm_id));
    let adapter = Arc::clone(trace.adapter());
    adapter.runtime.state.lock().unjoined += 1;
    let thread = builder
        .spawn(move || {
            // Create the guard on the new thread. If `spawn` fails, the
            // closure is dropped without running, and nothing waits for a
            // join handle.
            let retire = RetireOnExit { trace, rx };
            // A task started without `spawn_contained` can still panic, which
            // ends the pool. Report it while this VM's trace is at hand.
            if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| pool.run())) {
                retire.trace.error(format_args!(
                    "IOCP thread panicked: {}",
                    panic_payload_to_string(payload)
                ));
            }
        })
        .inspect_err(|_| {
            adapter.runtime.state.lock().unjoined -= 1;
        })?;
    // Record the thread before it can run a callback. Its pool runs only
    // tasks spawned on `driver`, which this function has not returned yet.
    adapter
        .runtime
        .state
        .lock()
        .running
        .push(win32::thread_id(thread.as_handle()));
    tx.send(thread).expect("pool retains its join receiver");
    Ok(driver)
}

// A thread cannot join itself. Once its pool has stopped, leave its handle
// for the next exiting thread or `closeContext`. This bounds retained handles
// even when another VM keeps the context open indefinitely.
struct RetireOnExit {
    trace: Arc<VmTrace>,
    rx: mpsc::Receiver<JoinHandle<()>>,
}

impl Drop for RetireOnExit {
    fn drop(&mut self) {
        let thread = self.rx.recv().expect("creator sends the join handle");
        let adapter = self.trace.adapter();
        let previous = {
            let mut state = adapter.runtime.state.lock();
            // Remove the ID while this thread still runs, so that a new
            // thread cannot reuse it first.
            let current = win32::current_thread_id();
            state.running.retain(|&id| id != current);
            state.retired.replace(thread)
        };
        join_retired(adapter, previous);
    }
}

fn join_retired(adapter: &Arc<Adapter>, thread: Option<JoinHandle<()>>) {
    if let Some(thread) = thread {
        if thread.join().is_err() {
            adapter.trace().error("IOCP thread exited with a panic");
        }
        adapter.runtime.state.lock().unjoined -= 1;
    }
}

/// Why [`join_stopped`] could not finish.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Error)]
pub(crate) enum CloseError {
    /// Called on one of the context's runtime threads.
    #[error("closeContext was called on one of the context's runtime threads")]
    OnRuntimeThread,
    /// At least one pool is still running or being joined.
    #[error("a runtime thread of the context is still running")]
    Busy,
}

/// Joins every runtime thread of `adapter` that has shut down. Succeeds only
/// when no runtime is active, after which the context has no threads left.
pub(crate) fn join_stopped(adapter: &Arc<Adapter>) -> Result<(), CloseError> {
    let retired = {
        let mut state = adapter.runtime.state.lock();
        if state.running.contains(&win32::current_thread_id()) {
            return Err(CloseError::OnRuntimeThread);
        }
        state.retired.take()
    };
    join_retired(adapter, retired);
    if adapter.runtime.state.lock().unjoined != 0 {
        return Err(CloseError::Busy);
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
    use crate::context::test_context;
    use crate::context::test_trace;
    use std::time::Instant;
    use test_with_tracing::test;

    const CLOSE_TEST_TIMEOUT: Duration = Duration::from_secs(60);
    const CONTAINED_PANIC_TIMEOUT: Duration = Duration::from_secs(10);
    const TEST_COM2_LOG_CAP_BYTES: u64 = 16;
    const TEST_COM2_LOG_EXPECTED: &str = "0123456789ABCDEF";
    const TEST_COM2_LOG_PAYLOAD: &[u8] = b"0123456789ABCDEF_EXCESS_BYTES_THAT_MUST_BE_DROPPED";

    // Test: A task spawned with `spawn_contained` panics.
    // Expected: The VM's IOCP thread survives and runs the next task.
    #[test]
    fn contained_panic_leaves_pool_running() {
        let trace = test_trace("contain");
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
    // Expected: The callback cannot close its own context, and an external
    // close stays busy until the callback returns and the pool exits.
    #[test]
    fn close_refuses_runtime_thread_then_joins_once_idle() {
        let trace = test_trace("close");
        let adapter = Arc::clone(trace.adapter());
        let driver = start_vm_driver(trace).expect("start driver");
        let (tx, rx) = mesh::oneshot();
        let (resume, wait) = mesh::oneshot();
        let task_adapter = Arc::clone(&adapter);
        driver
            .spawn("close-on-runtime", async move {
                tx.send(join_stopped(&task_adapter));
                let _ = wait.await;
            })
            .detach();
        drop(driver);
        assert_eq!(
            futures::executor::block_on(rx).expect("result"),
            Err(CloseError::OnRuntimeThread)
        );
        assert_eq!(join_stopped(&adapter), Err(CloseError::Busy));
        resume.send(());
        wait_for_close(&adapter);
    }

    // The pool is already stopped when thread-local destructors run. Even
    // competing close calls must wait for those destructors before unload.
    #[test]
    fn close_waits_for_concurrent_thread_exits() {
        thread_local! {
            static UNTIL_EXIT: std::cell::OnceCell<Arc<()>> = const { std::cell::OnceCell::new() };
        }

        let adapter = test_context();
        let alive = Arc::new(());
        let mut drivers = Vec::new();
        for _ in 0..8 {
            let trace = Arc::new(VmTrace::new(Arc::clone(&adapter), "retire".into()));
            let driver = start_vm_driver(trace).expect("start driver");
            let token = Arc::clone(&alive);
            futures::executor::block_on(driver.spawn("track-exit", async move {
                UNTIL_EXIT.with(|cell| cell.set(token).expect("new VM thread"));
            }));
            drivers.push(driver);
        }
        std::thread::scope(|scope| {
            let check = || {
                wait_for_close(&adapter);
                assert_eq!(Arc::strong_count(&alive), 1);
            };
            scope.spawn(check);
            drop(drivers);
            check();
        });
    }

    fn wait_for_close(adapter: &Arc<Adapter>) {
        let deadline = Instant::now() + CLOSE_TEST_TIMEOUT;
        loop {
            match join_stopped(adapter) {
                Ok(()) => break,
                Err(CloseError::Busy) if Instant::now() < deadline => {
                    std::thread::yield_now();
                }
                Err(err) => panic!("join_stopped: {err:?}"),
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
                &VmTrace::new(test_context(), "test".into()),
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
