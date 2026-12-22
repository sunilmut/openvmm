// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Shared async runtime lease (`pal_async::DefaultPool`) and bounded pipe/log
//! sinks for `openvmm_hyperv_adapter`.

use crate::win32;
use futures::AsyncReadExt as _;
use pal_async::DefaultDriver;
use pal_async::DefaultPool;
use pal_async::pipe::PolledPipe;
use pal_async::task::Spawn as _;
use pal_async::timer::PolledTimer;
use parking_lot::Mutex;
use std::cell::Cell;
use std::fs::OpenOptions;
use std::io;
use std::io::Write as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

const COM2_PIPE_CONNECT_ATTEMPTS: usize = 50;
const COM2_PIPE_RETRY_DELAY: Duration = Duration::from_millis(100);
const MAX_ADAPTER_LOG_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum bytes written to a per-VM COM2 capture log before discarding output.
pub(crate) const MAX_COM2_LOG_BYTES: u64 = 4 * 1024 * 1024;

static ADAPTER_LOG_LOCK: Mutex<()> = Mutex::new(());

thread_local! {
    /// Set to `true` on the background `DefaultPool` runtime thread so
    /// [`quiesce`] can refuse to join the runtime from itself.
    static ON_RUNTIME_THREAD: Cell<bool> = const { Cell::new(false) };
}

/// Runtime threads whose last lease dropped on the runtime thread itself, so
/// they could not be joined there. [`quiesce`] joins them.
static PENDING_JOINS: Mutex<Vec<JoinHandle<()>>> = Mutex::new(Vec::new());

/// Returns `true` when called on the adapter's internal `DefaultPool` thread.
pub(crate) fn is_on_runtime_thread() -> bool {
    ON_RUNTIME_THREAD.with(Cell::get)
}

/// Ref-counted process-wide `pal_async::DefaultPool` shared by all active
/// `OpenVmmWorker` instances.
///
/// The background IOCP thread is spawned on demand when the first lease is
/// acquired. When the final lease drops, the thread is joined immediately, or,
/// if the final lease dropped on the runtime thread itself, by [`quiesce`].
static SHARED_RUNTIME: Mutex<Option<SharedRuntime>> = Mutex::new(None);

struct SharedRuntime {
    driver: DefaultDriver,
    pool_thread: Option<JoinHandle<()>>,
    active_leases: usize,
}

pub(crate) struct SharedRuntimeLease {
    driver: Option<DefaultDriver>,
}

impl SharedRuntimeLease {
    pub(crate) fn acquire() -> Self {
        let mut guard = SHARED_RUNTIME.lock();
        let runtime = guard.get_or_insert_with(|| {
            let pool = DefaultPool::new();
            let driver = pool.driver();
            let pool_thread = std::thread::Builder::new()
                .name("openvmm-hyperv-adapter".to_owned())
                .spawn(move || {
                    ON_RUNTIME_THREAD.with(|flag| flag.set(true));
                    pool.run();
                })
                .expect("failed to spawn openvmm-hyperv-adapter runtime thread");
            SharedRuntime {
                driver,
                pool_thread: Some(pool_thread),
                active_leases: 0,
            }
        });
        runtime.active_leases += 1;
        Self {
            driver: Some(runtime.driver.clone()),
        }
    }

    pub(crate) fn driver(&self) -> DefaultDriver {
        self.driver
            .as_ref()
            .expect("SharedRuntimeLease driver dropped prematurely")
            .clone()
    }
}

impl Drop for SharedRuntimeLease {
    fn drop(&mut self) {
        // Drop this lease's driver clone BEFORE joining the pool thread so
        // `DefaultPool` observes zero remaining driver references and exits.
        self.driver.take();

        let to_join = {
            let mut guard = SHARED_RUNTIME.lock();
            let Some(runtime) = guard.as_mut() else {
                return;
            };
            runtime.active_leases = runtime.active_leases.saturating_sub(1);
            if runtime.active_leases != 0 {
                return;
            }
            let mut runtime = guard.take().expect("runtime present");
            let pool_thread = runtime.pool_thread.take();
            drop(runtime);
            match pool_thread {
                // The runtime thread cannot join itself; leave that to
                // `quiesce`. Record it under the lock so `quiesce` never sees
                // the runtime as neither active nor pending.
                Some(handle) if handle.thread().id() == std::thread::current().id() => {
                    PENDING_JOINS.lock().push(handle);
                    None
                }
                other => other,
            }
        };
        if let Some(handle) = to_join {
            let _ = handle.join();
        }
    }
}

/// Spawns `fut` on the shared runtime as a detached task that keeps the
/// runtime alive until it finishes.
pub(crate) fn spawn_detached(
    name: impl Into<Arc<str>>,
    fut: impl Future<Output = ()> + Send + 'static,
) {
    let lease = SharedRuntimeLease::acquire();
    lease
        .driver()
        .spawn(name, async move {
            fut.await;
            drop(lease);
        })
        .detach();
}

/// Why [`quiesce`] could not finish.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum QuiesceError {
    /// Called on the runtime thread.
    OnRuntimeThread,
    /// Workers or outstanding operations still hold the runtime.
    Busy,
}

/// Joins every runtime thread that has shut down. Succeeds only when no
/// runtime is active, after which the DLL has no threads of its own left.
pub(crate) fn quiesce() -> Result<(), QuiesceError> {
    if is_on_runtime_thread() {
        return Err(QuiesceError::OnRuntimeThread);
    }
    if SHARED_RUNTIME.lock().is_some() {
        return Err(QuiesceError::Busy);
    }
    let pending = std::mem::take(&mut *PENDING_JOINS.lock());
    for handle in pending {
        let _ = handle.join();
    }
    Ok(())
}

/// Connects asynchronously to a VM's COM2 diagnostic named pipe (with
/// `SECURITY_ANONYMOUS` SQOS) and drains its output to `log_path` up to
/// [`MAX_COM2_LOG_BYTES`].
pub(crate) async fn drain_com2_pipe_async(
    driver: DefaultDriver,
    pipe_path: String,
    log_path: PathBuf,
) {
    let pipe = match connect_com2_pipe(&driver, &pipe_path).await {
        Ok(pipe) => pipe,
        Err(err) => {
            tracing::warn!(
                target: "openvmm_hyperv_adapter",
                pipe = %pipe_path,
                error = %err,
                "failed to attach async COM2 pipe reader"
            );
            return;
        }
    };

    drain_polled_pipe_to_file_bounded(pipe, &log_path, MAX_COM2_LOG_BYTES, "COM2").await;
}

async fn connect_com2_pipe(driver: &DefaultDriver, pipe_path: &str) -> io::Result<PolledPipe> {
    let mut timer = PolledTimer::new(driver);
    let mut last_err = None;
    for _ in 0..COM2_PIPE_CONNECT_ATTEMPTS {
        // `PolledPipe::new` calls `SetNamedPipeHandleState(PIPE_NOWAIT)`, which
        // requires `FILE_WRITE_ATTRIBUTES` (`read(true).write(true)`).
        // Pass `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` so a pipe server
        // can never impersonate `vmms.exe` (`LocalSystem`).
        match OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(win32::PIPE_CLIENT_SQOS_FLAGS)
            .open(pipe_path)
            .and_then(|file| PolledPipe::new(driver, file))
        {
            Ok(polled) => return Ok(polled),
            Err(err) => {
                last_err = Some(err);
                timer.sleep(COM2_PIPE_RETRY_DELAY).await;
            }
        }
    }

    Err(last_err.unwrap_or_else(|| io::Error::other("COM2 pipe connection attempts did not run")))
}

/// Drains `pipe` asynchronously into `log_path` up to `max_bytes`, continuing
/// to read and discard excess bytes so the child process never blocks on a full
/// pipe buffer.
pub(crate) async fn drain_polled_pipe_to_file_bounded(
    mut pipe: PolledPipe,
    log_path: &Path,
    max_bytes: u64,
    stream_name: &str,
) {
    let mut out = match open_pipe_log(log_path) {
        Ok(file) => file,
        Err(err) => {
            tracing::warn!(
                target: "openvmm_hyperv_adapter",
                path = %log_path.display(),
                error = %err,
                "failed to open pipe log"
            );
            return;
        }
    };

    if let Err(err) =
        drain_pipe_contents(&mut pipe, &mut out, log_path, max_bytes, stream_name).await
    {
        tracing::warn!(
            target: "openvmm_hyperv_adapter",
            path = %log_path.display(),
            error = %err,
            "failed while draining pipe log"
        );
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
    stream_name: &str,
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
            stream_name,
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
    stream_name: &str,
    max_bytes: u64,
    written: &mut u64,
    truncated_logged: &mut bool,
) -> io::Result<()> {
    if *written >= max_bytes {
        if !*truncated_logged {
            *truncated_logged = true;
            tracing::warn!(
                target: "openvmm_hyperv_adapter",
                stream = stream_name,
                path = %log_path.display(),
                max_bytes,
                "log reached byte cap; discarding further output"
            );
        }
        return Ok(());
    }

    let allowed = (max_bytes - *written).min(chunk.len() as u64) as usize;
    out.write_all(&chunk[..allowed])?;
    *written += allowed as u64;
    Ok(())
}

/// Appends a timestamped diagnostic line to the per-VM adapter log file,
/// truncating it at [`MAX_ADAPTER_LOG_BYTES`] and rejecting reparse points.
pub(crate) fn log_line(path: &Path, line: &str) {
    tracing::info!(target: "openvmm_hyperv_adapter", "{line}");
    let _guard = ADAPTER_LOG_LOCK.lock();
    if win32::reject_reparse_point(path).is_err() {
        return;
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let prefix = format!("[{}.{:03}] ", ts.as_secs(), ts.subsec_millis());
    let truncation_marker = " [truncated]";
    let available =
        (MAX_ADAPTER_LOG_BYTES as usize).saturating_sub(prefix.len() + truncation_marker.len() + 1);
    let mut record = String::with_capacity(
        prefix.len() + line.len().min(available) + truncation_marker.len() + 1,
    );
    record.push_str(&prefix);
    if line.len() <= available {
        record.push_str(line);
    } else {
        let mut end = available;
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        record.push_str(&line[..end]);
        record.push_str(truncation_marker);
    }
    record.push('\n');

    let record_len = record.len() as u64;
    let existing_len = match std::fs::metadata(path) {
        Ok(meta) => meta.len(),
        Err(err) if err.kind() == io::ErrorKind::NotFound => 0,
        Err(_) => return,
    };
    let truncate = existing_len.saturating_add(record_len) > MAX_ADAPTER_LOG_BYTES;
    let mut opts = OpenOptions::new();
    opts.create(true);
    if truncate {
        opts.write(true).truncate(true);
    } else {
        opts.append(true);
    }
    let Ok(mut file) = opts.open(path) else {
        return;
    };
    let _ = file.write_all(record.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    const QUIESCE_TEST_TIMEOUT: Duration = Duration::from_secs(60);
    const TEST_COM2_LOG_CAP_BYTES: u64 = 16;
    const TEST_COM2_LOG_EXPECTED: &str = "0123456789ABCDEF";
    const TEST_COM2_LOG_PAYLOAD: &[u8] = b"0123456789ABCDEF_EXCESS_BYTES_THAT_MUST_BE_DROPPED";

    // Test: Quiescing from the runtime thread is rejected, then succeeds once
    // the final runtime lease has shut the pool down.
    // Expected: The call on the runtime thread returns `OnRuntimeThread`; the
    // external call joins the stopped runtime.
    #[test]
    fn quiesce_refuses_runtime_thread_then_joins_once_idle() {
        let (tx, rx) = mesh::oneshot();
        // The detached task's lease drops on the runtime thread, which cannot
        // join itself; when it is the last lease, `quiesce` must join it.
        spawn_detached("quiesce-on-runtime", async move { tx.send(quiesce()) });
        assert_eq!(
            futures::executor::block_on(rx).expect("result"),
            Err(QuiesceError::OnRuntimeThread)
        );

        // Other tests share the runtime, so wait for it to go idle.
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

    // Test: Two leases share one runtime; dropping one keeps it active.
    // Expected: The pool remains available until the final lease is dropped.
    #[test]
    fn shared_runtime_reuses_single_pool_and_cleans_up_on_last_lease() {
        let lease1 = SharedRuntimeLease::acquire();
        let lease2 = SharedRuntimeLease::acquire();
        assert!(
            SHARED_RUNTIME
                .lock()
                .as_ref()
                .is_some_and(|r| r.active_leases >= 2)
        );

        drop(lease1);
        assert!(
            SHARED_RUNTIME
                .lock()
                .as_ref()
                .is_some_and(|r| r.active_leases >= 1)
        );

        drop(lease2);
    }

    // Test: The runtime thread flag is set only on the pool thread.
    // Expected: The caller sees `false` and a task on the pool sees `true`.
    #[test]
    fn runtime_thread_flag_is_set_on_pool_thread_only() {
        assert!(!is_on_runtime_thread());
        let lease = SharedRuntimeLease::acquire();
        let on_rt = futures::executor::block_on(
            lease
                .driver()
                .spawn("check-rt-thread", async { is_on_runtime_thread() }),
        );
        assert!(on_rt);
        drop(lease);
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
                "COM2",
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

    // Test: An adapter log record larger than the entire file cap.
    // Expected: The record is truncated at a UTF-8 boundary and the file does
    // not exceed the cap.
    #[test]
    fn adapter_log_truncates_oversized_record_to_hard_cap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("adapter.log");
        let line = "é".repeat(MAX_ADAPTER_LOG_BYTES as usize / 2 + 1);

        log_line(&log_path, &line);

        let contents = std::fs::read_to_string(&log_path).expect("read adapter log");
        assert!(contents.len() as u64 <= MAX_ADAPTER_LOG_BYTES);
        assert!(contents.ends_with(" [truncated]\n"));
    }

    // Test: Appending a record would exceed the adapter log cap.
    // Expected: The previous contents are replaced before the new record is
    // written.
    #[test]
    fn adapter_log_truncates_before_append_would_exceed_cap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("adapter.log");
        std::fs::write(&log_path, vec![b'x'; MAX_ADAPTER_LOG_BYTES as usize - 1])
            .expect("write previous adapter log");

        log_line(&log_path, "next record");

        let contents = std::fs::read(&log_path).expect("read adapter log");
        assert!(contents.len() as u64 <= MAX_ADAPTER_LOG_BYTES);
        assert!(contents.starts_with(b"["));
        assert!(contents.ends_with(b"next record\n"));
    }
}
