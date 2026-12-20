// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Shared async runtime lease (`pal_async::DefaultPool`) and bounded pipe/log
//! sinks for `openvmm_vmms_adapter`.

use crate::win32;
use futures::AsyncReadExt as _;
use pal_async::DefaultDriver;
use pal_async::DefaultPool;
use pal_async::pipe::PolledPipe;
use pal_async::timer::PolledTimer;
use parking_lot::Mutex;
use std::cell::Cell;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::Path;
use std::path::PathBuf;
use std::thread::JoinHandle;
use std::time::Duration;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

const COM2_PIPE_CONNECT_ATTEMPTS: usize = 50;
const COM2_PIPE_RETRY_DELAY: Duration = Duration::from_millis(100);
const MAX_ADAPTER_LOG_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum bytes written to a per-VM COM2 capture log before discarding output.
pub(crate) const MAX_COM2_LOG_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum bytes written to a per-VM `openvmm.exe` stderr log before discarding output.
pub(crate) const MAX_WORKER_STDERR_LOG_BYTES: u64 = 16 * 1024 * 1024;

static ADAPTER_LOG_LOCK: Mutex<()> = Mutex::new(());

thread_local! {
    /// Set to `true` on the background `DefaultPool` runtime thread so
    /// synchronous FFI methods can detect re-entrant calls (e.g., from an
    /// `on_guest_halt` callback) instead of deadlocking inside `block_on`.
    static ON_RUNTIME_THREAD: Cell<bool> = const { Cell::new(false) };
}

/// Returns `true` when called on the adapter's internal `DefaultPool` thread.
pub(crate) fn is_on_runtime_thread() -> bool {
    ON_RUNTIME_THREAD.with(Cell::get)
}

/// Ref-counted process-wide `pal_async::DefaultPool` shared by all active
/// `OpenVmmWorker` instances.
///
/// The background IOCP thread is spawned on demand when the first worker is
/// created and joined synchronously when the final lease drops, guaranteeing
/// zero live DLL threads before `FreeLibrary`.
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
                .name("openvmm-vmms-adapter".to_owned())
                .spawn(move || {
                    ON_RUNTIME_THREAD.with(|flag| flag.set(true));
                    pool.run();
                })
                .expect("failed to spawn openvmm-vmms-adapter runtime thread");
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
            if let Some(runtime) = guard.as_mut() {
                runtime.active_leases = runtime.active_leases.saturating_sub(1);
                if runtime.active_leases == 0 {
                    guard.take()
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(mut runtime) = to_join {
            let pool_thread = runtime.pool_thread.take();
            drop(runtime);
            // Never join the runtime thread from itself (defensive guard if a
            // caller erroneously drops a worker inside `on_guest_halt`).
            if let Some(handle) = pool_thread {
                if handle.thread().id() != std::thread::current().id() {
                    let _ = handle.join();
                }
            }
        }
    }
}

/// Connects asynchronously to a VM's COM2 diagnostic named pipe (with
/// `SECURITY_ANONYMOUS` SQOS) and drains its output to `log_path` up to
/// [`MAX_COM2_LOG_BYTES`].
pub(crate) async fn drain_com2_pipe_async(
    driver: DefaultDriver,
    pipe_path: String,
    log_path: PathBuf,
) {
    let mut timer = PolledTimer::new(&driver);
    let mut pipe = None;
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
            .open(&pipe_path)
            .and_then(|file| PolledPipe::new(&driver, file))
        {
            Ok(polled) => {
                pipe = Some(polled);
                break;
            }
            Err(err) => {
                last_err = Some(err);
                timer.sleep(COM2_PIPE_RETRY_DELAY).await;
            }
        }
    }
    let Some(pipe) = pipe else {
        if let Some(err) = last_err {
            tracing::warn!(
                target: "openvmm_vmms_adapter",
                pipe = %pipe_path,
                error = %err,
                "failed to attach async COM2 pipe reader"
            );
        }
        return;
    };
    drain_polled_pipe_to_file_bounded(pipe, &log_path, MAX_COM2_LOG_BYTES, "COM2").await;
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
    if win32::reject_reparse_point(log_path).is_err() {
        return;
    }
    let Ok(mut out) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(log_path)
    else {
        return;
    };

    let mut written: u64 = 0;
    let mut truncated_logged = false;
    let mut buf = [0u8; 4096];
    loop {
        match pipe.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if written >= max_bytes {
                    if !truncated_logged {
                        truncated_logged = true;
                        tracing::warn!(
                            target: "openvmm_vmms_adapter",
                            stream = stream_name,
                            path = %log_path.display(),
                            max_bytes,
                            "log reached byte cap; discarding further output"
                        );
                    }
                    continue;
                }
                let allowed = (max_bytes - written).min(n as u64) as usize;
                if out.write_all(&buf[..allowed]).is_err() {
                    break;
                }
                written += allowed as u64;
            }
        }
    }
}

/// Appends a timestamped diagnostic line to the per-VM adapter log file,
/// rotating on [`MAX_ADAPTER_LOG_BYTES`] and rejecting reparse points.
pub(crate) fn log_line(path: &Path, line: &str) {
    tracing::info!(target: "openvmm_vmms_adapter", "{line}");
    let _guard = ADAPTER_LOG_LOCK.lock();
    if win32::reject_reparse_point(path).is_err() {
        return;
    }
    let truncate = std::fs::metadata(path)
        .map(|meta| meta.len() >= MAX_ADAPTER_LOG_BYTES)
        .unwrap_or(false);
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
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let _ = writeln!(file, "[{}.{:03}] {line}", ts.as_secs(), ts.subsec_millis());
}

#[cfg(test)]
mod tests {
    use super::*;
    use pal_async::task::Spawn as _;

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

    #[pal_async::async_test]
    async fn polled_pipe_drains_to_log_file_and_enforces_byte_cap(driver: DefaultDriver) {
        use futures::AsyncWriteExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("com2-async.log");
        let (read_pipe, mut write_pipe) = PolledPipe::pair(&driver).expect("polled pipe pair");

        let log_path_clone = log_path.clone();
        let drain_task = driver.spawn("test-com2-drain", async move {
            drain_polled_pipe_to_file_bounded(read_pipe, &log_path_clone, 16, "COM2").await;
        });

        write_pipe
            .write_all(b"0123456789ABCDEF_EXCESS_BYTES_THAT_MUST_BE_DROPPED")
            .await
            .expect("write to pipe");
        drop(write_pipe);

        drain_task.await;
        let contents = std::fs::read_to_string(&log_path).expect("read com2 log");
        assert_eq!(contents, "0123456789ABCDEF");
    }
}
