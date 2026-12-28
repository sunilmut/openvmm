// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The worker behind an [`OpenVmmHyperVWorker`] handle.
//!
//! It runs one VM's `openvmm.exe` for the host, carries out the host's
//! requests, and makes sure the host hears back exactly once for each
//! request, with the destroy completion always last.

use super::OpenVmmHyperVKvpIpInfo;
use super::OpenVmmHyperVOnCompleteFn;
use super::OpenVmmHyperVOnKvpIpInfoFn;
use super::OpenVmmHyperVOnKvpItemFn;
use super::OpenVmmHyperVOnResultFn;
use super::OpenVmmHyperVOnStateFn;
use super::OpenVmmHyperVVmState;
use super::OpenVmmHyperVWorker;
use super::callback::HostCallback;
use super::callback::HostContext;
use super::callback::op_completion;
use super::callback::result_completion;
use super::create::CreateError;
use super::strings::to_wide_nul;
use crate::config::KvpPool;
use crate::config::WorkerConfig;
use crate::magic;
use crate::magic::HandleKind;
use crate::magic::HandleMagic;
use crate::runtime;
use crate::trace::VmTrace;
use crate::win32;
use crate::worker::FormattedKvpIpInfo;
use crate::worker::HandleError;
use crate::worker::IcStatus;
use crate::worker::KvpError;
use crate::worker::OpenVmmWorker;
use crate::worker::WorkerOp;
use futures::StreamExt as _;
use pal_async::task::Spawn as _;
use std::ptr;
use std::sync::Arc;
use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows_sys::Win32::Foundation::ERROR_INVALID_STATE;
use windows_sys::Win32::Foundation::ERROR_NO_MORE_ITEMS;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::core::HRESULT;

/// Worker state behind an [`OpenVmmHyperVWorker`] handle.
///
/// `#[repr(C)]` keeps `magic` at offset 0 of the handle.
#[repr(C)]
pub(super) struct AbiWorker {
    /// Checked by [`AbiWorker::from_handle`] on each host call that takes the
    /// handle.
    magic: HandleMagic,
    worker: OpenVmmWorker,
    /// Each callback-forwarding task holds a clone until it has delivered its
    /// callback. Nothing is ever sent.
    callback_guard: mesh::Sender<()>,
    /// Closes once every `callback_guard` clone is dropped. `worker.destroy`
    /// waits for this so its completion is the worker's last callback.
    callbacks_drained: mesh::Receiver<()>,
    /// Keeps `closeContext` from succeeding until destroy has finished.
    live: runtime::LiveWorker,
}

// The magic check reads offset 0 of the handle.
const _: () = assert!(std::mem::offset_of!(AbiWorker, magic) == 0);

impl AbiWorker {
    /// Wraps an already launched worker. Used by [`Self::spawn`] and tests.
    pub(super) fn new(worker: OpenVmmWorker) -> Self {
        let (callback_guard, callbacks_drained) = mesh::channel();
        let live = runtime::LiveWorker::new(worker.trace().context());
        Self {
            magic: HandleMagic::new(HandleKind::Worker),
            worker,
            callback_guard,
            callbacks_drained,
            live,
        }
    }

    /// Launches `openvmm.exe` for `config`.
    pub(super) fn spawn(config: WorkerConfig) -> Result<Self, CreateError> {
        let trace = config.trace.clone();
        let worker = OpenVmmWorker::spawn(config).map_err(|err| CreateError {
            kind: err.into(),
            trace: Some(trace),
        })?;
        Ok(Self::new(worker))
    }

    /// Converts the worker into the handle returned to the host. The host
    /// owns it until it calls `worker.destroy`.
    pub(super) fn into_handle(self) -> *mut OpenVmmHyperVWorker {
        let slot = self.worker.trace().debug();
        let handle: *mut OpenVmmHyperVWorker = Box::into_raw(Box::new(self)).cast();
        if let Some(slot) = slot {
            slot.handle
                .store(handle as usize as u64, std::sync::atomic::Ordering::Relaxed);
        }
        handle
    }

    /// Returns the worker behind a handle, or `None` if it is null. Fails fast
    /// if the handle's magic does not identify a live worker.
    ///
    /// # Safety
    ///
    /// `worker` must be null or a live handle returned by `create_worker`. It
    /// must stay live, and must not be passed to `worker.destroy`, for all of
    /// `'a`.
    pub(super) unsafe fn from_handle<'a>(worker: *const OpenVmmHyperVWorker) -> Option<&'a Self> {
        if worker.is_null() {
            return None;
        }
        // SAFETY: Guaranteed by the caller.
        unsafe { magic::check(worker.cast(), HandleKind::Worker) };
        // SAFETY: Guaranteed by the caller.
        unsafe { worker.cast::<Self>().as_ref() }
    }

    /// Takes back the worker behind a handle and invalidates the handle.
    ///
    /// # Safety
    ///
    /// `worker` must be a live handle returned by `create_worker` that no
    /// other thread uses. No reference from [`AbiWorker::from_handle`] may be
    /// used afterwards.
    pub(super) unsafe fn take_handle(worker: *mut OpenVmmHyperVWorker) -> Self {
        // SAFETY: The handle came from `Box::into_raw` in `into_handle`, and
        // the caller transfers ownership.
        let abi = unsafe { Box::from_raw(worker.cast::<Self>()) };
        abi.magic.kill();
        *abi
    }

    /// Destroys the worker. `on_complete` runs after every other callback for
    /// the worker.
    pub(super) fn destroy(self, on_complete: OpenVmmHyperVOnCompleteFn, context: HostContext) {
        let Self {
            magic: _,
            worker,
            callback_guard,
            mut callbacks_drained,
            live,
        } = self;
        let trace = worker.trace().clone();
        let driver = worker.driver().clone();
        let destroyed = worker.destroy();
        drop(callback_guard);
        let completion = op_completion(trace.clone(), on_complete, context, 0);
        // Release `live` before the completion runs, so a host that closes
        // the context from it, or right after it, sees the worker gone. If
        // the task is dropped instead (its pool has died, or it panicked),
        // the tuple drops `live` first and then reports `E_ABORT`.
        let finish = (live, completion);
        runtime::spawn_contained(&driver, trace, "openvmm-destroy", async move {
            destroyed.await;
            // `destroyed` resolved every submitted operation. Wait for each
            // forwarding task, including any state query (bounded by its RPC
            // timeout), to deliver its callback and drop its guard.
            while callbacks_drained.next().await.is_some() {}
            let (live, completion) = finish;
            drop(live);
            completion.complete(Ok(0));
        })
        .detach();
    }

    /// Submits `op` and forwards its result to `on_complete`. Writes the
    /// operation ID to `operation_id` before `on_complete` can run.
    pub(super) fn submit(
        &self,
        op: WorkerOp,
        on_complete: OpenVmmHyperVOnCompleteFn,
        context: HostContext,
        operation_id: &mut u64,
    ) {
        let (id, pending) = self.worker.submit(op);
        // The forwarding task does not exist yet, so the callback cannot run.
        *operation_id = id;
        let completion = op_completion(self.trace().clone(), on_complete, context, id);
        // The worker traced any failure.
        let result = async move { pending.await.map(|c| c.sequence).map_err(|err| err.hr()) };
        self.spawn_callback(result, completion);
    }

    /// Requests cancellation of operation `operation_id`.
    pub(super) fn cancel(&self, operation_id: u64) {
        self.worker.cancel(operation_id);
    }

    /// Returns the trace for this worker's events.
    pub(super) fn trace(&self) -> &Arc<VmTrace> {
        self.worker.trace()
    }

    /// Returns the process ID of `openvmm.exe`.
    pub(super) fn process_id(&self) -> u32 {
        self.worker.process_id()
    }

    /// Returns a new handle to the `openvmm.exe` process, owned by the caller.
    pub(super) fn duplicate_process_handle(&self) -> Result<HANDLE, HandleError> {
        self.worker.duplicate_process_handle()
    }

    /// Returns a new handle to the worker's job object, owned by the caller.
    pub(super) fn duplicate_job_handle(&self) -> Result<HANDLE, HandleError> {
        self.worker.duplicate_job_handle()
    }

    /// Queries the VM state and passes it to `on_state`.
    pub(super) fn query_state(&self, on_state: OpenVmmHyperVOnStateFn, context: HostContext) {
        let query = self.worker.query_state();
        let callback = HostCallback::new(self.trace().clone(), "openvmm-query-state", move |res| {
            let (hr, state) = match res {
                Ok(state) => (win32::HR_OK, OpenVmmHyperVVmState::from(state)),
                Err(hr) => (hr, OpenVmmHyperVVmState::Uninitialized),
            };
            // SAFETY: The caller of `query_state` guarantees that `on_state`
            // is thread-safe and `context` stays valid until it runs.
            unsafe { on_state(context.get(), hr, state) }
        });
        // The worker traced any failure.
        let result = async move { query.await.map_err(|err| win32::hr_from_error(&err)) };
        self.spawn_callback(result, callback);
    }

    /// Returns the last integration component status, or
    /// `HRESULT_FROM_WIN32(ERROR_INVALID_STATE)` if the VM is not running.
    pub(super) fn ic_status(&self) -> Result<IcStatus, HRESULT> {
        self.worker
            .ic_status()
            .map_err(|_| win32::hr_from_win32(ERROR_INVALID_STATE))
    }

    /// Reads the guest KVP entry at `(pool, index)` and passes it to
    /// `on_item`.
    pub(super) fn kvp_enumerate(
        &self,
        pool: KvpPool,
        index: u32,
        on_item: OpenVmmHyperVOnKvpItemFn,
        context: HostContext,
    ) {
        let request = self.worker.kvp_enumerate(pool, index);
        let callback =
            HostCallback::new(self.trace().clone(), "openvmm-kvp-enumerate", move |res| {
                // Past the last entry is the normal end of an enumeration, not a
                // failure, so it is not traced.
                let res = res.and_then(|item: Option<(String, String)>| {
                    item.map(|(key, value)| (to_wide_nul(&key), to_wide_nul(&value)))
                        .ok_or(win32::hr_from_win32(ERROR_NO_MORE_ITEMS))
                });
                let (hr, key, value) = match &res {
                    Ok((key, value)) => (win32::HR_OK, key.as_ptr(), value.as_ptr()),
                    Err(hr) => (*hr, ptr::null(), ptr::null()),
                };
                // SAFETY: The caller of `kvp_enumerate` guarantees that `on_item`
                // is thread-safe and `context` stays valid until it runs.
                unsafe { on_item(context.get(), hr, key, value) }
            });
        self.spawn_callback(Self::map_kvp(request), callback);
    }

    /// Sets `key` to `value` in a guest KVP pool and reports the result to
    /// `on_result`.
    pub(super) fn kvp_set(
        &self,
        pool: KvpPool,
        key: String,
        value: String,
        on_result: OpenVmmHyperVOnResultFn,
        context: HostContext,
    ) {
        let request = self.worker.kvp_set(pool, key, value);
        let callback =
            result_completion(self.trace().clone(), "openvmm-kvp-set", on_result, context);
        self.spawn_callback(Self::map_kvp(request), callback);
    }

    /// Deletes `key` from a guest KVP pool and reports the result to
    /// `on_result`.
    pub(super) fn kvp_delete(
        &self,
        pool: KvpPool,
        key: String,
        on_result: OpenVmmHyperVOnResultFn,
        context: HostContext,
    ) {
        let request = self.worker.kvp_delete(pool, key);
        let callback = result_completion(
            self.trace().clone(),
            "openvmm-kvp-delete",
            on_result,
            context,
        );
        self.spawn_callback(Self::map_kvp(request), callback);
    }

    /// Reads the IP configuration of the guest adapter with `mac_address` and
    /// passes it to `on_info`.
    pub(super) fn kvp_get_ip_info(
        &self,
        mac_address: String,
        on_info: OpenVmmHyperVOnKvpIpInfoFn,
        context: HostContext,
    ) {
        let request = self.worker.kvp_get_ip_info(mac_address);
        let trace = self.trace().clone();
        let callback = HostCallback::new(trace.clone(), "openvmm-kvp-get-ip-info", move |res| {
            let res = res.and_then(|info: FormattedKvpIpInfo| {
                OpenVmmHyperVKvpIpInfo::from_formatted(&info).ok_or_else(|| {
                    trace.error("guest IP configuration does not fit OpenVmmHyperVKvpIpInfo");
                    win32::hr_from_win32(ERROR_INSUFFICIENT_BUFFER)
                })
            });
            let (hr, info) = match &res {
                Ok(info) => (win32::HR_OK, ptr::from_ref::<OpenVmmHyperVKvpIpInfo>(info)),
                Err(hr) => (*hr, ptr::null()),
            };
            // SAFETY: The caller of `kvp_get_ip_info` guarantees that
            // `on_info` is thread-safe and `context` stays valid until it
            // runs.
            unsafe { on_info(context.get(), hr, info) }
        });
        self.spawn_callback(Self::map_kvp(request), callback);
    }

    /// Applies `info` to the guest adapter `adapter_id` and reports the result
    /// to `on_result`.
    pub(super) fn kvp_set_ip_info(
        &self,
        adapter_id: String,
        info: FormattedKvpIpInfo,
        on_result: OpenVmmHyperVOnResultFn,
        context: HostContext,
    ) {
        let request = self.worker.kvp_set_ip_info(adapter_id, info);
        let callback = result_completion(
            self.trace().clone(),
            "openvmm-kvp-set-ip-info",
            on_result,
            context,
        );
        self.spawn_callback(Self::map_kvp(request), callback);
    }

    /// Maps a KVP request's error to its `HRESULT`. The worker traced it.
    async fn map_kvp<T>(request: impl Future<Output = Result<T, KvpError>>) -> Result<T, HRESULT> {
        request.await.map_err(|err| win32::hr_from_error(&err))
    }

    /// Runs `result` on the worker's IOCP thread and passes its output to
    /// `callback`. A panic in `result` reports `E_UNEXPECTED`. The callback
    /// guard makes `worker.destroy` wait for the callback.
    ///
    /// Callers create `callback` before calling this, so that a task that
    /// never runs reports `E_ABORT`. `pub(super)` only for tests; other code
    /// should use [`Self::submit`] or [`Self::query_state`].
    pub(super) fn spawn_callback<T, D>(
        &self,
        result: impl Future<Output = Result<T, HRESULT>> + Send + 'static,
        callback: HostCallback<T, D>,
    ) where
        T: Send + 'static,
        D: Fn(Result<T, HRESULT>) + Send + 'static,
    {
        let name: Arc<str> = callback.name().into();
        let trace = self.trace().clone();
        // Tuple fields drop in order, so if the task never runs, the callback
        // reports `E_ABORT` before the guard is released.
        let pending = (callback, self.callback_guard.clone());
        // Not `spawn_contained`: `result` is contained below, and
        // `HostCallback::complete` contains panics in the C callback.
        self.worker
            .driver()
            .spawn(name.clone(), async move {
                let (callback, guard) = pending;
                let res = runtime::contain_panic(&trace, &name, result)
                    .await
                    .unwrap_or(Err(win32::HR_UNEXPECTED));
                callback.complete(res);
                drop(guard);
            })
            .detach();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::test_support::MockServerHarness;
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::atomic::Ordering;
    use std::sync::mpsc;
    use std::time::Duration;
    use std::time::Instant;
    use test_with_tracing::test;

    const PROCESS_ID: u32 = 4949;
    const CALLBACK_ID: u64 = 45;
    const CALLBACK_SEQUENCE: u64 = 7;
    const WAIT: Duration = Duration::from_secs(30);
    /// How long the destroy completion must stay held back once teardown has
    /// reached the server.
    const HOLD: Duration = Duration::from_millis(500);

    type Completions = mpsc::Sender<(u64, HRESULT, u64)>;

    /// # Safety
    ///
    /// `ctx` must point to a live [`Completions`].
    unsafe extern "system" fn record(ctx: *mut c_void, id: u64, hr: HRESULT, sequence: u64) {
        // SAFETY: Tests pass a live `Completions` as the context.
        let tx = unsafe { &*ctx.cast::<Completions>() };
        let _ = tx.send((id, hr, sequence));
    }

    // Test: Destroy while a callback task has not yet delivered its result.
    // Expected: The destroy completion is held back until that callback runs,
    // and then arrives after it.
    #[test]
    fn destroy_completion_waits_for_pending_callback() {
        let mut harness = MockServerHarness::start(PROCESS_ID, true);
        let abi = AbiWorker::new(harness.worker.take().expect("worker"));
        let (tx, rx): (Completions, _) = mpsc::channel();
        let context = HostContext::new(ptr::from_ref(&tx).cast_mut().cast());

        let (release, released) = mesh::oneshot::<()>();
        let callback = op_completion(abi.trace().clone(), record, context, CALLBACK_ID);
        let result = async move {
            released
                .await
                .map(|()| CALLBACK_SEQUENCE)
                .map_err(|_| win32::HR_UNEXPECTED)
        };
        abi.spawn_callback(result, callback);
        abi.destroy(record, context);

        // Once `Quit` reaches the server, nothing but the pending callback
        // holds the destroy completion back.
        let deadline = Instant::now() + WAIT;
        while harness.quit_calls.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "destroy never sent Quit");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(rx.recv_timeout(HOLD), Err(mpsc::RecvTimeoutError::Timeout));

        release.send(());
        assert_eq!(
            rx.recv_timeout(WAIT),
            Ok((CALLBACK_ID, win32::HR_OK, CALLBACK_SEQUENCE))
        );
        assert_eq!(rx.recv_timeout(WAIT), Ok((0, win32::HR_OK, 0)));
        harness.shutdown_server();
    }
}
