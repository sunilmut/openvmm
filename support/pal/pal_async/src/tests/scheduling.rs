// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for local task scheduling, cancellation, and weak drivers.

use super::*;
use crate::DefaultPool;
use crate::task::*;
use std::cell::Cell;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::task::Waker;
use test_with_tracing::test;

struct LocalSpawner(Arc<Scheduler>);

impl SpawnLocal for LocalSpawner {
    fn scheduler_local(&self, _metadata: &TaskMetadata) -> Arc<dyn Schedule> {
        self.0.clone()
    }
}

fn task_named(name: &str) -> Option<TaskData> {
    TaskList::global()
        .tasks()
        .into_iter()
        .find(|task| task.name() == name)
}

fn task_state(name: &str) -> Option<String> {
    task_named(name).map(|t| t.state().to_string())
}

fn assert_current_task_meta(expected_name: &str) {
    with_current_task_metadata(|m| {
        let m = m.unwrap();
        assert_eq!(m.name().as_ref(), expected_name);
        assert!(m.location().file().ends_with("scheduling.rs"));
    });
}

// Test: Drive a non-Send local task across ready, running, waiting, and
//       complete states, verifying task metadata and cleanup.
// Expected: Local Rc ownership survives execution, public task reports follow
//       each state transition, and metadata disappears after completion.
#[test]
fn local_tasks_preserve_non_send_ownership_and_report_lifecycle() {
    let (mut queue, scheduler) = task_queue("local-lifecycle");
    let spawner = Box::new(LocalSpawner(Arc::new(scheduler)));
    let value = Rc::new(Cell::new(0));
    let shared = value.clone();
    let (tx, rx) = async_channel::bounded::<()>(1);
    let name = "pal-async-local-lifecycle";
    let task = spawner.spawn_local(name, async move {
        assert_current_task_meta(name);
        assert_eq!(task_state(name).as_deref(), Some("running"));
        rx.recv().await.unwrap();
        shared.set(41);
        shared
    });
    let initial = task_named(name).unwrap();
    assert_eq!(initial.executor(), Some("local-lifecycle"));
    assert_eq!(initial.state().to_string(), "ready");
    assert!(queue.run().now_or_never().is_none());
    assert_eq!(task_state(name).as_deref(), Some("waiting"));
    tx.try_send(()).unwrap();
    assert_eq!(task_state(name).as_deref(), Some("ready"));
    assert!(queue.run().now_or_never().is_none());
    assert_eq!(task_state(name).as_deref(), Some("complete"));
    assert!(Rc::ptr_eq(&crate::local::block_on(task), &value));
    assert_eq!(value.get(), 41);
    assert!(task_named(name).is_none());
    assert!(with_current_task_metadata(|m| m.is_none()));
}

struct DropFlag(Rc<Cell<bool>>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.set(true);
    }
}

// Test: Cancel a waiting local task while retaining a clone of its waker.
// Expected: Cancellation drops the future immediately and reports cancelled
//       until the last wake handle drops.
#[test]
fn cancelling_local_tasks_drops_the_future_even_with_retained_wakers() {
    let (mut queue, scheduler) = task_queue("local-cancel");
    let spawner = Arc::new(LocalSpawner(Arc::new(scheduler)));
    let dropped = Rc::new(Cell::new(false));
    let flag = DropFlag(dropped.clone());
    let waker = Rc::new(RefCell::new(None::<Waker>));
    let recorded = waker.clone();
    let name = "pal-async-local-cancel";
    let task = spawner.spawn_local(name, async move {
        let _flag = flag;
        std::future::poll_fn(|cx| {
            *recorded.borrow_mut() = Some(cx.waker().clone());
            std::task::Poll::<()>::Pending
        })
        .await;
    });
    assert!(queue.run().now_or_never().is_none());
    drop(task);
    assert!(queue.run().now_or_never().is_none());
    assert!(dropped.get());
    assert_eq!(task_state(name).as_deref(), Some("cancelled"));
    drop(waker.borrow_mut().take());
    assert!(task_named(name).is_none());
}

// Test: Finish a run_with pool while retaining cloned weak driver references.
// Expected: Tasks complete normally, and weak references cannot prevent pool
//       shutdown.
#[test]
fn weak_drivers_do_not_prevent_run_with_pool_shutdown() {
    let (send, receive) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        let weak = DefaultPool::run_with(async |driver| {
            let weak = driver.downgrade();
            let cloned = weak.clone();
            assert!(cloned.upgrade().is_some());
            assert_eq!(driver.spawn("weak-driver-result", async { 73 }).await, 73);
            cloned
        });
        send.send(weak).unwrap();
    });
    let weak = receive.recv_timeout(Duration::from_secs(5)).unwrap();
    thread.join().unwrap();
    assert!(weak.upgrade().is_none());
}
