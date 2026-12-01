// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::control_fixture::Executor;
use crate::AsyncRun;
use crate::Cancelled;
use crate::InspectTask;
use crate::InspectTaskMut;
use crate::StopTask;
use crate::TaskControl;
use futures::FutureExt;
use test_with_tracing::test;

struct Worker {
    value: u64,
    runs: usize,
}

impl AsyncRun<u64> for Worker {
    async fn run(&mut self, stop: &mut StopTask<'_>, state: &mut u64) -> Result<(), Cancelled> {
        self.runs += 1;
        *state += 1;
        stop.await;
        Err(Cancelled)
    }
}

impl InspectTask<u64> for Worker {
    fn inspect(&self, req: inspect::Request<'_>, state: Option<&u64>) {
        req.respond()
            .field("value", self.value)
            .field("has_state", state.is_some())
            .field("state", state.copied().unwrap_or(0));
    }
}

impl InspectTaskMut<u64> for Worker {
    fn inspect_mut(&mut self, req: inspect::Request<'_>, state: Option<&mut u64>) {
        let mut response = req.respond();
        response.field_mut("value", &mut self.value);
        if let Some(state) = state {
            response.field_mut("state", state);
        }
    }
}

// Test: Inspect absent, stopped, and running task state through the public tree.
// Expected: Presence and values are accurate; a running snapshot reflects the
//       interrupted activation and inspection resumes the unfinished worker.
#[test]
fn shared_inspection_snapshots_state_and_resumes_work() {
    let executor = Executor::default();
    let mut task = TaskControl::new(Worker { value: 7, runs: 0 });
    assert_eq!(
        inspect::inspect("has_state", &task).results(),
        inspect::Node::Value(false.into())
    );
    assert_eq!(
        inspect::inspect("value", &task).results(),
        inspect::Node::Value(7_u64.into())
    );
    task.insert(&executor, "shared inspection", 40);
    assert_eq!(
        inspect::inspect("state", &task).results(),
        inspect::Node::Value(40_u64.into())
    );
    assert!(task.start());
    executor.run_one();
    let mut snapshot = inspect::inspect("state", &task);
    executor.run_one();
    assert_eq!(snapshot.resolve().now_or_never(), Some(()));
    assert_eq!(snapshot.results(), inspect::Node::Value(41_u64.into()));
    assert!(executor.stop(&mut task));
    assert_eq!(task.state(), Some(&42));
    assert_eq!(task.task().runs, 2);
    assert_eq!(task.task().value, 7);
    assert_eq!(
        inspect::update("value", "99", &task).now_or_never(),
        Some(Err(inspect::Error::Immutable))
    );
    assert_eq!(task.task().value, 7);
}

// Test: Update task and state through public mutable inspection in each phase.
// Expected: Valid updates persist, malformed input preserves the old value, and
//       a running update returns its result before resumed work is stopped.
#[test]
fn mutable_inspection_updates_state_and_preserves_parse_errors() {
    let executor = Executor::default();
    let mut task = TaskControl::new(Worker { value: 7, runs: 0 });
    assert_eq!(
        inspect::update("value", "9", &mut task).now_or_never(),
        Some(Ok(9_u64.into()))
    );
    assert_eq!(task.task().value, 9);
    task.insert(&executor, "mutable inspection", 40);
    assert_eq!(
        inspect::update("state", "55", &mut task).now_or_never(),
        Some(Ok(55_u64.into()))
    );
    assert!(matches!(
        inspect::update("state", "not-a-number", &mut task).now_or_never(),
        Some(Err(inspect::Error::Update(_)))
    ));
    assert_eq!(task.state(), Some(&55));
    assert!(task.start());
    executor.run_one();
    let update = inspect::update("value", "23", &mut task);
    executor.run_one();
    assert_eq!(update.now_or_never(), Some(Ok(23_u64.into())));
    assert!(executor.stop(&mut task));
    assert_eq!(task.task().value, 23);
    assert_eq!(task.task().runs, 2);
    assert_eq!(task.state(), Some(&57));
}
