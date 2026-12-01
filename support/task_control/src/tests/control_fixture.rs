// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::AsyncRun;
use crate::Cancelled;
use crate::StopTask;
use crate::TaskControl;
use pal_async::task::Runnable;
use pal_async::task::Schedule;
use pal_async::task::Spawn;
use pal_async::task::TaskMetadata;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;

#[derive(Default)]
struct ReadyQueue(Mutex<VecDeque<Runnable>>);

impl Schedule for ReadyQueue {
    fn schedule(&self, runnable: Runnable) {
        self.0.lock().push_back(runnable);
    }

    fn name(&self) -> Arc<str> {
        "task-control-test".into()
    }
}

#[derive(Default)]
pub(super) struct Executor(Arc<ReadyQueue>);

impl Spawn for Executor {
    fn scheduler(&self, _: &TaskMetadata) -> Arc<dyn Schedule> {
        self.0.clone()
    }
}

impl Executor {
    pub(super) fn run_one(&self) {
        let runnable = self
            .0
            .0
            .lock()
            .pop_front()
            .expect("expected scheduled work");
        runnable.run();
    }

    pub(super) fn stop<T: AsyncRun<S>, S: Send + 'static>(
        &self,
        task: &mut TaskControl<T, S>,
    ) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        let mut stop = pin!(task.stop());
        match stop.as_mut().poll(&mut cx) {
            Poll::Ready(stopped) => stopped,
            Poll::Pending => {
                self.run_one();
                match stop.as_mut().poll(&mut cx) {
                    Poll::Ready(stopped) => stopped,
                    Poll::Pending => panic!("worker failed to return ownership"),
                }
            }
        }
    }
}

impl Drop for Executor {
    fn drop(&mut self) {
        // Dropping a controller schedules destruction of its backing future.
        // Bound cleanup as well, so a broken fixture cannot keep polling forever.
        for _ in 0..8 {
            let Some(runnable) = self.0.0.lock().pop_front() else {
                return;
            };
            runnable.run();
        }
        assert!(self.0.0.lock().is_empty(), "unexpected cleanup work");
    }
}

pub(super) fn check_busy_interruptions() {
    type Hook = Box<dyn FnOnce() + Send>;

    #[derive(Default)]
    struct Progress {
        accepted: Vec<u32>,
        published: Vec<u32>,
    }

    struct Busy {
        work: VecDeque<(u32, Hook)>,
        updates: Vec<u8>,
        activations: Vec<Vec<u8>>,
    }

    impl AsyncRun<Progress> for Busy {
        async fn run(
            &mut self,
            stop: &mut StopTask<'_>,
            state: &mut Progress,
        ) -> Result<(), Cancelled> {
            self.activations.push(self.updates.clone());
            // Every operation is ready in this same poll. The cap fails instead
            // of letting a missing check turn this regression into a CPU spin.
            for _ in 0..4 {
                stop.check()?;
                let (input, hook) = self.work.pop_front().expect("interruption was missed");
                state.accepted.push(input);
                let result = std::future::ready({
                    hook();
                    input * 3
                })
                .await;
                state.published.push(result);
            }
            panic!("busy worker failed to observe a control request");
        }
    }

    let executor = Executor::default();
    let control = Arc::new(Mutex::new(TaskControl::new(Busy {
        work: VecDeque::new(),
        updates: Vec::new(),
        activations: Vec::new(),
    })));
    let weak = Arc::downgrade(&control);
    control.lock().task_mut().work.push_back((
        7,
        Box::new(move || {
            let control = weak.upgrade().unwrap();
            let weak = Arc::downgrade(&control);
            control.lock().update_with(move |worker, state| {
                let state = state.unwrap();
                assert_eq!(state.accepted, [7]);
                assert_eq!(state.published, [21]);
                worker.updates.push(1);
                // Queue another request while the first callback is executing,
                // not merely while both requests are waiting in the same batch.
                weak.upgrade().unwrap().lock().update_with(|worker, state| {
                    assert_eq!(worker.updates, [1]);
                    assert_eq!(state.unwrap().published, [21]);
                    worker.updates.push(2);
                });
            });
        }),
    ));
    for input in [11, 13] {
        let weak = Arc::downgrade(&control);
        control.lock().task_mut().work.push_back((
            input,
            Box::new(move || {
                assert_eq!(
                    weak.upgrade()
                        .unwrap()
                        .lock()
                        .poll_stop(&mut Context::from_waker(Waker::noop())),
                    Poll::Pending
                );
            }),
        ));
    }
    control
        .lock()
        .insert(&executor, "bounded busy worker", Progress::default());
    assert!(control.lock().start());
    assert!(control.lock().start());
    executor.run_one();
    {
        let mut task = control.lock();
        assert!(executor.stop(&mut task));
        assert_eq!(task.task().updates, [1, 2]);
        assert_eq!(task.task().activations, [vec![], vec![1, 2]]);
        assert_eq!(task.state().unwrap().accepted, [7, 11]);
        assert_eq!(task.state().unwrap().published, [21, 33]);
        assert!(!executor.stop(&mut task));
        assert!(task.start());
    }
    executor.run_one();
    {
        let mut task = control.lock();
        assert!(executor.stop(&mut task));
        assert_eq!(task.task().updates, [1, 2]);
        assert_eq!(task.task().activations, [vec![], vec![1, 2], vec![1, 2]]);
        assert_eq!(task.state().unwrap().accepted, [7, 11, 13]);
        assert_eq!(task.state().unwrap().published, [21, 33, 39]);
        let state = task.remove();
        assert_eq!(state.published, [21, 33, 39]);
        assert!(!task.has_state());
    }
}
