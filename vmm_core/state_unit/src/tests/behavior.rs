// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::SavedState;
use super::TestUnit;
use crate::SavedStateUnit;
use crate::StateRequest;
use crate::StateUnit;
use crate::StateUnits;
use crate::run_async_unit;
use crate::run_unit;
use futures::StreamExt;
use futures::task::LocalSpawnExt;
use mesh::payload::Protobuf;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pal_async::task::Spawn;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering;
use test_with_tracing::test;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SavedStateBlob;
use vmcore::save_restore::SavedStateRoot;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Operation {
    Start,
    Stop,
    Reset,
    Save,
    Restore,
}

#[derive(inspect::Inspect)]
struct RecordingUnit {
    #[inspect(skip)]
    name: &'static str,
    #[inspect(skip)]
    calls: Arc<Mutex<Vec<(&'static str, Operation)>>>,
    #[inspect(skip)]
    value: AtomicU32,
}

impl RecordingUnit {
    fn new(name: &'static str, calls: &Arc<Mutex<Vec<(&'static str, Operation)>>>) -> Self {
        Self {
            name,
            calls: calls.clone(),
            value: AtomicU32::new(0),
        }
    }

    fn record(&self, operation: Operation) {
        self.calls.lock().push((self.name, operation));
    }
}

#[derive(Protobuf, SavedStateRoot)]
#[mesh(package = "state_unit.behavior_test")]
struct Value(u32);

impl StateUnit for &RecordingUnit {
    async fn start(&mut self) {
        self.record(Operation::Start);
    }

    async fn stop(&mut self) {
        self.record(Operation::Stop);
    }

    async fn reset(&mut self) -> anyhow::Result<()> {
        self.record(Operation::Reset);
        self.value.store(0, Ordering::Relaxed);
        Ok(())
    }

    async fn save(&mut self) -> Result<Option<SavedStateBlob>, SaveError> {
        self.record(Operation::Save);
        Ok(Some(SavedStateBlob::new(Value(
            self.value.load(Ordering::Relaxed),
        ))))
    }

    async fn restore(&mut self, state: SavedStateBlob) -> Result<(), RestoreError> {
        self.record(Operation::Restore);
        self.value
            .store(state.parse::<Value>()?.0, Ordering::Relaxed);
        Ok(())
    }
}

// Test: Add a dependent while running, then start only newly stopped units.
// Expected: Existing units are not restarted, and a stopped VM stays stopped.
#[async_test]
async fn hot_add_starts_only_new_units(driver: DefaultDriver) {
    let mut units = StateUnits::new();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let unit = RecordingUnit::new("base", &calls);
    let base = units
        .add("base")
        .spawn(&driver, |recv| run_async_unit(unit, recv))
        .unwrap();

    units.start_stopped_units().await;
    assert!(!units.is_running());
    assert!(calls.lock().is_empty());
    units.start().await;
    assert!(units.is_running());
    let unit = RecordingUnit::new("added", &calls);
    let added = units
        .add("added")
        .depends_on(base.handle())
        .spawn(&driver, |recv| run_async_unit(unit, recv))
        .unwrap();

    units.start_stopped_units().await;
    units.start().await;
    assert_eq!(
        *calls.lock(),
        [("base", Operation::Start), ("added", Operation::Start)]
    );
    units.stop().await;
    units.start_stopped_units().await;
    assert!(!units.is_running());
    assert_eq!(
        *calls.lock(),
        [
            ("base", Operation::Start),
            ("added", Operation::Start),
            ("added", Operation::Stop),
            ("base", Operation::Stop),
        ]
    );

    added.remove().await;
    base.remove().await;
}

// Test: Reset, restore and save a unit served by the shared-reference runner.
// Expected: Each operation is routed once, and saved values reflect restore/reset.
#[async_test]
async fn async_runner_routes_saved_state(driver: DefaultDriver) {
    let mut units = StateUnits::new();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let unit = RecordingUnit::new("device", &calls);
    let worker = units
        .add("device")
        .spawn(&driver, |recv| run_async_unit(unit, recv))
        .unwrap();
    units
        .restore(vec![SavedStateUnit {
            name: "device".into(),
            state: SavedStateBlob::new(Value(41)),
        }])
        .await
        .unwrap();
    let saved = units.save().await.unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].name, "device");
    assert_eq!(saved[0].state.parse::<Value>().unwrap().0, 41);
    units.reset().await.unwrap();
    let saved = units.save().await.unwrap();
    assert_eq!(saved[0].state.parse::<Value>().unwrap().0, 0);
    assert_eq!(
        *calls.lock(),
        [
            ("device", Operation::Restore),
            ("device", Operation::Save),
            ("device", Operation::Reset),
            ("device", Operation::Save),
        ]
    );
    worker.remove().await;
}

// Test: Restore a list containing both duplicate and unknown unit names.
// Expected: Both errors identify their units, no state changes, and retry is allowed.
#[async_test]
async fn invalid_restore_names_do_not_dispatch_or_consume_eligibility(driver: DefaultDriver) {
    let mut units = StateUnits::new();
    let _worker = units
        .add("device")
        .spawn(&driver, |recv| {
            run_unit(
                TestUnit {
                    value: Arc::new(true.into()),
                    support_saved_state: true,
                    ..Default::default()
                },
                recv,
            )
        })
        .unwrap();
    let state = |name: &str| SavedStateUnit {
        name: name.into(),
        state: SavedStateBlob::new(SavedState(false)),
    };
    let err = units
        .restore(vec![state("device"), state("device"), state("missing")])
        .await
        .unwrap_err();
    let message = format!("{:#}", anyhow::Error::new(err));
    for expected in [
        "restore failed",
        "device",
        "duplicate unit name",
        "missing",
        "unknown unit name",
    ] {
        assert!(message.contains(expected), "{message}");
    }
    let saved = units.save().await.unwrap();
    assert!(saved[0].state.parse::<SavedState>().unwrap().0);
    units.restore(vec![state("device")]).await.unwrap();
    let saved = units.save().await.unwrap();
    assert!(!saved[0].state.parse::<SavedState>().unwrap().0);
}

// Test: Register the same name twice, remove the original, then reuse its name.
// Expected: The duplicate is rejected without replacing the original saved state.
#[async_test]
async fn duplicate_registration_preserves_original_and_allows_later_reuse(driver: DefaultDriver) {
    let mut units = StateUnits::new();
    let original = units
        .add("device")
        .spawn(&driver, |recv| {
            run_unit(
                TestUnit {
                    value: Arc::new(true.into()),
                    support_saved_state: true,
                    ..Default::default()
                },
                recv,
            )
        })
        .unwrap();
    let err = units.add("device").build(mesh::channel().0).unwrap_err();
    assert_eq!(err.to_string(), "state unit name device is in use");
    let saved = units.save().await.unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].name, "device");
    assert!(saved[0].state.parse::<SavedState>().unwrap().0);

    original.remove().await;
    let replacement = units
        .add("device")
        .spawn(&driver, |recv| {
            run_unit(
                TestUnit {
                    support_saved_state: true,
                    ..Default::default()
                },
                recv,
            )
        })
        .unwrap();
    let saved = units.save().await.unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].name, "device");
    assert!(!saved[0].state.parse::<SavedState>().unwrap().0);
    replacement.remove().await;
}

// Test: Detach a registration handle, then transition and save the unit.
// Expected: Detaching keeps the unit registered until the whole set is dropped.
#[async_test]
async fn detached_unit_still_receives_transitions(driver: DefaultDriver) {
    let mut units = StateUnits::new();
    let (send, recv) = mesh::channel();
    let handle = units.add("detached").build(send).unwrap();
    let task = driver.spawn("detached-state-unit", async move {
        run_unit(
            TestUnit {
                support_saved_state: true,
                ..Default::default()
            },
            recv,
        )
        .await
    });
    handle.detach();
    units.start().await;
    units.stop().await;
    let saved = units.save().await.unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].name, "detached");
    assert!(!saved[0].state.parse::<SavedState>().unwrap().0);
    assert!(units.add("detached").build(mesh::channel().0).is_err());
    drop(units);
    task.await;
}

// Test: Remove a dependency after it receives Start but before it replies.
// Expected: The canceled reply does not fail the transition or strand its dependent.
#[async_test]
async fn removal_during_transition_does_not_strand_dependents(driver: DefaultDriver) {
    let mut units = StateUnits::new();
    let (send, mut recv) = mesh::channel();
    let removed = units.add("removed").build(send).unwrap();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let unit = RecordingUnit::new("survivor", &calls);
    let survivor = units
        .add("survivor")
        .depends_on(&removed)
        .spawn(&driver, |recv| run_async_unit(unit, recv))
        .unwrap();
    futures::join!(units.start(), async move {
        let Some(StateRequest::Start(rpc)) = recv.next().await else {
            panic!("expected start request");
        };
        removed.remove();
        drop(rpc);
    });
    assert!(units.is_running());
    assert_eq!(*calls.lock(), [("survivor", Operation::Start)]);
    units.stop().await;
    let saved = units.save().await.unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].name, "survivor");
    assert_eq!(saved[0].state.parse::<Value>().unwrap().0, 0);
    survivor.remove().await;
}

// Test: Start and stop a diamond dependency graph while withholding each arm's
//       reply in turn, rather than treating dispatch as completed transition.
// Expected: The middle units can run concurrently; the final unit waits for
//       both replies in either order, with all edges reversed during stop.
#[test]
fn diamond_transitions_wait_for_both_completed_arms() {
    let mut units = StateUnits::new();
    let mut pool = futures::executor::LocalPool::new();
    let (send, base_recv) = mesh::channel();
    let base = units.add("base").build(send).unwrap();
    let (send, left_recv) = mesh::channel();
    let left = units.add("left").depends_on(&base).build(send).unwrap();
    let (send, right_recv) = mesh::channel();
    let right = units.add("right").depends_on(&base).build(send).unwrap();
    let (send, leaf_recv) = mesh::channel();
    let _leaf = units
        .add("leaf")
        .depends_on(&left)
        .depends_on(&right)
        .build(send)
        .unwrap();
    let mut receivers = [base_recv, left_recv, right_recv, leaf_recv];

    for first_arm in [1, 2] {
        for (operation, first, last) in [(Operation::Start, 0, 3), (Operation::Stop, 3, 0)] {
            let accept = |request| match (operation, request) {
                (Operation::Start, StateRequest::Start(rpc))
                | (Operation::Stop, StateRequest::Stop(rpc)) => rpc,
                (_, request) => panic!("unexpected transition request: {request:?}"),
            };
            let transition = pool
                .spawner()
                .spawn_local_with_handle(async move {
                    match operation {
                        Operation::Start => units.start().await,
                        Operation::Stop => units.stop().await,
                        _ => unreachable!(),
                    }
                    units
                })
                .unwrap();
            pool.run_until_stalled();
            let first = accept(receivers[first].try_recv().unwrap());
            for index in [1, 2, last] {
                assert!(receivers[index].try_recv().is_err());
            }

            first.complete(());
            pool.run_until_stalled();
            let first_arm_reply = accept(receivers[first_arm].try_recv().unwrap());
            let other_arm_reply = accept(receivers[3 - first_arm].try_recv().unwrap());
            assert!(receivers[last].try_recv().is_err());

            first_arm_reply.complete(());
            pool.run_until_stalled();
            assert!(receivers[last].try_recv().is_err());
            other_arm_reply.complete(());
            pool.run_until_stalled();
            accept(receivers[last].try_recv().unwrap()).complete(());
            units = pool.run_until(transition);
            for receiver in &mut receivers {
                assert!(receiver.try_recv().is_err(), "duplicate transition");
            }
        }
    }
    assert!(!units.is_running());
}

// Test: Register each dependency edge twice through both builder directions.
// Expected: Every unit starts once in dependency order and stops in reverse.
#[async_test]
async fn test_duplicate_dependency_edges(driver: DefaultDriver) {
    let mut units = StateUnits::new();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let a = units
        .add("a")
        .spawn(&driver, |recv| {
            run_async_unit(RecordingUnit::new("a", &calls), recv)
        })
        .unwrap();
    let _b = units
        .add("b")
        .depends_on(a.handle())
        .depends_on(a.handle())
        .spawn(&driver, |recv| {
            run_async_unit(RecordingUnit::new("b", &calls), recv)
        })
        .unwrap();
    let _c = units
        .add("c")
        .dependency_of(a.handle())
        .dependency_of(a.handle())
        .spawn(&driver, |recv| {
            run_async_unit(RecordingUnit::new("c", &calls), recv)
        })
        .unwrap();
    units.start().await;
    units.stop().await;
    assert_eq!(
        *calls.lock(),
        [
            ("c", Operation::Start),
            ("a", Operation::Start),
            ("b", Operation::Start),
            ("b", Operation::Stop),
            ("a", Operation::Stop),
            ("c", Operation::Stop),
        ]
    );
}

// Test: Remove a middle unit with edges in both directions, then its dependency.
// Expected: Remaining edges still order callbacks; removal leaves no stranded
//       transitions, removed callbacks or saved state, including an empty set.
#[async_test]
async fn test_remove_prunes_dependency_edges(driver: DefaultDriver) {
    let mut units = StateUnits::new();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let a = units
        .add("a")
        .spawn(&driver, |recv| {
            run_async_unit(RecordingUnit::new("a", &calls), recv)
        })
        .unwrap();
    let b = units
        .add("b")
        .depends_on(a.handle())
        .spawn(&driver, |recv| {
            run_async_unit(RecordingUnit::new("b", &calls), recv)
        })
        .unwrap();
    let c = units
        .add("c")
        .depends_on(a.handle())
        .depends_on(b.handle())
        .spawn(&driver, |recv| {
            run_async_unit(RecordingUnit::new("c", &calls), recv)
        })
        .unwrap();
    b.remove().await;
    units.start().await;
    units.stop().await;
    assert_eq!(
        std::mem::take(&mut *calls.lock()),
        [
            ("a", Operation::Start),
            ("c", Operation::Start),
            ("c", Operation::Stop),
            ("a", Operation::Stop),
        ]
    );
    let saved = units.save().await.unwrap();
    assert_eq!(
        saved
            .iter()
            .map(|unit| unit.name.as_str())
            .collect::<Vec<_>>(),
        ["a", "c"]
    );
    calls.lock().clear();
    a.remove().await;
    units.start().await;
    units.stop().await;
    assert_eq!(
        std::mem::take(&mut *calls.lock()),
        [("c", Operation::Start), ("c", Operation::Stop)]
    );
    c.remove().await;
    units.start().await;
    units.stop().await;
    assert!(units.save().await.unwrap().is_empty());
    assert!(calls.lock().is_empty());
}

#[derive(Debug, PartialEq, Eq, Protobuf, SavedStateRoot)]
#[mesh(package = "state_unit.behavior_test")]
struct Bytes {
    #[mesh(1)]
    bytes: Vec<u8>,
    #[mesh(2)]
    marker: u32,
}

#[derive(inspect::InspectMut)]
struct ByteUnit {
    #[inspect(skip)]
    bytes: Vec<u8>,
    marker: u32,
}

impl StateUnit for ByteUnit {
    async fn start(&mut self) {}
    async fn stop(&mut self) {}

    async fn reset(&mut self) -> anyhow::Result<()> {
        self.bytes.clear();
        self.marker = 0;
        Ok(())
    }

    async fn save(&mut self) -> Result<Option<SavedStateBlob>, SaveError> {
        Ok(Some(SavedStateBlob::new(Bytes {
            bytes: self.bytes.clone(),
            marker: self.marker,
        })))
    }

    async fn restore(&mut self, state: SavedStateBlob) -> Result<(), RestoreError> {
        let state = state.parse::<Bytes>()?;
        self.bytes = state.bytes;
        self.marker = state.marker;
        Ok(())
    }
}

// Test: Restore one named byte payload into a fresh set, then reset and restore
//       a source snapshot into the same destination with reversed registration.
// Expected: Omitted peers are untouched; reset clears state and subsequent
//       restore preserves every byte and boundary marker under the right name.
#[async_test]
async fn partial_restore_preserves_peer_and_reuses_reset_destination(driver: DefaultDriver) {
    let mut source = StateUnits::new();
    let mut destination = StateUnits::new();
    let mut workers = Vec::new();
    for (units, states) in [
        (
            &source,
            [
                ("target", vec![0, 1, 127, 128, 255], u32::MAX),
                ("peer", vec![255, 0, 128, 1], 128),
            ],
        ),
        (
            &destination,
            [("peer", vec![9, 8, 7], 7), ("target", vec![6, 5], 5)],
        ),
    ] {
        for (name, bytes, marker) in states {
            workers.push(
                units
                    .add(name)
                    .spawn(&driver, |recv| run_unit(ByteUnit { bytes, marker }, recv))
                    .unwrap(),
            );
        }
    }
    let snapshot = source.save().await.unwrap();
    destination
        .restore(vec![SavedStateUnit {
            name: "target".into(),
            state: SavedStateBlob::new(Bytes {
                bytes: vec![0, 255, 0, 128],
                marker: 0,
            }),
        }])
        .await
        .unwrap();
    let read = |saved: Vec<SavedStateUnit>| {
        saved
            .into_iter()
            .map(|unit| (unit.name, unit.state.parse::<Bytes>().unwrap()))
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    assert_eq!(
        read(destination.save().await.unwrap()),
        [
            (
                "peer".into(),
                Bytes {
                    bytes: vec![9, 8, 7],
                    marker: 7
                }
            ),
            (
                "target".into(),
                Bytes {
                    bytes: vec![0, 255, 0, 128],
                    marker: 0
                }
            ),
        ]
        .into()
    );
    destination.reset().await.unwrap();
    let reset = read(destination.save().await.unwrap());
    assert_eq!(reset.len(), 2);
    for name in ["target", "peer"] {
        assert_eq!(
            reset[name],
            Bytes {
                bytes: vec![],
                marker: 0
            }
        );
    }
    destination.restore(snapshot).await.unwrap();
    assert_eq!(
        read(destination.save().await.unwrap()),
        [
            (
                "target".into(),
                Bytes {
                    bytes: vec![0, 1, 127, 128, 255],
                    marker: u32::MAX
                }
            ),
            (
                "peer".into(),
                Bytes {
                    bytes: vec![255, 0, 128, 1],
                    marker: 128
                }
            ),
        ]
        .into()
    );
    for worker in workers {
        worker.remove().await;
    }
}
