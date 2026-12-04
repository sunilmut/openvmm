// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::Worker;
use crate::WorkerEvent;
use crate::WorkerId;
use crate::WorkerRpc;
use crate::worker_host;
use futures::StreamExt;
use futures::executor::block_on;
use futures::stream::FusedStream;
use mesh::MeshPayload;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pal_async::task::Spawn;
use test_with_tracing::test;

#[derive(MeshPayload)]
struct SavedWorker {
    value: u64,
    started: mesh::Sender<(u8, u64)>,
}

struct StatefulWorker<const VERSION: u8>(SavedWorker);

impl<const VERSION: u8> Worker for StatefulWorker<VERSION> {
    type Parameters = SavedWorker;
    type State = SavedWorker;
    const ID: WorkerId<Self::Parameters> = WorkerId::new("stateful");

    fn new(parameters: Self::Parameters) -> anyhow::Result<Self> {
        Ok(Self(parameters))
    }

    fn restart(state: Self::State) -> anyhow::Result<Self> {
        Ok(Self(state))
    }

    fn run(self, mut recv: mesh::Receiver<WorkerRpc<Self::State>>) -> anyhow::Result<()> {
        self.0.started.send((VERSION, self.0.value));
        block_on(async {
            match recv.recv().await {
                Ok(WorkerRpc::Stop) | Err(_) => {}
                Ok(WorkerRpc::Restart(rpc)) => {
                    rpc.complete(Ok(self.0));
                }
                Ok(WorkerRpc::Inspect(_)) => unreachable!("tests do not request inspection"),
            }
            Ok(())
        })
    }
}

crate::runnable_workers! {
    OriginalWorkers {
        StatefulWorker<1>,
    }
}

crate::runnable_workers! {
    ReplacementWorkers {
        StatefulWorker<2>,
    }
}

// Test: Migrate a worker twice between different host implementations by name.
// Expected: The same handle follows the replacement, retaining high-bit state
//       and its observation channel, while a peer on the original host survives.
#[async_test]
async fn restart_preserves_state_and_routes_to_the_destination(driver: DefaultDriver) {
    let (source, source_runner) = worker_host();
    let source_task = driver.spawn("source", source_runner.run(OriginalWorkers));
    let (destination, destination_runner) = worker_host();
    let destination_task = driver.spawn("destination", destination_runner.run(ReplacementWorkers));
    let (started, mut observations) = mesh::channel();
    let value = u64::MAX - 0x1234;
    let mut worker = source
        .launch_worker(StatefulWorker::<1>::ID, SavedWorker { value, started })
        .await
        .unwrap();
    assert_eq!(observations.recv().await.unwrap(), (1, value));

    let (started, mut peer_observations) = mesh::channel();
    let mut peer = source
        .launch_worker(StatefulWorker::<1>::ID, SavedWorker { value: 17, started })
        .await
        .unwrap();
    assert_eq!(peer_observations.recv().await.unwrap(), (1, 17));

    for (host, version) in [(&destination, 2), (&source, 1)] {
        worker.restart(host);
        assert!(matches!(worker.next().await, Some(WorkerEvent::Started)));
        assert_eq!(observations.recv().await.unwrap(), (version, value));
        assert!(!worker.is_terminated());
        assert!(futures::poll!(peer.next()).is_pending());
        assert!(matches!(
            peer_observations.try_recv(),
            Err(mesh::TryRecvError::Empty)
        ));
    }

    worker.stop();
    assert!(matches!(worker.next().await, Some(WorkerEvent::Stopped)));
    worker.join().await.unwrap();
    assert!(worker.is_terminated());
    assert!(observations.recv().await.is_err());

    peer.stop();
    assert!(matches!(peer.next().await, Some(WorkerEvent::Stopped)));
    peer.join().await.unwrap();
    assert!(peer.is_terminated());
    assert!(peer_observations.recv().await.is_err());
    drop(source);
    drop(destination);
    source_task.await;
    destination_task.await;
}

// Test: Start and launch through a host whose runner has already been dropped.
// Expected: No Started event is fabricated; launch returns an error, and the
//       asynchronous start handle closes and remains a terminated stream.
#[test]
fn closed_host_cannot_report_a_successful_launch() {
    block_on(async {
        let (host, runner) = worker_host();
        drop(runner);
        let (started, mut observations) = mesh::channel();
        let error = host
            .launch_worker(StatefulWorker::<1>::ID, SavedWorker { value: 1, started })
            .await
            .expect_err("closed host must reject launch");
        assert!(format!("{error:#}").contains("failed to launch worker"));
        assert!(observations.recv().await.is_err());

        let (started, mut observations) = mesh::channel();
        let mut worker = host
            .start_worker(StatefulWorker::<1>::ID, SavedWorker { value: 2, started })
            .unwrap();
        assert!(worker.next().await.is_none());
        assert!(worker.is_terminated());
        worker.join().await.unwrap();
        assert!(worker.next().await.is_none());
        assert!(observations.recv().await.is_err());
    });
}
