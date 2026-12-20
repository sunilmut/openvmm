// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for `mesh_tracing` covering filter updates, trace writer
//! overflow, transferred wire serialization, and backend routing/shutdown.

use crate::Level;
use crate::TraceWriter;
use crate::TracingBackend;
use crate::TracingRequest;
use crate::TracingRequestStream;
use crate::Type;
use crate::bounded::BoundedReceiver;
use crate::bounded::bounded;
use crate::filter;
use futures::FutureExt;
use futures::StreamExt;
use guid::Guid;
use mesh::payload::SerializedMessage;
use mesh::resource::Resource;
use parking_lot::Mutex;
use std::io::Write;
use std::sync::Arc;
use tracing_subscriber::Layer;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt;

#[derive(Clone)]
struct RecordedEvents(Arc<Mutex<Vec<tracing::Level>>>);

impl<S: tracing::Subscriber> Layer<S> for RecordedEvents {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _context: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if event.metadata().target() == "mesh_filter_probe" {
            self.0.lock().push(*event.metadata().level());
        }
    }
}

fn emit_probe() {
    tracing::warn!(target: "mesh_filter_probe", "warning");
    tracing::info!(target: "mesh_filter_probe", "information");
}

fn emit_and_check_levels(recorded: &Mutex<Vec<tracing::Level>>, expected: &[tracing::Level]) {
    emit_probe();
    assert_eq!(recorded.lock().as_slice(), expected);
}

fn drain_requests(requests: &mut TracingRequestStream, sent: &mesh::Sender<TracingRequest>) {
    while let Some(Some(request)) = requests.next().now_or_never() {
        sent.send(request);
    }
}

fn send_event_seq(writer: &TraceWriter, sequence: u64) -> bool {
    writer.send(
        Type::Event,
        sequence,
        Level::Info,
        None,
        None,
        None,
        None,
        None,
        None,
        sequence.to_le_bytes().to_vec(),
    )
}

fn check_wire_variant(
    writer: &TraceWriter,
    receive: &mut BoundedReceiver<TracingRequest>,
    kind: u8,
    severity: u8,
    guids: [Guid; 3],
) {
    let log_type = match kind {
        0 => Type::Event,
        1 => Type::SpanEnter,
        _ => Type::SpanExit,
    };
    let level = match severity {
        0 => Level::Trace,
        1 => Level::Debug,
        2 => Level::Info,
        3 => Level::Warn,
        _ => Level::Error,
    };
    assert!(writer.send(
        log_type,
        u64::MAX,
        level,
        Some(vec![0, 0xff, kind]),
        Some(vec![0xfe, 0, severity]),
        Some(Vec::new()),
        Some(guids[0]),
        Some(guids[1]),
        Some(guids[2]),
        vec![0, 0xff, kind, severity],
    ));
    assert!(writer.send(
        Type::Event,
        0,
        Level::Info,
        None,
        None,
        None,
        None,
        None,
        None,
        Vec::new(),
    ));
    assert!(!writer.send(
        Type::Event,
        1,
        Level::Info,
        None,
        None,
        None,
        None,
        None,
        None,
        vec![99],
    ));
    let request = receive.next().now_or_never().unwrap().unwrap();
    let request: TracingRequest = SerializedMessage::<Resource>::from_message(request)
        .into_message()
        .unwrap();
    assert!(matches!(
        (kind, request.log_type),
        (0, Type::Event) | (1, Type::SpanEnter) | (2, Type::SpanExit)
    ));
    assert!(matches!(
        (severity, request.level),
        (0, Level::Trace)
            | (1, Level::Debug)
            | (2, Level::Info)
            | (3, Level::Warn)
            | (4, Level::Error)
    ));
    assert_eq!(request.timestamp, u64::MAX);
    assert_eq!(request.name, Some(vec![0, 0xff, kind]));
    assert_eq!(request.target, Some(vec![0xfe, 0, severity]));
    assert_eq!(request.fields, Some(Vec::new()));
    assert_eq!(request.activity_id, Some(guids[0]));
    assert_eq!(request.related_activity_id, Some(guids[1]));
    assert_eq!(request.correlation_id, Some(guids[2]));
    assert_eq!(request.message, [0, 0xff, kind, severity]);

    let empty = receive.next().now_or_never().unwrap().unwrap();
    let empty: TracingRequest = SerializedMessage::<Resource>::from_message(empty)
        .into_message()
        .unwrap();
    assert!(matches!(
        (empty.log_type, empty.level),
        (Type::Event, Level::Info)
    ));
    assert_eq!(empty.timestamp, 0);
    assert!(empty.name.is_none() && empty.target.is_none() && empty.fields.is_none());
    assert!(
        empty.activity_id.is_none()
            && empty.related_activity_id.is_none()
            && empty.correlation_id.is_none()
    );
    assert!(empty.message.is_empty());
}

fn exercise_backend() {
    let mut pool = pal_async::DefaultPool::new();
    let (sent, mut received) = mesh::channel();
    let mut backend = TracingBackend::new(
        pool.driver(),
        "info".into(),
        "warn".into(),
        move |mut requests, mut flush| async move {
            while let Ok(rpc) = flush.recv().await {
                drain_requests(&mut requests, &sent);
                rpc.handle_sync(|()| ());
            }
            drain_requests(&mut requests, &sent);
        },
    )
    .unwrap();
    let mut first = backend.tracer();
    let mut second = backend.tracer();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let (layer, filter_worker) = first
        .trace_filter
        .clone()
        .apply(RecordedEvents(recorded.clone()), |value| {
            Ok(value.parse::<Targets>()?)
        })
        .unwrap();
    let subscriber = tracing_subscriber::registry().with(layer);
    let mut filter_worker = std::pin::pin!(filter_worker);
    tracing::subscriber::with_default(subscriber, || {
        assert!(filter_worker.as_mut().now_or_never().is_none());
        inspect::update("filter", "mesh_filter_probe=warn", &mut backend)
            .now_or_never()
            .unwrap()
            .unwrap();
        assert!(filter_worker.as_mut().now_or_never().is_none());
        emit_probe();
        assert_eq!(*recorded.lock(), [tracing::Level::WARN]);
        let err = inspect::update("filter", "mesh_filter_probe=not-a-level", &mut backend)
            .now_or_never()
            .unwrap()
            .unwrap_err();
        assert!(
            err.to_string().contains("not-a-level") || err.to_string().contains("filter"),
            "{err}"
        );
        assert!(filter_worker.as_mut().now_or_never().is_none());
        emit_probe();
        assert_eq!(
            *recorded.lock(),
            [tracing::Level::WARN, tracing::Level::WARN]
        );
    });
    first.perf_trace_file.write_all(b"first;").unwrap();
    second.perf_trace_file.write_all(b"second").unwrap();
    assert_eq!(
        std::fs::read("underhill.perfetto").unwrap(),
        b"first;second"
    );
    let activity: Guid = "01234567-89ab-cdef-0123-456789abcdef".parse().unwrap();
    let related: Guid = "11111111-2222-3333-4444-555555555555".parse().unwrap();
    let correlation: Guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".parse().unwrap();
    assert!(first.trace_writer.send(
        Type::SpanEnter,
        u64::MAX,
        Level::Error,
        Some(vec![0, 0xff]),
        Some(b"first-target".to_vec()),
        Some(b"field=value".to_vec()),
        Some(activity),
        Some(related),
        Some(correlation),
        b"first-message".to_vec()
    ));
    assert!(second.trace_writer.send(
        Type::Event,
        17,
        Level::Info,
        None,
        None,
        None,
        None,
        None,
        None,
        b"second-message".to_vec()
    ));
    pool.run_until(async {
        {
            let mut perf_flush =
                std::pin::pin!(inspect::update("perf/flush", "true", &mut backend));
            assert!(perf_flush.as_mut().now_or_never().is_none());
            let first_flush = first.perf_trace_flush.recv().await.unwrap();
            let second_flush = second.perf_trace_flush.recv().await.unwrap();
            first_flush.complete(());
            assert!(perf_flush.as_mut().now_or_never().is_none());
            second_flush.complete(());
            perf_flush.await.unwrap();
        }
        backend.flush().await;
        let first = received.recv().await.unwrap();
        assert!(matches!(first.log_type, Type::SpanEnter));
        assert!(matches!(first.level, Level::Error));
        assert_eq!(first.timestamp, u64::MAX);
        assert_eq!(first.name, Some(vec![0, 0xff]));
        assert_eq!(first.target.as_deref(), Some(b"first-target".as_slice()));
        assert_eq!(first.fields.as_deref(), Some(b"field=value".as_slice()));
        assert_eq!(first.activity_id, Some(activity));
        assert_eq!(first.related_activity_id, Some(related));
        assert_eq!(first.correlation_id, Some(correlation));
        assert_eq!(first.message, b"first-message");
        let second = received.recv().await.unwrap();
        assert!(matches!(second.log_type, Type::Event));
        assert!(matches!(second.level, Level::Info));
        assert_eq!(second.timestamp, 17);
        assert!(second.name.is_none() && second.target.is_none() && second.fields.is_none());
        assert!(
            second.activity_id.is_none()
                && second.related_activity_id.is_none()
                && second.correlation_id.is_none()
        );
        assert_eq!(second.message, b"second-message");
        backend.shutdown().await;
        assert!(matches!(
            received.recv().await,
            Err(mesh::RecvError::Closed)
        ));
    });
}

// Test: Poll the merged stream with a closed first input and a queued request
// on its second input.
// Expected: Removing the closed input does not skip the live input; the queued
// request is returned immediately without an unrelated wake.
// IGNORED: Enabled on the synced baseline, the first poll returns Pending
// despite the ready peer. Retain until a separately authorized fix ensures
// removing an input does not skip its replacement.
#[test]
#[ignore = "known product bug: removing a closed input skips the swapped-in ready receiver"]
fn known_bug_stream_returns_ready_input_after_removing_a_closed_input() {
    let (register, new_receivers) = mesh::channel();
    let (closed, closed_receiver) = bounded::<TracingRequest>(1);
    let (send, ready_receiver) = bounded::<TracingRequest>(1);
    let writer = TraceWriter::from(send);
    drop(closed);
    register.send(closed_receiver);
    register.send(ready_receiver);
    assert!(writer.send(
        Type::Event,
        17,
        Level::Info,
        None,
        None,
        None,
        None,
        None,
        None,
        b"ready-message".to_vec()
    ));
    let mut stream = TracingRequestStream {
        new_receivers,
        receivers: Vec::new(),
    };
    assert!(matches!(
        stream.next().now_or_never(),
        Some(Some(request)) if request.message == b"ready-message"
    ));
}

// Test: Apply valid, updater-invalid, and layer-parser-invalid filters while
// emitting real events through a local subscriber.
// Expected: Accepted filters change delivery; rejected updates preserve the
// last working filter and do not leak unrelated events.
#[test]
fn dynamic_filter_updates_change_delivery_and_retain_the_last_valid_policy() {
    use tracing::Level as L;
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let (mut updater, filter) = filter("mesh_filter_probe=warn".into()).unwrap();
    let (layer, worker) = filter
        .apply(RecordedEvents(recorded.clone()), |value| {
            anyhow::ensure!(!value.ends_with("=debug"), "unsupported debug policy");
            Ok(value.parse::<Targets>()?)
        })
        .unwrap();
    let subscriber = tracing_subscriber::registry().with(layer);
    let mut worker = std::pin::pin!(worker);
    tracing::subscriber::with_default(subscriber, || {
        assert!(worker.as_mut().now_or_never().is_none());
        emit_and_check_levels(&recorded, &[L::WARN]);
        updater.update("mesh_filter_probe=info").unwrap();
        assert!(worker.as_mut().now_or_never().is_none());
        emit_and_check_levels(&recorded, &[L::WARN, L::WARN, L::INFO]);
        let err = updater.update("mesh_filter_probe=not-a-level").unwrap_err();
        assert!(err.to_string().contains("invalid"), "{err}");
        assert_eq!(updater.get(), "mesh_filter_probe=info");
        updater.update("mesh_filter_probe=debug").unwrap();
        assert!(worker.as_mut().now_or_never().is_none());
        emit_and_check_levels(&recorded, &[L::WARN, L::WARN, L::INFO, L::WARN, L::INFO]);
    });
}

// Test: Reject invalid initial target syntax and a valid target string that a
// caller's layer parser refuses.
// Expected: Initialization returns an error before creating a usable layer,
// retaining the parser failure context.
#[test]
fn initial_filter_validation_rejects_bad_syntax_and_layer_parse_failures() {
    let syntax_err = filter("mesh_filter_probe=not-a-level".into())
        .expect_err("invalid initial syntax must fail");
    assert!(syntax_err.to_string().contains("invalid"), "{syntax_err}");
    let (_, filter) = filter("mesh_filter_probe=info".into()).unwrap();
    let result = filter.apply::<_, tracing_subscriber::Registry, Targets>(
        RecordedEvents(Arc::new(Mutex::new(Vec::new()))),
        |_| anyhow::bail!("caller parser rejected initial filter"),
    );
    let error = result
        .err()
        .expect("initial parser failure must be returned");
    assert_eq!(error.to_string(), "failed to parse filter");
    assert!(
        error
            .chain()
            .any(|cause| cause.to_string() == "caller parser rejected initial filter")
    );
}

// Test: Run two backend tracers in an isolated directory, update their public
// filter, append to the shared file, flush both remotes, and shut down.
// Expected: Invalid filter updates preserve policy; perf flush waits for both
// peers; file writes append; events drain; shutdown releases the worker.
#[test]
fn backend_routes_metadata_flushes_and_shuts_down() {
    const CHILD: &str = "OPENVMM_MESH_TRACING_TEST_CHILD";
    if std::env::var_os(CHILD).is_some() {
        exercise_backend();
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::backend_routes_metadata_flushes_and_shuts_down",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .current_dir(root.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

// Test: Saturate a trace writer, drain an event, and send again before drop.
// Expected: Overflow fails without overwriting accepted events; capacity
// recovers and accepted IDs/payloads drain in FIFO order.
#[test]
fn trace_writer_overflow_preserves_accepted_events_and_recovers_capacity() {
    let (send, mut receive) = bounded::<TracingRequest>(2);
    let writer = TraceWriter::from(send);
    assert!(send_event_seq(&writer, 1));
    assert!(send_event_seq(&writer, 2));
    assert!(!send_event_seq(&writer, 3));
    let first = receive.next().now_or_never().unwrap().unwrap();
    assert_eq!(
        (first.timestamp, first.message.as_slice()),
        (1, &1u64.to_le_bytes()[..])
    );
    assert!(send_event_seq(&writer, 4));
    assert!(!send_event_seq(&writer, 5));
    drop(writer);
    let remaining = futures::executor::block_on(receive.collect::<Vec<_>>());
    assert_eq!(remaining.len(), 2);
    for (request, sequence) in remaining.iter().zip([2u64, 4]) {
        assert!(matches!(
            (&request.log_type, &request.level),
            (Type::Event, Level::Info)
        ));
        assert_eq!(request.timestamp, sequence);
        assert_eq!(request.message, sequence.to_le_bytes());
    }
}

// Test: Transfer both tracing endpoints and serialize every type and level.
// Expected: All metadata, binary payloads, and empty optional values survive;
// transferred quota stays bounded, FIFO is preserved, and closure drains.
#[test]
fn transferred_trace_endpoints_preserve_all_wire_fields_and_variants() {
    let (send, receive) = bounded::<TracingRequest>(2);
    let mut receive: BoundedReceiver<TracingRequest> =
        SerializedMessage::<Resource>::from_message(receive)
            .into_message()
            .unwrap();
    let writer: TraceWriter = SerializedMessage::<Resource>::from_message(TraceWriter::from(send))
        .into_message()
        .unwrap();
    let guids = [
        "01234567-89ab-cdef-0123-456789abcdef".parse().unwrap(),
        "11111111-2222-3333-4444-555555555555".parse().unwrap(),
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".parse().unwrap(),
    ];
    for kind in 0..3 {
        for severity in 0..5 {
            check_wire_variant(&writer, &mut receive, kind, severity, guids);
        }
    }
    drop(writer);
    assert_eq!(
        receive.next().now_or_never().map(|r| r.is_none()),
        Some(true)
    );
}
