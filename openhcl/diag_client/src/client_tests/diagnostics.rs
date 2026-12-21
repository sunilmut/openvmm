// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Inspection, update, PID lookup, call abandonment, and stream tests.

use super::*;
use inspect::Entry;
use inspect::SensitivityLevel;
use inspect::Value;
use inspect_proto::InspectService;
use pal_async::async_test;
use test_with_tracing::test;

fn entry(name: &str, node: Node) -> Entry {
    Entry {
        name: name.to_owned(),
        node,
        sensitivity: SensitivityLevel::Safe,
    }
}

fn sample_inspect_node() -> Node {
    Node::Dir(vec![
        entry("counter", Node::Value(Value::counter(u64::MAX))),
        Entry {
            name: "nested".into(),
            sensitivity: SensitivityLevel::Sensitive,
            node: Node::Dir(vec![
                entry("text", Node::Value(Value::new("diagnostic\0text"))),
                entry("pending", Node::Unevaluated),
                entry("failed", Node::Failed(inspect::Error::Unresolved)),
            ]),
        },
    ])
}

fn process_entry(pid: &str, name: &str) -> Entry {
    entry(
        pid,
        Node::Dir(vec![entry("name", Node::Value(Value::new(name)))]),
    )
}

fn process_lookup_cases() -> Vec<(Node, Result<i32, &'static str>)> {
    vec![
        (
            Node::Dir(vec![
                process_entry("11", "worker-helper"),
                process_entry("73", "worker"),
            ]),
            Ok(73),
        ),
        (Node::Unevaluated, Err("Hosts node is not a dir")),
        (
            Node::Dir(vec![entry("73", Node::Unevaluated)]),
            Err("Process node is not a dir"),
        ),
        (
            Node::Dir(vec![entry(
                "73",
                Node::Dir(vec![entry("name", Node::Unevaluated)]),
            )]),
            Err("Name node is not a value"),
        ),
        (
            Node::Dir(vec![entry(
                "73",
                Node::Dir(vec![entry("name", Node::Value(Value::new(73u64)))]),
            )]),
            Err("Name node is not a string"),
        ),
        (
            Node::Dir(vec![process_entry("not-a-pid", "worker")]),
            Err("invalid digit found in string"),
        ),
        (
            Node::Dir(vec![process_entry("11", "worker-helper")]),
            Err("PID of worker not found. Processes: [\"worker-helper\"]"),
        ),
        (Node::Dir(vec![process_entry("91", "worker")]), Ok(91)),
    ]
}

async fn run_inspect_depth_case(
    fixture: &mut Fixture,
    depth: Option<usize>,
    wire_depth: u32,
    timeout: Option<Duration>,
    expected: &Node,
) {
    let (result, ()) = futures::join!(
        fixture.client.inspect("diagnostics/a b", depth, timeout),
        async {
            let (context, request) = fixture.inspection.next().await.unwrap();
            assert_eq!(context.deadline().is_some(), timeout.is_some());
            let InspectService::Inspect(request, response) = request else {
                panic!("expected Inspect")
            };
            assert_eq!(request.path, "diagnostics/a b");
            assert_eq!(request.depth, wire_depth);
            response.send(Ok(inspect_proto::InspectResponse2 {
                result: expected.clone(),
            }));
        }
    );
    assert_eq!(result.unwrap(), *expected);
}

async fn open_file_stream(
    fixture: &mut Fixture,
    follow: bool,
    path: &str,
    expected_conn: u64,
    reply: Result<(), Status>,
) -> anyhow::Result<PolledSocket<socket2::Socket>> {
    underhill(
        fixture.client.read_file(follow, path.into()),
        &mut fixture.underhill,
        |request| {
            let UnderhillDiag::ReadFile(request, response) = request else {
                panic!("expected ReadFile")
            };
            assert_eq!(request.conn, expected_conn);
            assert_eq!(request.follow, follow);
            assert_eq!(request.file_path, path);
            response.send(reply);
        },
    )
    .await
}

// Test: Request diagnostic output with rejection and default/bounded depth.
// Expected: Errors propagate; depth, timeout, and nested tree values survive.
#[async_test]
async fn inspection_preserves_request_options_and_complete_output(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let (rejected, ()) = futures::join!(fixture.client.inspect("denied", None, None), async {
        let (_, request) = fixture.inspection.next().await.unwrap();
        let InspectService::Inspect(request, response) = request else {
            panic!("expected Inspect")
        };
        assert_eq!(request.path, "denied");
        response.send(Err(denied()));
    });
    assert_eq!(
        rejected.unwrap_err().to_string(),
        "injected diagnostic failure"
    );
    let expected = sample_inspect_node();
    for (depth, wire_depth, timeout) in [
        (None, u32::MAX, None),
        (Some(0), 0, Some(Duration::from_secs(60))),
        (Some(7), 7, None),
    ] {
        run_inspect_depth_case(&mut fixture, depth, wire_depth, timeout, &expected).await;
    }
}

async fn assert_update_case(fixture: &mut Fixture, text: &str, expected: Result<Value, Status>) {
    let (result, ()) = futures::join!(fixture.client.update("diagnostics/a b", text), async {
        let (_, req) = fixture.inspection.next().await.unwrap();
        let InspectService::Update(req, resp) = req else {
            panic!("expected Update");
        };
        assert_eq!(req.path, "diagnostics/a b");
        assert_eq!(req.value, text);
        resp.send(
            expected
                .clone()
                .map(|new_value| inspect_proto::UpdateResponse2 { new_value }),
        );
    });
    match expected {
        Ok(value) => assert_eq!(result.unwrap(), value),
        Err(_) => assert_eq!(
            result.unwrap_err().to_string(),
            "injected diagnostic failure"
        ),
    }
}

// Test: Update a diagnostic value with empty and nonempty input, then reject.
// Expected: Full path and text reach peer; typed values and errors round-trip.
#[async_test]
async fn updates_preserve_typed_values_and_recover_after_rejection(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let cases = [
        ("", Err(denied())),
        ("0xffff", Ok(Value::hex(u64::MAX))),
        ("false", Ok(Value::new(false))),
    ];
    for (text, expected) in cases {
        assert_update_case(&mut fixture, text, expected).await;
    }
}

// Test: Resolve an exact process name and reject malformed diagnostic trees.
// Expected: Similar names do not match; bad trees error and later lookups work.
#[async_test]
async fn process_lookup_requires_an_exact_name_and_valid_diagnostic_tree(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    for (tree, expected) in process_lookup_cases() {
        let (result, ()) = futures::join!(fixture.client.get_pid("worker"), async {
            let (_, req) = fixture.inspection.next().await.unwrap();
            let InspectService::Inspect(req, resp) = req else {
                panic!()
            };
            assert_eq!((req.path.as_str(), req.depth), ("mesh/hosts", 1));
            resp.send(Ok(inspect_proto::InspectResponse2 { result: tree }));
        });
        match expected {
            Ok(pid) => assert_eq!(result.unwrap(), pid),
            Err(error) => assert_eq!(result.unwrap_err().to_string(), error),
        }
    }
}

async fn recv_sorted_mem_profile_calls(
    openhcl: &mut RpcReceiver<OpenhclDiag>,
    count: usize,
) -> Vec<(
    i32,
    mesh::OneshotSender<Result<diag_proto::MemoryProfileTraceResponse, Status>>,
)> {
    let mut responses = Vec::new();
    for _ in 0..count {
        let (_, req) = openhcl.next().await.unwrap();
        let OpenhclDiag::MemoryProfileTrace(req, resp) = req else {
            panic!("expected MemoryProfileTrace");
        };
        responses.push((req.pid, resp));
    }
    responses.sort_by_key(|(pid, _)| *pid);
    responses
}

fn send_profile(
    resp: mesh::OneshotSender<Result<diag_proto::MemoryProfileTraceResponse, Status>>,
    data: &[u8],
) {
    resp.send(Ok(diag_proto::MemoryProfileTraceResponse {
        data: data.to_vec(),
    }));
}

async fn assert_stream_bytes(
    peer: &mut PolledSocket<UnixStream>,
    client: &mut PolledSocket<socket2::Socket>,
    data: [u8; 3],
) {
    peer.write_all(&data).await.unwrap();
    let mut payload = [0; 3];
    client.read_exact(&mut payload).await.unwrap();
    assert_eq!(payload, data);
}

async fn assert_fresh_mem_profile(fixture: &mut Fixture, pid: i32, data: &[u8]) {
    let res = openhcl(
        fixture.client.memory_profile_trace(pid),
        &mut fixture.openhcl,
        |req| {
            let OpenhclDiag::MemoryProfileTrace(req, resp) = req else {
                panic!("expected MemoryProfileTrace");
            };
            assert_eq!(req.pid, pid);
            send_profile(resp, data);
        },
    )
    .await
    .unwrap();
    assert_eq!(res, data);
}

// Test: Abandon one transmitted call and complete two peers out of order.
// Expected: Live callers receive their own replies and fresh calls still work.
#[async_test]
async fn abandoned_calls_preserve_peer_correlation_and_fresh_progress(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let call = |pid| {
        fixture.client.custom_call().start(
            OpenhclDiag::MemoryProfileTrace,
            diag_proto::MemoryProfileTraceRequest { pid },
        )
    };
    let (abandoned, first, second) = (call(10), call(11), call(12));
    let mut resps = recv_sorted_mem_profile_calls(&mut fixture.openhcl, 3).await;
    let pids: Vec<_> = resps.iter().map(|(p, _)| *p).collect();
    assert_eq!(pids, [10, 11, 12]);
    drop(abandoned);
    send_profile(resps.pop().unwrap().1, &[12, 0, 255]);
    assert_eq!(second.await.unwrap().data, [12, 0, 255]);
    send_profile(resps.remove(0).1, &[10, 10]);
    send_profile(resps.pop().unwrap().1, &[11, 255, 0, 11]);
    assert_eq!(first.await.unwrap().data, [11, 255, 0, 11]);
    assert_fresh_mem_profile(&mut fixture, 13, &[13, 0, 255]).await;
}

// Test: Reject a new file stream while an earlier accepted stream stays open.
// Expected: Rejection closes only its socket; accepted and fresh streams work.
#[async_test]
async fn rejected_file_streams_release_only_their_own_connections(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let mut accepted = open_file_stream(&mut fixture, false, "/diagnostics/accepted", 100, Ok(()))
        .await
        .unwrap();
    let (id, mut accepted_peer) = fixture.data.recv().await.unwrap();
    assert_eq!(id, 100);
    let err = open_file_stream(
        &mut fixture,
        true,
        "/diagnostics/denied",
        101,
        Err(denied()),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.to_string(), "injected diagnostic failure");
    let (id, mut rejected_peer) = fixture.data.recv().await.unwrap();
    assert_eq!((id, rejected_peer.read(&mut [0]).await.unwrap()), (101, 0));
    assert_stream_bytes(&mut accepted_peer, &mut accepted, [255, 0, 7]).await;
    let mut fresh = open_file_stream(&mut fixture, false, "/diagnostics/fresh", 102, Ok(()))
        .await
        .unwrap();
    let (id, mut fresh_peer) = fixture.data.recv().await.unwrap();
    assert_eq!(id, 102);
    assert_stream_bytes(&mut fresh_peer, &mut fresh, [8, 0, 254]).await;
}
