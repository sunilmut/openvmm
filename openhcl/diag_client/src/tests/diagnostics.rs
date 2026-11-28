// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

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

// Test: Request diagnostic output at default, zero, and bounded depths.
// Expected: Paths, depth and optional deadlines reach the peer; the public
//       result preserves nested values, flags, sensitivity and partial errors.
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
    let expected = Node::Dir(vec![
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
    ]);
    for (depth, wire_depth, timeout) in [
        (None, u32::MAX, None),
        (Some(0), 0, Some(Duration::from_secs(60))),
        (Some(7), 7, None),
    ] {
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
        assert_eq!(result.unwrap(), expected);
    }
}

// Test: Update a diagnostic value with empty and nonempty input, then reject it.
// Expected: The full path and text reach the peer; returned type and display
//       flags are retained, and rejection does not become a successful value.
#[async_test]
async fn updates_preserve_typed_values_and_recover_after_rejection(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    for (text, expected) in [
        ("", Err(denied())),
        ("0xffff", Ok(Value::hex(u64::MAX))),
        ("false", Ok(Value::new(false))),
    ] {
        let (result, ()) = futures::join!(fixture.client.update("diagnostics/a b", text), async {
            let (_, request) = fixture.inspection.next().await.unwrap();
            let InspectService::Update(request, response) = request else {
                panic!("expected Update")
            };
            assert_eq!(request.path, "diagnostics/a b");
            assert_eq!(request.value, text);
            response.send(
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
}

// Test: Resolve an exact process name from diagnostic output and reject bad trees.
// Expected: Similar names do not match; malformed structure, PID and missing
//       names remain errors. A subsequent valid lookup still succeeds.
#[async_test]
async fn process_lookup_requires_an_exact_name_and_valid_diagnostic_tree(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let process = |pid, name| {
        entry(
            pid,
            Node::Dir(vec![entry("name", Node::Value(Value::new(name)))]),
        )
    };
    let cases = [
        (
            Node::Dir(vec![
                process("11", "worker-helper"),
                process("73", "worker"),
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
            Node::Dir(vec![process("not-a-pid", "worker")]),
            Err("invalid digit found in string"),
        ),
        (
            Node::Dir(vec![process("11", "worker-helper")]),
            Err("PID of worker not found. Processes: [\"worker-helper\"]"),
        ),
        (Node::Dir(vec![process("91", "worker")]), Ok(91)),
    ];
    for (tree, expected) in cases {
        let (result, ()) = futures::join!(fixture.client.get_pid("worker"), async {
            let (_, request) = fixture.inspection.next().await.unwrap();
            let InspectService::Inspect(request, response) = request else {
                panic!("expected Inspect")
            };
            assert_eq!(request.path, "mesh/hosts");
            assert_eq!(request.depth, 1);
            response.send(Ok(inspect_proto::InspectResponse2 { result: tree }));
        });
        match expected {
            Ok(pid) => assert_eq!(result.unwrap(), pid),
            Err(error) => assert_eq!(result.unwrap_err().to_string(), error),
        }
    }
}

// Test: Abandon one transmitted call and complete two peer calls out of order.
// Expected: Each live caller receives its own full response, the abandoned
//       response cannot consume another call, and a fresh public call succeeds.
#[async_test]
async fn abandoned_calls_preserve_peer_correlation_and_fresh_progress(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let call = |pid| {
        fixture.client.custom_call().start(
            OpenhclDiag::MemoryProfileTrace,
            diag_proto::MemoryProfileTraceRequest { pid },
        )
    };
    let abandoned = call(10);
    let first = call(11);
    let second = call(12);
    let mut responses = Vec::new();
    for _ in 0..3 {
        let (_, request) = fixture.openhcl.next().await.unwrap();
        let OpenhclDiag::MemoryProfileTrace(request, response) = request else {
            panic!("expected MemoryProfileTrace")
        };
        responses.push((request.pid, response));
    }
    responses.sort_by_key(|(pid, _)| *pid);
    assert_eq!(
        responses.iter().map(|(pid, _)| *pid).collect::<Vec<_>>(),
        [10, 11, 12]
    );
    drop(abandoned);
    let (_, second_response) = responses.pop().unwrap();
    second_response.send(Ok(diag_proto::MemoryProfileTraceResponse {
        data: vec![12, 0, 255],
    }));
    assert_eq!(second.await.unwrap().data, [12, 0, 255]);
    let (_, abandoned_response) = responses.remove(0);
    abandoned_response.send(Ok(diag_proto::MemoryProfileTraceResponse {
        data: vec![10, 10],
    }));
    let (_, first_response) = responses.pop().unwrap();
    first_response.send(Ok(diag_proto::MemoryProfileTraceResponse {
        data: vec![11, 255, 0, 11],
    }));
    assert_eq!(first.await.unwrap().data, [11, 255, 0, 11]);
    let result = openhcl(
        fixture.client.memory_profile_trace(13),
        &mut fixture.openhcl,
        |request| {
            let OpenhclDiag::MemoryProfileTrace(request, response) = request else {
                panic!("expected MemoryProfileTrace")
            };
            assert_eq!(request.pid, 13);
            response.send(Ok(diag_proto::MemoryProfileTraceResponse {
                data: vec![13, 0, 255],
            }));
        },
    )
    .await
    .unwrap();
    assert_eq!(result, [13, 0, 255]);
}

// Test: Reject a new file stream while an earlier accepted stream is still open.
// Expected: Rejection closes only its own socket; the accepted peer retains
//       byte transport, and a later file request allocates a fresh connection.
#[async_test]
async fn rejected_file_streams_release_only_their_own_connections(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let mut accepted = underhill(
        fixture
            .client
            .read_file(false, "/diagnostics/accepted".into()),
        &mut fixture.underhill,
        |request| {
            let UnderhillDiag::ReadFile(request, response) = request else {
                panic!("expected ReadFile")
            };
            assert_eq!(request.conn, 100);
            assert!(!request.follow);
            assert_eq!(request.file_path, "/diagnostics/accepted");
            response.send(Ok(()));
        },
    )
    .await
    .unwrap();
    let (id, mut accepted_peer) = fixture.data.recv().await.unwrap();
    assert_eq!(id, 100);
    let error = underhill(
        fixture.client.read_file(true, "/diagnostics/denied".into()),
        &mut fixture.underhill,
        |request| {
            let UnderhillDiag::ReadFile(request, response) = request else {
                panic!("expected ReadFile")
            };
            assert_eq!(request.conn, 101);
            assert!(request.follow);
            assert_eq!(request.file_path, "/diagnostics/denied");
            response.send(Err(denied()));
        },
    )
    .await
    .err()
    .unwrap();
    assert_eq!(error.to_string(), "injected diagnostic failure");
    let (id, mut rejected_peer) = fixture.data.recv().await.unwrap();
    assert_eq!(id, 101);
    let mut byte = [0];
    assert_eq!(rejected_peer.read(&mut byte).await.unwrap(), 0);
    accepted_peer.write_all(&[255, 0, 7]).await.unwrap();
    let mut payload = [0; 3];
    accepted.read_exact(&mut payload).await.unwrap();
    assert_eq!(payload, [255, 0, 7]);
    let mut fresh = underhill(
        fixture.client.read_file(false, "/diagnostics/fresh".into()),
        &mut fixture.underhill,
        |request| {
            let UnderhillDiag::ReadFile(request, response) = request else {
                panic!("expected ReadFile")
            };
            assert_eq!(request.conn, 102);
            assert_eq!(request.file_path, "/diagnostics/fresh");
            response.send(Ok(()));
        },
    )
    .await
    .unwrap();
    let (id, mut fresh_peer) = fixture.data.recv().await.unwrap();
    assert_eq!(id, 102);
    fresh_peer.write_all(&[8, 0, 254]).await.unwrap();
    fresh.read_exact(&mut payload).await.unwrap();
    assert_eq!(payload, [8, 0, 254]);
}
