// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Readiness, lifecycle, exec, dialer, and retry-guidance RPC tests.

use super::*;
use mesh_rpc::client::ExistingConnection;
use pal_async::async_test;
use test_with_tracing::test;

async fn assert_start_rpc(fixture: &mut Fixture) {
    underhill(
        fixture.client.start(
            [("EMPTY".into(), Some("".into())), ("REMOVE".into(), None)],
            ["first".into(), "two words".into()],
        ),
        &mut fixture.underhill,
        |rpc| {
            let UnderhillDiag::Start(request, response) = rpc else {
                panic!("expected Start")
            };
            assert_eq!(request.args, ["first", "two words"]);
            assert_eq!(request.env.len(), 2);
            assert_eq!(request.env[0].name, "EMPTY");
            assert_eq!(request.env[0].value.as_deref(), Some(""));
            assert_eq!(request.env[1].name, "REMOVE");
            assert_eq!(request.env[1].value, None);
            response.send(Ok(()));
        },
    )
    .await
    .unwrap();
}

async fn assert_exec_round_trip(fixture: &mut Fixture, exit_code: i32) {
    let mut command = fixture.client.exec("/bin/example");
    command
        .args(["a"])
        .args(["b c"])
        .tty(true)
        .combine_stderr(true)
        .raw_socket_io(true)
        .env_clear()
        .env("A", "B")
        .env_remove("C");
    let process = underhill(command.spawn(), &mut fixture.underhill, |rpc| {
        let UnderhillDiag::Exec(req, resp) = rpc else {
            panic!("expected Exec")
        };
        assert_eq!(req.command, "/bin/example");
        assert_eq!(req.args, ["a", "b c"]);
        assert!(req.tty && req.combine_stderr && req.raw_socket_io && req.clear_env);
        assert_eq!((req.stdin, req.stdout, req.stderr), (0, 0, 0));
        assert_eq!(
            (req.env[0].name.as_str(), req.env[0].value.as_deref()),
            ("A", Some("B"))
        );
        assert_eq!(
            (req.env[1].name.as_str(), req.env[1].value.as_deref()),
            ("C", None)
        );
        resp.send(Ok(diag_proto::ExecResponse { pid: 73 }));
    })
    .await
    .unwrap();
    assert_eq!(process.id(), 73);
    assert!(process.stdin.is_none() && process.stdout.is_none() && process.stderr.is_none());
    let status = underhill(process.wait(), &mut fixture.underhill, |rpc| {
        let UnderhillDiag::Wait(req, resp) = rpc else {
            panic!("expected Wait")
        };
        assert_eq!(req.pid, 73);
        resp.send(Ok(WaitResponse { exit_code }));
    })
    .await
    .unwrap();
    assert_eq!(
        (status.exit_code(), status.success()),
        (exit_code, exit_code == 0)
    );
}

async fn respond_ping(fixture: &mut Fixture, code: Code) -> anyhow::Result<()> {
    openhcl(
        fixture.client.wait_for_server(),
        &mut fixture.openhcl,
        |rpc| {
            let OpenhclDiag::Ping((), resp) = rpc else {
                panic!("expected Ping");
            };
            if code == Code::Ok {
                resp.send(Ok(()));
            } else {
                resp.send(Err(Status {
                    code: code.into(),
                    ..denied()
                }));
            }
        },
    )
    .await
}

async fn respond_exec(
    fixture: &mut Fixture,
    cmd: &str,
    reply: Result<diag_proto::ExecResponse, Status>,
) -> anyhow::Result<Process> {
    underhill(
        fixture.client.exec(cmd).spawn(),
        &mut fixture.underhill,
        |rpc| {
            let UnderhillDiag::Exec(_, r) = rpc else {
                panic!("expected Exec");
            };
            r.send(reply);
        },
    )
    .await
}

// Test: Ping a new server, an unimplemented server, and a rejecting server.
// Expected: Ok and Unimplemented succeed; PermissionDenied reaches caller.
#[async_test]
async fn readiness_accepts_old_servers_but_preserves_real_failures(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    respond_ping(&mut fixture, Code::Ok).await.unwrap();
    respond_ping(&mut fixture, Code::Unimplemented)
        .await
        .unwrap();
    let err = respond_ping(&mut fixture, Code::PermissionDenied)
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "injected diagnostic failure");
}

// Test: Send start, pause, resume, restart, and crash RPCs to the peer.
// Expected: Each operation selects its RPC and retains env/arg semantics.
#[async_test]
async fn lifecycle_requests_preserve_operations_environment_and_arguments(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    assert_start_rpc(&mut fixture).await;
    let ok = |rpc: UnderhillDiag| match rpc {
        UnderhillDiag::Pause((), r)
        | UnderhillDiag::Resume((), r)
        | UnderhillDiag::Restart((), r) => r.send(Ok(())),
        UnderhillDiag::Crash(req, r) => {
            assert_eq!(req.pid, 123);
            r.send(Ok(()));
        }
        _ => panic!("unexpected RPC"),
    };
    underhill(fixture.client.pause(), &mut fixture.underhill, ok)
        .await
        .unwrap();
    underhill(fixture.client.resume(), &mut fixture.underhill, ok)
        .await
        .unwrap();
    underhill(fixture.client.restart(), &mut fixture.underhill, ok)
        .await
        .unwrap();
    underhill(fixture.client.crash(123), &mut fixture.underhill, ok)
        .await
        .unwrap();
}

// Test: Return saved-state binary bytes from UnderhillDiag::DumpSavedState.
// Expected: Binary payload bytes reach caller unchanged.
#[async_test]
async fn dump_saved_state_returns_binary_payload_unchanged(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let saved = underhill(
        fixture.client.dump_saved_state(),
        &mut fixture.underhill,
        |rpc| {
            let UnderhillDiag::DumpSavedState((), r) = rpc else {
                panic!("expected DumpSavedState");
            };
            r.send(Ok(diag_proto::DumpSavedStateResponse {
                data: vec![0, 255, 7],
            }));
        },
    )
    .await
    .unwrap();
    assert_eq!(saved, [0, 255, 7]);
}

// Test: Return memory-profile trace bytes for a specific remote PID.
// Expected: PID and binary trace bytes reach caller unchanged.
#[async_test]
async fn memory_profile_trace_preserves_pid_and_payload(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let trace = openhcl(
        fixture.client.memory_profile_trace(321),
        &mut fixture.openhcl,
        |rpc| {
            let OpenhclDiag::MemoryProfileTrace(req, r) = rpc else {
                panic!("expected MemoryProfileTrace");
            };
            assert_eq!(req.pid, 321);
            r.send(Ok(diag_proto::MemoryProfileTraceResponse {
                data: vec![4, 0, 5],
            }));
        },
    )
    .await
    .unwrap();
    assert_eq!(trace, [4, 0, 5]);
}

// Test: Reject a lifecycle RPC from the diagnostic server.
// Expected: Server error message reaches the caller explicitly.
#[async_test]
async fn rejected_lifecycle_rpc_surfaces_server_error(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let error = underhill(fixture.client.resume(), &mut fixture.underhill, |rpc| {
        let UnderhillDiag::Resume((), r) = rpc else {
            panic!()
        };
        r.send(Err(denied()));
    })
    .await
    .unwrap_err();
    assert_eq!(error.to_string(), "injected diagnostic failure");
}

// Test: Build a command incrementally and wait for exit codes 0 and 17.
// Expected: Exec options/env reach peer; PID, exit code, and success match.
#[async_test]
async fn exec_options_and_process_exit_status_round_trip(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    for exit_code in [0, 17] {
        assert_exec_round_trip(&mut fixture, exit_code).await;
    }
}

// Test: Reject command launch, then reject waiting on an accepted command.
// Expected: Both failures reach the caller with the peer error message.
#[async_test]
async fn exec_and_wait_failures_remain_errors(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let err = respond_exec(&mut fixture, "denied", Err(denied()))
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "injected diagnostic failure");
    let proc = respond_exec(
        &mut fixture,
        "gone",
        Ok(diag_proto::ExecResponse { pid: 74 }),
    )
    .await
    .unwrap();
    let err = underhill(proc.wait(), &mut fixture.underhill, |rpc| {
        let UnderhillDiag::Wait(_, r) = rpc else {
            panic!()
        };
        r.send(Err(denied()));
    })
    .await
    .unwrap_err();
    assert_eq!(err.to_string(), "injected diagnostic failure");
}

// Test: Request extra data connections on a single-stream dialer client.
// Expected: connect_data and stdin exec spawn fail with explicit errors.
#[async_test]
async fn dialer_clients_reject_operations_requiring_additional_connections(driver: DefaultDriver) {
    let (client, _peer) = UnixStream::pair().unwrap();
    let client = DiagClient::from_dialer(
        driver.clone(),
        ExistingConnection::new(PolledSocket::new(&driver, client).unwrap()),
    );
    let error = client.connect_data().await.err().unwrap();
    assert!(
        error
            .to_string()
            .contains("cannot make additional connections")
    );
    let error = client
        .exec("example")
        .stdin(true)
        .spawn()
        .await
        .unwrap_err();
    assert!(error.to_string().contains("failed to connect stdin"));
}

// Test: Issue a typed custom call rejected with Unimplemented by the peer.
// Expected: Caller receives exact Unimplemented status code and message.
#[async_test]
async fn custom_calls_preserve_protocol_status(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let status = openhcl(
        fixture.client.custom_call().start(OpenhclDiag::Ping, ()),
        &mut fixture.openhcl,
        |rpc| {
            let OpenhclDiag::Ping((), response) = rpc else {
                panic!("expected Ping")
            };
            response.send(Err(Status {
                code: Code::Unimplemented.into(),
                message: "unsupported extension".to_owned(),
                details: Vec::new(),
            }));
        },
    )
    .await
    .unwrap_err();
    assert_eq!(status.code, Code::Unimplemented as i32);
    assert_eq!(status.message, "unsupported extension");
}

// Test: Fail data-connection setup at stdin, stdout, and stderr stages.
// Expected: Each spawn error identifies the failing standard stream name.
#[async_test]
async fn stdio_connection_failures_identify_the_failing_stream(driver: DefaultDriver) {
    for (stage, name) in [(1, "stdin"), (2, "stdout"), (3, "stderr")] {
        let fixture = Fixture::new(driver.clone());
        fixture.fail_data_at.store(stage, Ordering::SeqCst);
        let error = fixture
            .client
            .exec("example")
            .stdin(true)
            .stdout(true)
            .stderr(true)
            .spawn()
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), format!("failed to connect {name}"));
    }
}

// Test: Spawn a process with stderr enabled and stdout disabled.
// Expected: Returned process has stderr and no stdout.
#[async_test]
async fn stderr_only_commands_receive_a_stderr_socket(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let mut command = fixture.client.exec("example");
    command.stderr(true);
    let process = underhill(command.spawn(), &mut fixture.underhill, |rpc| {
        let UnderhillDiag::Exec(_, response) = rpc else {
            panic!("expected Exec")
        };
        response.send(Ok(diag_proto::ExecResponse { pid: 75 }));
    })
    .await
    .unwrap();
    assert!(process.stdout.is_none());
    assert!(process.stderr.is_some());
}

// Test: Spawn a process with stdout enabled and stderr disabled.
// Expected: Returned process has stdout and no stderr.
#[async_test]
async fn stdout_only_commands_do_not_allocate_stderr(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let mut command = fixture.client.exec("example");
    command.stdout(true);
    let process = underhill(command.spawn(), &mut fixture.underhill, |rpc| {
        let UnderhillDiag::Exec(_, response) = rpc else {
            panic!("expected Exec")
        };
        response.send(Ok(diag_proto::ExecResponse { pid: 76 }));
    })
    .await
    .unwrap();
    assert!(process.stdout.is_some());
    assert!(process.stderr.is_none());
}

// Test: Translate transport I/O errors into public retry guidance.
// Expected: AddrNotAvailable retries in 1s, TimedOut in 0s, others none.
#[test]
fn connection_errors_expose_retry_guidance_for_transport_failures() {
    for (kind, expected) in [
        (ErrorKind::AddrNotAvailable, Some(Duration::from_secs(1))),
        (ErrorKind::TimedOut, Some(Duration::ZERO)),
        (ErrorKind::PermissionDenied, None),
        (ErrorKind::ConnectionRefused, None),
    ] {
        let error = ConnectError::connect(std::io::Error::from(kind));
        assert_eq!(error.retry_timeout(), expected);
        assert!(std::error::Error::source(&error).is_some());
    }
}
