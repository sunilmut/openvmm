// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Hybrid handshake, file, packet capture, stdio, kmsg, and core-dump tests.

use super::*;
use futures::FutureExt;
use pal_async::async_test;
use test_with_tracing::test;

async fn assert_hybrid_handshake_case(driver: &DefaultDriver, reply: &[u8], valid: bool) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("handshake.sock");
    let mut listener = PolledSocket::new(driver, UnixListener::bind(&path).unwrap()).unwrap();
    let peer = async {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = PolledSocket::new(driver, socket).unwrap();
        let mut request = [0; 13];
        socket.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"CONNECT 4321\n");
        socket.write_all(reply).await.unwrap();
    };
    let (result, ()) = futures::join!(connect_hybrid_vsock(driver, &path, 4321), peer);
    if valid {
        let mut socket = result.unwrap();
        let mut bytes = [0; 2];
        socket.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"xy");
    } else {
        let error = result.err().unwrap();
        assert!(error.retry_timeout().is_none());
        assert!(std::error::Error::source(&error).is_some());
    }
}

async fn run_core_dump_case(driver: &DefaultDriver, verbose: bool, exit_code: i32) {
    let mut fixture = Fixture::new(driver.clone());
    let mut output = futures::io::Cursor::new(Vec::new());
    let mut errors = futures::io::Cursor::new(Vec::new());
    let peer = async {
        let (_, rpc) = fixture.underhill.next().await.unwrap();
        let UnderhillDiag::Exec(request, response) = rpc else {
            panic!("expected Exec")
        };
        assert_eq!(request.command, "/bin/underhill-dump");
        assert_eq!(
            request.args,
            if verbose {
                vec!["-v", "42"]
            } else {
                vec!["42"]
            }
        );
        assert!(request.raw_socket_io);
        assert_eq!(
            (request.stdin, request.stdout, request.stderr),
            (0, 100, 101)
        );
        response.send(Ok(diag_proto::ExecResponse { pid: 81 }));
        for bytes in [&b"core\0bytes"[..], &b"diagnostic stderr"[..]] {
            let (_, mut socket) = fixture.data.recv().await.unwrap();
            socket.write_all(bytes).await.unwrap();
        }
        let (_, rpc) = fixture.underhill.next().await.unwrap();
        let UnderhillDiag::Wait(request, response) = rpc else {
            panic!("expected Wait")
        };
        assert_eq!(request.pid, 81);
        response.send(Ok(WaitResponse { exit_code }));
    };
    let (result, ()) = futures::join!(
        fixture
            .client
            .core_dump(42, &mut output, &mut errors, verbose),
        peer
    );
    assert_eq!(output.into_inner(), b"core\0bytes");
    assert_eq!(errors.into_inner(), b"diagnostic stderr");
    if exit_code == 0 {
        result.unwrap();
    } else {
        assert_eq!(
            result.unwrap_err().to_string(),
            "underhill-dump failed with exit code 17"
        );
    }
}

async fn open_kmsg(fixture: &mut Fixture, follow: bool) -> (KmsgStream, PolledSocket<UnixStream>) {
    let stream = underhill(fixture.client.kmsg(follow), &mut fixture.underhill, |rpc| {
        let UnderhillDiag::Kmsg(req, resp) = rpc else {
            panic!("expected Kmsg")
        };
        assert_eq!(req.follow, follow);
        assert_eq!(req.conn, 100);
        resp.send(Ok(()));
    })
    .await
    .unwrap();
    let (_, peer) = fixture.data.recv().await.unwrap();
    (stream, peer)
}

// Test: Negotiate hybrid-vsock replies with valid, bad, and short headers.
// Expected: Valid reply leaves payload bytes unread; bad replies error cleanly.
#[async_test]
async fn hybrid_handshakes_validate_responses_without_consuming_payload(driver: DefaultDriver) {
    for (reply, valid) in [
        (&b"OK 4294967295\nxy"[..], true),
        (&b"NO 0\n"[..], false),
        (&b"OK 12345678901\n"[..], false),
        (&b"O"[..], false),
        (&b"OK 4"[..], false),
    ] {
        assert_hybrid_handshake_case(&driver, reply, valid).await;
    }
}

// Test: Connect to a missing hybrid socket and receive a truncated data ID.
// Expected: Both fail explicitly, retaining connection-ID error context.
#[async_test]
async fn unavailable_sockets_and_truncated_data_ids_report_errors(driver: DefaultDriver) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("absent.sock");
    let error = connect_hybrid_vsock(&driver, &path, 2).await.err().unwrap();
    assert!(error.retry_timeout().is_none());
    let mut listener = PolledSocket::new(&driver, UnixListener::bind(&path).unwrap()).unwrap();
    let client = DiagClient::from_hybrid_vsock(driver.clone(), &path);
    let peer = async {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = PolledSocket::new(&driver, socket).unwrap();
        let mut request = [0; 10];
        socket.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"CONNECT 2\n");
        socket.write_all(b"OK 2\nabcd").await.unwrap();
    };
    let (result, ()) = futures::join!(client.connect_data(), peer);
    assert_eq!(result.err().unwrap().to_string(), "reading connection id");
}

// Test: Stream file bytes over the data connection negotiated for ReadFile.
// Expected: Follow, path, and conn ID reach peer; binary bytes survive.
#[async_test]
async fn read_file_pairs_its_rpc_with_the_negotiated_stream(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let mut socket = underhill(
        fixture.client.read_file(true, "/tmp/a file".to_owned()),
        &mut fixture.underhill,
        |rpc| {
            let UnderhillDiag::ReadFile(req, resp) = rpc else {
                panic!()
            };
            assert!(req.follow && req.file_path == "/tmp/a file" && req.conn == 100);
            resp.send(Ok(()));
        },
    )
    .await
    .unwrap();
    let (id, mut peer) = fixture.data.recv().await.unwrap();
    assert_eq!(id, 100);
    peer.write_all(&[0, 255, 17]).await.unwrap();
    drop(peer);
    let mut bytes = Vec::new();
    socket.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, [0, 255, 17]);
}

// Test: Issue Query and Stop packet-capture RPCs.
// Expected: Neither allocates data streams and both report stream counts.
#[async_test]
async fn packet_capture_query_and_stop_do_not_allocate_streams(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    for (op, expected) in [
        (PacketCaptureOperation::Query, Operation::Query),
        (PacketCaptureOperation::Stop, Operation::Stop),
    ] {
        let (sockets, count) = underhill(
            fixture.client.packet_capture(op, 2, 123),
            &mut fixture.underhill,
            |rpc| {
                let UnderhillDiag::PacketCapture(req, resp) = rpc else {
                    panic!()
                };
                assert_eq!(req.operation, expected as i32);
                assert!(req.op_data.is_none());
                resp.send(Ok(diag_proto::NetworkPacketCaptureResponse {
                    num_streams: 2,
                }));
            },
        )
        .await
        .unwrap();
        assert!(sockets.is_empty());
        assert_eq!(count, 2);
    }
}

async fn start_two_capture_streams(
    fixture: &mut Fixture,
) -> (Vec<PolledSocket<socket2::Socket>>, u32) {
    underhill(
        fixture
            .client
            .packet_capture(PacketCaptureOperation::Start, 2, 65535),
        &mut fixture.underhill,
        |rpc| {
            let UnderhillDiag::PacketCapture(req, resp) = rpc else {
                panic!("expected PacketCapture");
            };
            assert_eq!(req.operation, Operation::Start as i32);
            let Some(OpData::StartData(data)) = req.op_data else {
                panic!("expected StartData");
            };
            assert_eq!(data.snaplen, 65535);
            assert_eq!(data.conns, [100, 101]);
            resp.send(Ok(diag_proto::NetworkPacketCaptureResponse {
                num_streams: 2,
            }));
        },
    )
    .await
    .unwrap()
}

// Test: Start packet capture with two streams and verify distinct traffic.
// Expected: Start sends snaplen/conn IDs and routes each stream independently.
#[async_test]
async fn packet_capture_start_negotiates_distinct_data_streams(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let (sockets, count) = start_two_capture_streams(&mut fixture).await;
    assert_eq!((sockets.len(), count), (2, 2));
    for (index, mut socket) in sockets.into_iter().enumerate() {
        let (id, mut peer) = fixture.data.recv().await.unwrap();
        assert_eq!(id, 100 + index as u64);
        peer.write_all(&[index as u8, 255]).await.unwrap();
        let mut bytes = [0; 2];
        socket.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, [index as u8, 255]);
    }
}

async fn assert_stdio_exchange(
    driver: &DefaultDriver,
    proc: &mut Process,
    data: &mut mesh::Receiver<(u64, PolledSocket<UnixStream>)>,
) {
    let mut stdin = PolledSocket::new(driver, proc.stdin.take().unwrap()).unwrap();
    let mut stdout = PolledSocket::new(driver, proc.stdout.take().unwrap()).unwrap();
    let mut stderr = PolledSocket::new(driver, proc.stderr.take().unwrap()).unwrap();
    let (_, mut in_peer) = data.recv().await.unwrap();
    let (_, mut out_peer) = data.recv().await.unwrap();
    let (_, mut err_peer) = data.recv().await.unwrap();
    stdin.write_all(b"in").await.unwrap();
    let mut bytes = [0; 2];
    in_peer.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"in");
    out_peer.write_all(b"ou").await.unwrap();
    err_peer.write_all(b"er").await.unwrap();
    stdout.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"ou");
    stderr.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"er");
}

// Test: Spawn a process with all three stdio streams and exchange bytes.
// Expected: Stdin, stdout, and stderr keep distinct IDs and directions.
#[async_test]
async fn process_stdio_streams_keep_their_ids_and_directions(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver.clone());
    let mut cmd = fixture.client.exec("streaming");
    cmd.stdin(true).stdout(true).stderr(true);
    let mut proc = underhill(cmd.spawn(), &mut fixture.underhill, |rpc| {
        let UnderhillDiag::Exec(req, resp) = rpc else {
            panic!()
        };
        assert_eq!((req.stdin, req.stdout, req.stderr), (100, 101, 102));
        resp.send(Ok(diag_proto::ExecResponse { pid: 80 }));
    })
    .await
    .unwrap();
    assert_stdio_exchange(&driver, &mut proc, &mut fixture.data).await;
    underhill(proc.wait(), &mut fixture.underhill, |rpc| {
        let UnderhillDiag::Wait(req, resp) = rpc else {
            panic!()
        };
        assert_eq!(req.pid, 80);
        resp.send(Ok(WaitResponse { exit_code: 0 }));
    })
    .await
    .unwrap();
}

// Test: Read empty, split, coalesced, and max-size kmsg entries across reads.
// Expected: NUL delimiters split records cleanly and EOF terminates stream.
#[async_test]
async fn kmsg_preserves_entry_boundaries_across_socket_reads(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let (mut stream, mut peer) = open_kmsg(&mut fixture, true).await;
    assert!(stream.next().now_or_never().is_none());
    peer.write_all(b"first\0\0seco").await.unwrap();
    assert_eq!(stream.next().await.unwrap().unwrap(), b"first");
    assert!(stream.next().await.unwrap().unwrap().is_empty());
    assert!(stream.next().now_or_never().is_none());
    peer.write_all(b"nd\0last\0").await.unwrap();
    assert_eq!(stream.next().await.unwrap().unwrap(), b"second");
    assert_eq!(stream.next().await.unwrap().unwrap(), b"last");
    let mut maximum = vec![0xaa; diag_proto::FILE_LINE_MAX];
    *maximum.last_mut().unwrap() = 0;
    peer.write_all(&maximum).await.unwrap();
    assert_eq!(
        stream.next().await.unwrap().unwrap(),
        maximum[..maximum.len() - 1]
    );
    drop(peer);
    assert!(stream.next().await.is_none());
}

// Test: Receive a full kmsg line buffer with no NUL terminator.
// Expected: Stream yields ErrorKind::InvalidData instead of truncating.
#[async_test]
async fn kmsg_rejects_an_oversized_unterminated_entry(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let (mut stream, mut peer) = open_kmsg(&mut fixture, false).await;
    peer.write_all(&vec![0xaa; diag_proto::FILE_LINE_MAX])
        .await
        .unwrap();
    assert_eq!(
        stream.next().await.unwrap().unwrap_err().kind(),
        ErrorKind::InvalidData
    );
}

// Test: Stream core dump and stderr for both zero and nonzero remote exits.
// Expected: Both streams copy completely; verbose adds -v; nonzero errors.
#[async_test]
async fn core_dump_copies_both_streams_and_checks_remote_exit(driver: DefaultDriver) {
    for (verbose, exit_code) in [(false, 0), (true, 17)] {
        run_core_dump_case(&driver, verbose, exit_code).await;
    }
}

// IGNORED: KmsgStream returns clean EOF when the peer closes with a partial
// record buffered, silently discarding the final diagnostic entry.
// Test: Close a kmsg stream after one complete and one partial final record.
// Expected: Complete record arrives, then truncation returns an error.
#[async_test]
#[ignore = "product bug: kmsg EOF silently discards an unterminated record"]
async fn kmsg_reports_a_truncated_final_record(driver: DefaultDriver) {
    let mut fixture = Fixture::new(driver);
    let (mut stream, mut peer) = open_kmsg(&mut fixture, false).await;
    peer.write_all(b"complete\0unfinished").await.unwrap();
    drop(peer);
    assert_eq!(stream.next().await.unwrap().unwrap(), b"complete");
    let result = stream.next().await;
    assert!(
        matches!(result, Some(Err(_))),
        "expected a truncated-record error, got {result:?}"
    );
}
