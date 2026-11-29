// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use mesh::rpc::RpcSend;
use test_with_tracing::test;

struct RunningWorker {
    send: Option<mesh::Sender<WorkerRpc<VncParameters<TcpListener>>>>,
    join: Option<JoinHandle<anyhow::Result<()>>>,
}

impl RunningWorker {
    fn start(worker: VncWorker<TcpListener>) -> Self {
        let (send, receive) = mesh::channel();
        Self {
            send: Some(send),
            join: Some(thread::spawn(move || worker.run(receive))),
        }
    }

    fn rpc(&self) -> &mesh::Sender<WorkerRpc<VncParameters<TcpListener>>> {
        self.send.as_ref().unwrap()
    }

    fn finish(mut self) {
        self.join.take().unwrap().join().unwrap().unwrap();
    }
}

impl Drop for RunningWorker {
    fn drop(&mut self) {
        if let Some(send) = self.send.take() {
            send.send(WorkerRpc::Stop);
        }
        if let Some(join) = self.join.take() {
            let result = join.join();
            if !thread::panicking() {
                result.unwrap().unwrap();
            }
        }
    }
}

struct Fixture {
    params: VncParameters<TcpListener>,
    input_recv: mesh::Receiver<InputData>,
    mapping: SparseMapping,
    _format_send: mesh::Sender<FramebufferFormat>,
    dirty_send: mesh::Sender<Vec<DirtyRect>>,
}

impl Fixture {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let memory = alloc_shared_memory(FRAMEBUFFER_SIZE, "vnc-worker-rpc-test").unwrap();
        let mapping = SparseMapping::new(FRAMEBUFFER_SIZE).unwrap();
        mapping
            .map_file(0, FRAMEBUFFER_SIZE, &memory, 0, true)
            .unwrap();
        let (framebuffer, access) = framebuffer::framebuffer(memory, FRAMEBUFFER_SIZE, 0).unwrap();
        let format_send = framebuffer.format_send();
        format_send.send(FramebufferFormat {
            width: 16,
            height: 16,
            bytes_per_line: 16 * 4,
            offset: 0,
        });
        let (input_send, input_recv) = mesh::channel();
        let (dirty_send, dirty_recv) = mesh::channel();
        Self {
            params: VncParameters {
                listener,
                framebuffer: access,
                input_send,
                dirty_recv: Some(dirty_recv),
                max_clients: 2,
                evict_oldest: true,
            },
            input_recv,
            mapping,
            _format_send: format_send,
            dirty_send,
        }
    }
}

// Test: Construct/restart public TCP workers with handshaken clients and stop
//       via RPC or by dropping the RPC sender.
// Expected: Both paths return successfully and close the active connections.
#[test]
fn worker_stop_and_rpc_disconnect_close_active_clients() {
    for stop_rpc in [true, false] {
        let fixture = Fixture::new();
        let address = fixture.params.listener.local_addr().unwrap();
        let worker = if stop_rpc {
            VncWorker::<TcpListener>::new(fixture.params).unwrap()
        } else {
            VncWorker::<TcpListener>::restart(fixture.params).unwrap()
        };
        let mut running = RunningWorker::start(worker);
        let mut client = Client::connect(address);
        if stop_rpc {
            running.rpc().send(WorkerRpc::Stop);
        } else {
            drop(running.send.take());
        }
        running.finish();
        assert_closed(&mut client.stream);
    }
}

// Test: Recover active worker state via restart RPC and start its replacement.
// Expected: Public inspection reports the listener/client/dirty-source status.
//       The old connection closes; listener/policy persist, and pixels,
//       input and dirty notifications survive through the original channels.
#[test]
fn restart_rpc_preserves_listener_framebuffer_and_input_dirty_channels() {
    let mut fixture = Fixture::new();
    fixture
        .mapping
        .write_at(0, &pixel(0x12, 0x34, 0x56))
        .unwrap();
    let address = fixture.params.listener.local_addr().unwrap();
    let worker = VncWorker::<TcpListener>::new(fixture.params).unwrap();
    let running = RunningWorker::start(worker);
    let mut old_client = Client::connect(address);
    old_client.send_update_request(false);
    let initial = old_client.read_update();
    let mut expected = vec![0; 16 * 16 * 4];
    expected[..4].copy_from_slice(&pixel(0x12, 0x34, 0x56));
    assert_raw(&initial, 16, 16, &expected);
    let inspected = block_with_io(async |_driver| {
        let mut inspection = inspect::inspect("", inspect::send(running.rpc(), WorkerRpc::Inspect));
        mesh::CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(inspection.resolve())
            .await
            .unwrap();
        inspection.results()
    });
    match inspected {
        inspect::Node::Dir(entries) => {
            let fields: Vec<_> = entries
                .iter()
                .map(|entry| {
                    let inspect::Node::Value(value) = &entry.node else {
                        panic!("expected a resolved worker field: {entry:?}");
                    };
                    (entry.name.as_str(), value.kind.clone())
                })
                .collect();
            assert_eq!(
                fields,
                [
                    ("client_count", inspect::ValueKind::Unsigned(1)),
                    ("has_dirty_recv", inspect::ValueKind::Bool(true)),
                    (
                        "local_addr",
                        inspect::ValueKind::String(address.to_string())
                    ),
                ]
            );
        }
        other => panic!("worker inspection failed: {other:?}"),
    }
    let state = block_with_io(async |_driver| {
        mesh::CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(running.rpc().call_failable(WorkerRpc::Restart, ()))
            .await
            .unwrap()
            .unwrap()
    });
    running.finish();
    assert_closed(&mut old_client.stream);
    assert_eq!(state.listener.local_addr().unwrap(), address);
    assert_eq!(state.max_clients, 2);
    assert!(state.evict_oldest);
    assert!(state.dirty_recv.is_some());
    let worker = VncWorker::<TcpListener>::restart(state).unwrap();
    let running = RunningWorker::start(worker);
    let mut client = Client::connect(address);
    assert_eq!((client.width, client.height), (16, 16));
    client.send_update_request(false);
    let update = client.read_update();
    assert_raw(&update, 16, 16, &expected);
    client.send_pointer_event(3, 15, 15);
    match wait_for_input(&mut fixture.input_recv) {
        InputData::Mouse(MouseData {
            button_mask: 3,
            x: 0x7fff,
            y: 0x7fff,
        }) => {}
        other => panic!("unexpected restarted input: {other:?}"),
    }
    fixture
        .mapping
        .write_at(0, &pixel(0xaa, 0xbb, 0xcc))
        .unwrap();
    fixture.dirty_send.send(vec![DirtyRect {
        left: 0,
        top: 0,
        right: 16,
        bottom: 16,
    }]);
    client.send_update_request(true);
    let dirty = client.read_update();
    assert_eq!(
        (dirty[0].x, dirty[0].y, dirty[0].width, dirty[0].height),
        (0, 0, 16, 16)
    );
    expected[..4].copy_from_slice(&pixel(0xaa, 0xbb, 0xcc));
    assert_raw(&dirty, 16, 16, &expected);
    running.rpc().send(WorkerRpc::Stop);
    running.finish();
}

// Test: Reach the one-client limit under both policies and send keyboard input.
// Expected: Only the intended connection closes; the survivor forwards exact
//       make/break scancodes through the original input channel.
#[test]
fn client_limit_policy_preserves_the_right_connection_and_keyboard_input() {
    for evict_oldest in [false, true] {
        let mut fixture = Fixture::new();
        fixture.params.max_clients = 1;
        fixture.params.evict_oldest = evict_oldest;
        let address = fixture.params.listener.local_addr().unwrap();
        let worker = VncWorker::<TcpListener>::new(fixture.params).unwrap();
        let running = RunningWorker::start(worker);
        let mut first = Client::connect(address);
        let mut active = if evict_oldest {
            let second = Client::connect(address);
            assert_closed(&mut first.stream);
            second
        } else {
            let mut rejected = TcpStream::connect(address).unwrap();
            rejected
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            assert_closed(&mut rejected);
            first
        };
        for make in [true, false] {
            active
                .stream
                .write_all(&[4, u8::from(make), 0, 0, 0, 0, 0, b'a'])
                .unwrap();
            match wait_for_input(&mut fixture.input_recv) {
                InputData::Keyboard(KeyboardData {
                    code: 0x1e,
                    make: actual,
                }) => assert_eq!(actual, make),
                other => panic!("unexpected key input after client limit: {other:?}"),
            }
        }
        running.rpc().send(WorkerRpc::Stop);
        running.finish();
    }
}

// Test: Send an unsupported client message while another VNC client is active.
// Expected: Only the malformed connection closes; the other client still gets
//       exact framebuffer data and forwards pointer input through the worker.
#[test]
fn malformed_client_message_does_not_disconnect_other_clients() {
    let mut fixture = Fixture::new();
    fixture
        .mapping
        .write_at(0, &pixel(0x12, 0x34, 0x56))
        .unwrap();
    let address = fixture.params.listener.local_addr().unwrap();
    let worker = VncWorker::<TcpListener>::new(fixture.params).unwrap();
    let running = RunningWorker::start(worker);
    let mut malformed = Client::connect(address);
    let mut active = Client::connect(address);
    malformed.stream.write_all(&[0x7f]).unwrap();
    assert_closed(&mut malformed.stream);
    active.send_update_request(false);
    let update = active.read_update();
    let mut expected = vec![0; 16 * 16 * 4];
    expected[..4].copy_from_slice(&pixel(0x12, 0x34, 0x56));
    assert_raw(&update, 16, 16, &expected);
    active.send_pointer_event(1, 15, 15);
    match wait_for_input(&mut fixture.input_recv) {
        InputData::Mouse(MouseData {
            button_mask: 1,
            x: 0x7fff,
            y: 0x7fff,
        }) => {}
        other => panic!("unexpected input after malformed client: {other:?}"),
    }
    running.rpc().send(WorkerRpc::Stop);
    running.finish();
}

// Test: Negotiate RGB332 on one public worker connection while a peer retains
//       the default 32-bit format, then disconnect the converted client.
// Expected: Each receives its own complete wire representation; subsequent
//       framebuffer mutation still reaches the peer without format leakage.
#[test]
fn public_worker_keeps_pixel_formats_and_framebuffers_independent() {
    let fixture = Fixture::new();
    fixture.mapping.write_at(0, &pixel(0xff, 0, 0)).unwrap();
    fixture.mapping.write_at(4, &pixel(0, 0xff, 0)).unwrap();
    fixture.mapping.write_at(8, &pixel(0, 0, 0xff)).unwrap();
    let address = fixture.params.listener.local_addr().unwrap();
    let running = RunningWorker::start(VncWorker::<TcpListener>::new(fixture.params).unwrap());
    let mut compact = Client::connect(address);
    let mut peer = Client::connect(address);
    compact.use_rgb332();
    compact.send_update_request(false);
    let mut compact_bytes = vec![0; 16 * 16];
    compact_bytes[..3].copy_from_slice(&[0x07, 0x38, 0xc0]);
    assert_raw(&compact.read_update(), 16, 16, &compact_bytes);
    let mut peer_bytes = vec![0; 16 * 16 * 4];
    peer_bytes[..12].copy_from_slice(&[0, 0, 255, 0, 0, 255, 0, 0, 255, 0, 0, 0]);
    peer.send_update_request(false);
    assert_raw(&peer.read_update(), 16, 16, &peer_bytes);
    drop(compact);
    fixture
        .mapping
        .write_at(12, &[0x56, 0x34, 0x12, 0])
        .unwrap();
    peer_bytes[12..16].copy_from_slice(&[0x56, 0x34, 0x12, 0]);
    peer.send_update_request(false);
    assert_raw(&peer.read_update(), 16, 16, &peer_bytes);
    running.rpc().send(WorkerRpc::Stop);
    running.finish();
}

// Test: Construct and restart TCP workers with a deliberately unaligned
//       framebuffer mapping offset in task-owned shared memory.
// Expected: Both constructors return a contextual mapping error, not a worker
//       that could proceed with invalid framebuffer access.
#[test]
fn public_worker_constructors_report_framebuffer_mapping_errors() {
    for restart in [false, true] {
        let mut fixture = Fixture::new();
        let memory = alloc_shared_memory(FRAMEBUFFER_SIZE, "vnc-bad-offset-test").unwrap();
        let (_framebuffer, access) = framebuffer::framebuffer(memory, FRAMEBUFFER_SIZE, 1).unwrap();
        fixture.params.framebuffer = access;
        let result = if restart {
            VncWorker::<TcpListener>::restart(fixture.params)
        } else {
            VncWorker::<TcpListener>::new(fixture.params)
        };
        let error = result.err().expect("unaligned mapping must fail");
        assert_eq!(error.to_string(), "failed to map framebuffer");
        assert!(error.chain().nth(1).is_some());
    }
}

// Test: Stop a public worker while a connection has read only the RFB banner.
// Expected: Cancellation terminates the pending handshake and closes its socket.
#[test]
fn public_worker_stop_cancels_an_incomplete_handshake() {
    let fixture = Fixture::new();
    let address = fixture.params.listener.local_addr().unwrap();
    let running = RunningWorker::start(VncWorker::<TcpListener>::new(fixture.params).unwrap());
    let mut client = TcpStream::connect(address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut banner = [0; 12];
    client.read_exact(&mut banner).unwrap();
    assert_eq!(&banner, b"RFB 003.008\n");
    running.rpc().send(WorkerRpc::Stop);
    running.finish();
    assert_closed(&mut client);
}

// Test: Start a public worker with no client slots under each admission policy.
// Expected: Even evict-oldest rejects without an existing client to evict, and
//       the worker remains available for normal RPC shutdown.
#[test]
fn public_worker_zero_client_limit_rejects_under_both_policies() {
    for evict_oldest in [false, true] {
        let mut fixture = Fixture::new();
        fixture.params.max_clients = 0;
        fixture.params.evict_oldest = evict_oldest;
        let address = fixture.params.listener.local_addr().unwrap();
        let running = RunningWorker::start(VncWorker::<TcpListener>::new(fixture.params).unwrap());
        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert_closed(&mut client);
        running.rpc().send(WorkerRpc::Stop);
        running.finish();
    }
}
