// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Lifecycle unit tests for `VncWorker` RPC, limits, and client isolation.

use super::*;
use mesh::rpc::RpcSend;

fn assert_raw(rects: &[UpdateRect], width: u16, height: u16, payload: &[u8]) {
    assert_eq!(rects.len(), 1);
    assert_eq!(
        (
            rects[0].x,
            rects[0].y,
            rects[0].width,
            rects[0].height,
            rects[0].encoding
        ),
        (0, 0, width, height, ENCODING_TYPE_RAW)
    );
    assert_eq!(rects[0].payload, payload);
}

fn connect_raw(address: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
}

fn assert_closed(stream: &mut TcpStream) {
    let mut byte = [0];
    match stream.read(&mut byte) {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("expected closed connection, got {other:?}"),
    }
}

fn read_rgb332_update(client: &mut Client, width: u16, height: u16) -> Vec<u8> {
    client
        .stream
        .write_all(&[0, 0, 0, 0, 8, 8, 0, 1, 0, 7, 0, 7, 0, 3, 0, 3, 6, 0, 0, 0])
        .unwrap();
    client.send_update_request(false);
    let mut header = [0u8; 4];
    client.stream.read_exact(&mut header).unwrap();
    assert_eq!(
        (header[0], u16::from_be_bytes([header[2], header[3]])),
        (0, 1)
    );
    let mut rect = [0u8; 12];
    client.stream.read_exact(&mut rect).unwrap();
    assert_eq!(
        (
            u16::from_be_bytes([rect[0], rect[1]]),
            u16::from_be_bytes([rect[2], rect[3]]),
            u16::from_be_bytes([rect[4], rect[5]]),
            u16::from_be_bytes([rect[6], rect[7]]),
            u32::from_be_bytes([rect[8], rect[9], rect[10], rect[11]]),
        ),
        (0, 0, width, height, ENCODING_TYPE_RAW)
    );
    let mut payload = vec![0u8; usize::from(width) * usize::from(height)];
    client.stream.read_exact(&mut payload).unwrap();
    payload
}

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

    fn restart(self) -> VncParameters<TcpListener> {
        let state = block_with_io(async |_driver| {
            mesh::CancelContext::new()
                .with_timeout(Duration::from_secs(5))
                .until_cancelled(self.rpc().call_failable(WorkerRpc::Restart, ()))
                .await
                .unwrap()
                .unwrap()
        });
        self.finish();
        state
    }

    fn stop_and_finish(self) {
        self.rpc().send(WorkerRpc::Stop);
        self.finish();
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

fn verify_restarted_client_io(
    address: SocketAddr,
    input_recv: &mut mesh::Receiver<InputData>,
    mapping: &SparseMapping,
    dirty_send: &mesh::Sender<Vec<DirtyRect>>,
    expected: &mut [u8],
) {
    let mut client = Client::connect(address);
    assert_eq!((client.width, client.height), (16, 16));
    client.send_update_request(false);
    assert_raw(&client.read_update(), 16, 16, expected);
    client.send_pointer_event(3, 15, 15);
    assert!(matches!(
        wait_for_input(input_recv),
        InputData::Mouse(MouseData {
            button_mask: 3,
            x: 0x7fff,
            y: 0x7fff
        })
    ));
    mapping.write_at(0, &pixel(0xaa, 0xbb, 0xcc)).unwrap();
    dirty_send.send(vec![DirtyRect {
        left: 0,
        top: 0,
        right: 16,
        bottom: 16,
    }]);
    client.send_update_request(true);
    let dirty = client.read_update();
    expected[..4].copy_from_slice(&pixel(0xaa, 0xbb, 0xcc));
    assert_raw(&dirty, 16, 16, expected);
}

// Test: Construct/restart public TCP workers with handshaken clients and stop
//       via RPC or by dropping the RPC sender.
// Expected: Both paths return cleanly and close the active connections.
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

// Test: Recover active worker state via restart RPC and launch a replacement.
// Expected: The old connection closes, listener/policy persist, and pixels,
//       pointer input, and dirty notifications survive via original channels.
#[test]
fn restart_rpc_preserves_listener_framebuffer_and_input_dirty_channels() {
    let mut fixture = Fixture::new();
    fixture
        .mapping
        .write_at(0, &pixel(0x12, 0x34, 0x56))
        .unwrap();
    let address = fixture.params.listener.local_addr().unwrap();
    let running = RunningWorker::start(VncWorker::<TcpListener>::new(fixture.params).unwrap());
    let mut old_client = Client::connect(address);
    old_client.send_update_request(false);
    let mut expected = vec![0; 16 * 16 * 4];
    expected[..4].copy_from_slice(&pixel(0x12, 0x34, 0x56));
    assert_raw(&old_client.read_update(), 16, 16, &expected);
    let state = running.restart();
    assert_closed(&mut old_client.stream);
    assert_eq!(state.listener.local_addr().unwrap(), address);
    assert_eq!((state.max_clients, state.evict_oldest), (2, true));
    assert!(state.dirty_recv.is_some());
    let running = RunningWorker::start(VncWorker::<TcpListener>::restart(state).unwrap());
    verify_restarted_client_io(
        address,
        &mut fixture.input_recv,
        &fixture.mapping,
        &fixture.dirty_send,
        &mut expected,
    );
    running.stop_and_finish();
}

// Test: Reach the one-client limit under both policies and send key events.
// Expected: Only the intended connection closes; the survivor forwards exact
//       make/break scancodes through the original input channel.
#[test]
fn client_limit_policy_preserves_the_right_connection_and_keyboard_input() {
    for evict_oldest in [false, true] {
        let mut fixture = Fixture::new();
        fixture.params.max_clients = 1;
        fixture.params.evict_oldest = evict_oldest;
        let address = fixture.params.listener.local_addr().unwrap();
        let running = RunningWorker::start(VncWorker::<TcpListener>::new(fixture.params).unwrap());
        let mut first = Client::connect(address);
        let mut active = if evict_oldest {
            let second = Client::connect(address);
            assert_closed(&mut first.stream);
            second
        } else {
            let mut rejected = connect_raw(address);
            assert_closed(&mut rejected);
            first
        };
        for make in [true, false] {
            let msg = [4, u8::from(make), 0, 0, 0, 0, 0, b'a'];
            active.stream.write_all(&msg).unwrap();
            assert!(matches!(
                wait_for_input(&mut fixture.input_recv),
                InputData::Keyboard(KeyboardData { code: 0x1e, make: m }) if m == make
            ));
        }
        running.stop_and_finish();
    }
}

// Test: Send an unsupported client message while another client stays active.
// Expected: Only the malformed client closes; the survivor receives exact
//       framebuffer data and forwards pointer input cleanly.
#[test]
fn malformed_client_message_does_not_disconnect_other_clients() {
    let mut fixture = Fixture::new();
    fixture
        .mapping
        .write_at(0, &pixel(0x12, 0x34, 0x56))
        .unwrap();
    let address = fixture.params.listener.local_addr().unwrap();
    let running = RunningWorker::start(VncWorker::<TcpListener>::new(fixture.params).unwrap());
    let mut malformed = Client::connect(address);
    let mut active = Client::connect(address);
    malformed.stream.write_all(&[0x7f]).unwrap();
    assert_closed(&mut malformed.stream);
    active.send_update_request(false);
    let mut expected = vec![0; 16 * 16 * 4];
    expected[..4].copy_from_slice(&pixel(0x12, 0x34, 0x56));
    assert_raw(&active.read_update(), 16, 16, &expected);
    active.send_pointer_event(1, 15, 15);
    assert!(matches!(
        wait_for_input(&mut fixture.input_recv),
        InputData::Mouse(MouseData {
            button_mask: 1,
            x: 0x7fff,
            y: 0x7fff
        })
    ));
    running.stop_and_finish();
}

// Test: Negotiate RGB332 on one connection while a peer keeps 32-bit pixels,
//       then disconnect the RGB332 client and mutate the framebuffer.
// Expected: Each receives its own wire format, and subsequent updates reach
//       the surviving peer without format leakage.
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
    let mut compact_expected = vec![0; 16 * 16];
    compact_expected[..3].copy_from_slice(&[0x07, 0x38, 0xc0]);
    assert_eq!(read_rgb332_update(&mut compact, 16, 16), compact_expected);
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
    running.stop_and_finish();
}

// Test: Construct and restart TCP workers with an unaligned framebuffer
//       mapping offset in shared memory.
// Expected: Both constructors return the contextual framebuffer mapping error.
#[test]
fn public_worker_constructors_report_framebuffer_mapping_errors() {
    for restart in [false, true] {
        let mut fixture = Fixture::new();
        let memory = alloc_shared_memory(FRAMEBUFFER_SIZE, "vnc-bad-offset-test").unwrap();
        let (_fb, access) = framebuffer::framebuffer(memory, FRAMEBUFFER_SIZE, 1).unwrap();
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

// Test: Stop a public worker while a connection has only read the RFB banner.
// Expected: Cancellation terminates the pending handshake and closes socket.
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
    running.stop_and_finish();
    assert_closed(&mut client);
}

// Test: Start a public worker with zero client slots under each policy.
// Expected: Both policies reject incoming sockets and stop cleanly via RPC.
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
        running.stop_and_finish();
    }
}
