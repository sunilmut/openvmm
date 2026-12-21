// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Wire protocol, TX/RX streaming, and worker restart unit tests.

use super::*;
use futures::io::AsyncRead;
use futures::io::AsyncWrite;
use std::io;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use test_with_tracing::test;
use vmbus_channel::test_helpers::ReadGate;
use vmbus_ring::FlatRingMem;

mod error_tests;
mod lifecycle_tests;

enum BackendCmd {
    PushInput(Vec<u8>),
    SetMaxWrite(Option<usize>),
    FailWrite,
    Eof,
    Connect,
    Disconnect,
    FailRead,
    FailConnect,
    FailDisconnect,
}

#[derive(Default)]
struct BackendState {
    input: VecDeque<u8>,
    max_write: Option<usize>,
    fail_write: bool,
    eof: bool,
    connect: bool,
    disconnect: bool,
    fail_read: bool,
    fail_connect: bool,
    fail_disconnect: bool,
}

struct BackendHandle {
    cmd_tx: mpsc::Sender<BackendCmd>,
    output_rx: mpsc::Receiver<Vec<u8>>,
    output: Vec<u8>,
    write_pending: Arc<AtomicBool>,
    input_remaining: Arc<AtomicUsize>,
}

impl BackendHandle {
    fn push_input(&self, bytes: &[u8]) {
        self.input_remaining
            .fetch_add(bytes.len(), Ordering::AcqRel);
        self.cmd_tx
            .send(BackendCmd::PushInput(bytes.to_vec()))
            .unwrap();
    }

    fn set_max_write(&self, max: Option<usize>) {
        self.cmd_tx.send(BackendCmd::SetMaxWrite(max)).unwrap();
    }

    fn set_write_pending(&self, pending: bool) {
        self.write_pending.store(pending, Ordering::Release);
    }

    fn send(&self, cmd: BackendCmd) {
        self.cmd_tx.send(cmd).unwrap();
    }

    fn output(&mut self) -> &[u8] {
        while let Ok(chunk) = self.output_rx.try_recv() {
            self.output.extend_from_slice(&chunk);
        }
        &self.output
    }

    fn input_remaining(&self) -> usize {
        self.input_remaining.load(Ordering::Acquire)
    }
}

#[derive(InspectMut)]
struct RecordingIo {
    #[inspect(skip)]
    state: BackendState,
    #[inspect(skip)]
    cmd_rx: mpsc::Receiver<BackendCmd>,
    #[inspect(skip)]
    output_tx: mpsc::Sender<Vec<u8>>,
    #[inspect(skip)]
    connected: Arc<AtomicBool>,
    #[inspect(skip)]
    write_pending: Arc<AtomicBool>,
    #[inspect(skip)]
    input_remaining: Arc<AtomicUsize>,
}

impl RecordingIo {
    fn new(write_pending: bool, max_write: Option<usize>) -> (Self, BackendHandle) {
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (output_tx, output_rx) = mpsc::channel();
        let connected = Arc::new(AtomicBool::new(true));
        let write_pending = Arc::new(AtomicBool::new(write_pending));
        let input_remaining = Arc::new(AtomicUsize::new(0));
        let io = Self {
            state: BackendState {
                max_write,
                ..Default::default()
            },
            cmd_rx,
            output_tx,
            connected,
            write_pending: write_pending.clone(),
            input_remaining: input_remaining.clone(),
        };
        let handle = BackendHandle {
            cmd_tx,
            output_rx,
            output: Vec::new(),
            write_pending,
            input_remaining,
        };
        (io, handle)
    }

    fn drain_cmds(&mut self) {
        while let Ok(cmd) = self.cmd_rx.try_recv() {
            match cmd {
                BackendCmd::PushInput(bytes) => self.state.input.extend(bytes),
                BackendCmd::SetMaxWrite(max) => self.state.max_write = max,
                BackendCmd::FailWrite => self.state.fail_write = true,
                BackendCmd::Eof => self.state.eof = true,
                BackendCmd::Connect => self.state.connect = true,
                BackendCmd::Disconnect => self.state.disconnect = true,
                BackendCmd::FailRead => self.state.fail_read = true,
                BackendCmd::FailConnect => self.state.fail_connect = true,
                BackendCmd::FailDisconnect => self.state.fail_disconnect = true,
            }
        }
    }
}

impl AsyncRead for RecordingIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.drain_cmds();
        if self.state.input.is_empty() {
            if std::mem::take(&mut self.state.fail_read) {
                return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
            }
            if std::mem::take(&mut self.state.eof) {
                self.connected.store(false, Ordering::Release);
                return Poll::Ready(Ok(0));
            }
            return Poll::Pending;
        }
        let count = buf.len().min(self.state.input.len());
        for byte in &mut buf[..count] {
            *byte = self.state.input.pop_front().unwrap();
        }
        self.input_remaining.fetch_sub(count, Ordering::AcqRel);
        Poll::Ready(Ok(count))
    }
}

impl AsyncWrite for RecordingIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.drain_cmds();
        if self.write_pending.load(Ordering::Acquire) {
            return Poll::Pending;
        }
        if std::mem::take(&mut self.state.fail_write) {
            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
        }
        let count = buf.len().min(self.state.max_write.unwrap_or(buf.len()));
        let _ = self.output_tx.send(buf[..count].to_vec());
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl SerialIo for RecordingIo {
    fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    fn poll_connect(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.drain_cmds();
        if std::mem::take(&mut self.state.fail_connect) {
            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
        }
        if !std::mem::take(&mut self.state.connect) {
            return Poll::Pending;
        }
        self.connected.store(true, Ordering::Release);
        Poll::Ready(Ok(()))
    }

    fn poll_disconnect(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.drain_cmds();
        if std::mem::take(&mut self.state.fail_disconnect) {
            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
        }
        if !std::mem::take(&mut self.state.disconnect) {
            return Poll::Pending;
        }
        self.connected.store(false, Ordering::Release);
        Poll::Ready(Ok(()))
    }
}

fn fixture() -> (
    Serial,
    SerialChannel<FlatRingMem>,
    MessagePipe<FlatRingMem>,
    BackendHandle,
) {
    let (host, guest) = vmbus_channel::connected_async_channels(16384);
    let (io, handle) = RecordingIo::new(false, None);
    let serial = Serial::new(Port::Com1, Box::new(io));
    (
        serial,
        SerialChannel::new(MessagePipe::new(host).unwrap()),
        MessagePipe::new(guest).unwrap(),
        handle,
    )
}

fn receive(guest: &mut MessagePipe<FlatRingMem>) -> Vec<u8> {
    let mut buffer = vec![0; protocol::MAX_MESSAGE_SIZE];
    let count = guest
        .recv(&mut buffer)
        .now_or_never()
        .expect("expected response without blocking")
        .unwrap();
    buffer.truncate(count);
    buffer
}

fn assert_no_packet(guest: &mut MessagePipe<FlatRingMem>) {
    let mut buffer = [0; protocol::MAX_MESSAGE_SIZE];
    assert!(guest.recv(&mut buffer).now_or_never().is_none());
}

fn version_request() -> protocol::VersionRequestMessage {
    protocol::VersionRequestMessage {
        header: protocol::Header::new_host_request(HostRequests::VERSION),
        requested_version: protocol::ProtocolVersions::MANGANESE,
    }
}

fn version_response() -> protocol::VersionRequestResponse {
    protocol::VersionRequestResponse {
        header: protocol::Header::new_host_response(HostRequests::VERSION),
        version_accepted: 1,
        pad: 0,
    }
}

fn modem_packet(connected: bool) -> protocol::SetModumStatusMessage {
    protocol::SetModumStatusMessage {
        header: protocol::Header::new_guest_notification(
            protocol::GuestNotifications::SET_MODEM_STATUS,
        ),
        modem_status: if connected { 0xbb } else { 0x0b },
        is_connected: connected.into(),
    }
}

fn rx_available_packet() -> protocol::Header {
    protocol::Header::new_guest_notification(protocol::GuestNotifications::RX_DATA_AVAILABLE)
}

fn tx_completed_packet() -> protocol::Header {
    protocol::Header::new_guest_notification(protocol::GuestNotifications::TX_COMPLETED)
}

fn negotiate(channel: &mut SerialChannel<FlatRingMem>, guest: &mut MessagePipe<FlatRingMem>) {
    guest.try_send(version_request().as_bytes()).unwrap();
    channel.process_init().now_or_never().unwrap().unwrap();
    assert_eq!(receive(guest), version_response().as_bytes());
}

fn negotiate_ready(
    serial: &mut Serial,
    channel: &mut SerialChannel<FlatRingMem>,
    guest: &mut MessagePipe<FlatRingMem>,
) {
    negotiate(channel, guest);
    step(channel, serial);
    assert_eq!(receive(guest), modem_packet(true).as_bytes());
}

fn step(channel: &mut SerialChannel<FlatRingMem>, serial: &mut Serial) {
    assert!(
        channel
            .process_ready(serial)
            .now_or_never()
            .expect("expected one ready protocol event")
            .unwrap()
    );
}

fn tx_message(bytes: &[u8]) -> protocol::TxDataAvailableMessage {
    let mut message = protocol::TxDataAvailableMessage {
        header: protocol::Header::new_host_notification(HostNotifications::TX_DATA_AVAILABLE),
        buffer_length: bytes.len() as u8,
        ..FromZeros::new_zeroed()
    };
    message.buffer[..bytes.len()].copy_from_slice(bytes);
    message
}

fn request_rx(
    serial: &mut Serial,
    channel: &mut SerialChannel<FlatRingMem>,
    guest: &mut MessagePipe<FlatRingMem>,
    expected: &[u8],
    more: bool,
) {
    guest
        .try_send(protocol::Header::new_host_request(HostRequests::GET_RX_DATA).as_bytes())
        .unwrap();
    step(channel, serial);
    let response = protocol::RxDataResponse::read_from_bytes(&receive(guest)).unwrap();
    assert_eq!(
        response.header,
        protocol::Header::new_host_response(HostRequests::GET_RX_DATA)
    );
    assert_eq!(response.buffer_length as usize, expected.len());
    assert_eq!(response.more_data_available, u8::from(more));
    assert_eq!(&response.buffer[..expected.len()], expected);
    assert!(response.buffer[expected.len()..].iter().all(|&b| b == 0));
}

async fn assert_recv_eq(
    driver: &DefaultDriver,
    guest: &mut MessagePipe<GatedRingMem>,
    expected: &[u8],
) {
    let mut buffer = vec![0; protocol::MAX_MESSAGE_SIZE];
    let n = with_timeout(driver, guest.recv(&mut buffer)).await.unwrap();
    assert_eq!(&buffer[..n], expected);
}

fn empty_rx_response() -> protocol::RxDataResponse {
    protocol::RxDataResponse {
        header: protocol::Header::new_host_response(HostRequests::GET_RX_DATA),
        buffer_length: 0,
        more_data_available: 0,
        buffer: [0; protocol::UART_MSG_MAX_PAYLOAD],
    }
}

fn spawn_gated_worker(
    name: &str,
    io: Box<dyn SerialIo>,
) -> (
    std::thread::JoinHandle<()>,
    TaskControl<Worker, ()>,
    MessagePipe<GatedRingMem>,
    ReadGate,
) {
    let (thread, worker_driver) = pal_async::DefaultPool::spawn_on_thread(name);
    let (host, guest, gate) = gated_channels(16384);
    let mut task = TaskControl::new(Worker {
        serial: Serial::new(Port::Com1, io),
        channel: SerialChannel::new(MessagePipe::new(host).unwrap()),
    });
    task.insert(&worker_driver, name, ());
    (thread, task, MessagePipe::new(guest).unwrap(), gate)
}

// Test: Negotiate, observe modem status, read 150 binary RX bytes, then poll.
// Expected: Ordered 64/64/22/0 chunks with exact flags and zero padding.
#[test]
fn negotiated_rx_stream_has_exact_chunks_notifications_and_zero_padding() {
    let (mut serial, mut channel, mut guest, backend) = fixture();
    negotiate_ready(&mut serial, &mut channel, &mut guest);
    let input: Vec<_> = (0..150).map(|value| value as u8 ^ 0x80).collect();
    backend.push_input(&input);
    step(&mut channel, &mut serial);
    assert_eq!(receive(&mut guest), rx_available_packet().as_bytes());
    for (index, expected) in input.chunks(64).chain(std::iter::once(&[][..])).enumerate() {
        request_rx(&mut serial, &mut channel, &mut guest, expected, index < 2);
    }
    assert_no_packet(&mut guest);
}

// Test: Send binary TX with 2-byte backend writes, fail one batch, then retry.
// Expected: Each batch completes once; failed bytes are not replayed.
#[test]
fn tx_partial_writes_complete_once_and_failed_batches_are_not_replayed() {
    let (mut serial, mut channel, mut guest, mut backend) = fixture();
    negotiate_ready(&mut serial, &mut channel, &mut guest);
    backend.set_max_write(Some(2));
    for bytes in [&b"a\0\x81\xffz"[..], &b"second"[..]] {
        guest.try_send(tx_message(bytes).as_bytes()).unwrap();
        step(&mut channel, &mut serial);
        step(&mut channel, &mut serial);
        assert_eq!(receive(&mut guest), tx_completed_packet().as_bytes());
    }
    assert_eq!(backend.output(), b"a\0\x81\xffzsecond");
    backend.send(BackendCmd::FailWrite);
    for bytes in [&b"drop-me"[..], &b"recovered"[..]] {
        guest.try_send(tx_message(bytes).as_bytes()).unwrap();
        step(&mut channel, &mut serial);
        step(&mut channel, &mut serial);
        assert_eq!(receive(&mut guest), tx_completed_packet().as_bytes());
    }
    assert_eq!(backend.output(), b"a\0\x81\xffzsecondrecovered");
    assert_no_packet(&mut guest);
}

// Test: Hold TX backpressured while clearing RX and reading fresh input.
// Expected: RX proceeds independently and releasing TX finishes it intact.
#[test]
fn rx_purge_and_delivery_continue_while_tx_is_backpressured() {
    let (mut serial, mut channel, mut guest, mut backend) = fixture();
    negotiate_ready(&mut serial, &mut channel, &mut guest);
    backend.set_write_pending(true);
    backend.set_max_write(Some(2));
    let transmitted = b"tx\0\x81\xff";
    guest.try_send(tx_message(transmitted).as_bytes()).unwrap();
    step(&mut channel, &mut serial);
    backend.push_input(b"discarded");
    step(&mut channel, &mut serial);
    assert_eq!(receive(&mut guest), rx_available_packet().as_bytes());
    guest
        .try_send(
            protocol::Header::new_host_notification(HostNotifications::RX_CLEAR_BUFFER).as_bytes(),
        )
        .unwrap();
    step(&mut channel, &mut serial);
    let received = [0xff, 0x81, 0, 9];
    backend.push_input(&received);
    step(&mut channel, &mut serial);
    assert_eq!(receive(&mut guest), rx_available_packet().as_bytes());
    request_rx(&mut serial, &mut channel, &mut guest, &received, false);
    assert!(backend.output().is_empty());
    assert_no_packet(&mut guest);
    backend.set_write_pending(false);
    step(&mut channel, &mut serial);
    assert_eq!(receive(&mut guest), tx_completed_packet().as_bytes());
    assert_eq!(backend.output(), transmitted);
    assert_no_packet(&mut guest);
}

// Test: Send 0, 1, 63, and 64 byte TX messages with nonzero unused padding.
// Expected: Only declared bytes reach the backend with one completion each.
#[test]
fn tx_length_boundaries_do_not_transmit_unused_payload() {
    let (mut serial, mut channel, mut guest, mut backend) = fixture();
    negotiate_ready(&mut serial, &mut channel, &mut guest);
    backend.set_max_write(Some(3));
    let mut expected = Vec::new();
    for length in [0, 1, 63, 64] {
        let bytes: Vec<_> = (0..length).map(|value| value as u8 ^ 0x80).collect();
        let mut message = tx_message(&bytes);
        message.buffer[length..].fill(0xff);
        guest.try_send(message.as_bytes()).unwrap();
        step(&mut channel, &mut serial);
        step(&mut channel, &mut serial);
        expected.extend_from_slice(&bytes);
        assert_eq!(backend.output(), expected);
        assert_eq!(receive(&mut guest), tx_completed_packet().as_bytes());
        assert_no_packet(&mut guest);
    }
}

// Test: Stop after negotiation with a queued RX request, then restart.
// Expected: Deferred modem status and queued/subsequent RX requests succeed.
#[async_test]
async fn stop_after_negotiation_delivers_modem_and_queued_rx_on_restart(driver: DefaultDriver) {
    let (_thread, mut task, mut guest, gate) =
        spawn_gated_worker("serial-restart-rx", Box::new(Disconnected));
    let rx_req = protocol::Header::new_host_request(HostRequests::GET_RX_DATA);
    guest.try_send(version_request().as_bytes()).unwrap();
    guest.try_send(rx_req.as_bytes()).unwrap();
    assert!(task.start());
    gate.stop(&mut task, &driver).await;
    assert_recv_eq(&driver, &mut guest, version_response().as_bytes()).await;
    let mut scratch = [0; 256];
    assert!(guest.recv(&mut scratch).now_or_never().is_none());
    assert!(task.start());
    assert_recv_eq(&driver, &mut guest, modem_packet(false).as_bytes()).await;
    let empty_rx = empty_rx_response();
    for send_new in [false, true] {
        if send_new {
            guest.try_send(rx_req.as_bytes()).unwrap();
        }
        assert_recv_eq(&driver, &mut guest, empty_rx.as_bytes()).await;
    }
    stop_with_timeout(&mut task, &driver).await;
}

// Test: Stop the worker with accepted TX pending, restart, then send more TX.
// Expected: Accepted bytes complete once without replay and later TX succeeds.
#[async_test]
async fn accepted_tx_survives_stop_and_restart_without_replay(driver: DefaultDriver) {
    let (io, mut backend) = RecordingIo::new(true, Some(2));
    let (_thread, mut task, mut guest, gate) = spawn_gated_worker("serial-tx-stop", Box::new(io));
    guest.try_send(version_request().as_bytes()).unwrap();
    assert!(task.start());
    gate.stop(&mut task, &driver).await;
    assert_recv_eq(&driver, &mut guest, version_response().as_bytes()).await;
    let accepted = b"accepted\0\x81\xff";
    gate.rearm();
    guest.try_send(tx_message(accepted).as_bytes()).unwrap();
    assert!(task.start());
    gate.stop(&mut task, &driver).await;
    assert_recv_eq(&driver, &mut guest, modem_packet(true).as_bytes()).await;
    assert!(backend.output().is_empty());
    backend.set_write_pending(false);
    assert!(task.start());
    let done = tx_completed_packet();
    assert_recv_eq(&driver, &mut guest, done.as_bytes()).await;
    assert_eq!(backend.output(), accepted);
    let later = b"later\xff\0";
    guest.try_send(tx_message(later).as_bytes()).unwrap();
    assert_recv_eq(&driver, &mut guest, done.as_bytes()).await;
    assert_eq!(backend.output(), [accepted.as_slice(), later].concat());
    stop_with_timeout(&mut task, &driver).await;
}
