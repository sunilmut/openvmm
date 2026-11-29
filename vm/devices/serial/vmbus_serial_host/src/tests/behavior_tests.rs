// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use futures::io::AsyncRead;
use futures::io::AsyncWrite;
use parking_lot::Mutex;
use std::io;
use std::sync::Arc;
use test_with_tracing::test;
use vmbus_ring::FlatRingMem;

mod error_tests;
mod lifecycle_tests;

#[derive(Default)]
struct Backend {
    input: VecDeque<u8>,
    output: Vec<u8>,
    max_write: Option<usize>,
    fail_write: bool,
    write_pending: bool,
    disconnected: bool,
    eof: bool,
    connect: bool,
    disconnect: bool,
    fail_read: bool,
    fail_connect: bool,
    fail_disconnect: bool,
}

#[derive(InspectMut)]
struct RecordingIo {
    #[inspect(skip)]
    backend: Arc<Mutex<Backend>>,
}

impl AsyncRead for RecordingIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut backend = self.backend.lock();
        if backend.input.is_empty() {
            if std::mem::take(&mut backend.fail_read) {
                return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
            }
            if std::mem::take(&mut backend.eof) {
                backend.disconnected = true;
                return Poll::Ready(Ok(0));
            }
            return Poll::Pending;
        }
        let count = buf.len().min(backend.input.len());
        for byte in &mut buf[..count] {
            *byte = backend.input.pop_front().unwrap();
        }
        Poll::Ready(Ok(count))
    }
}

impl AsyncWrite for RecordingIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut backend = self.backend.lock();
        if backend.write_pending {
            return Poll::Pending;
        }
        if std::mem::take(&mut backend.fail_write) {
            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
        }
        let count = buf.len().min(backend.max_write.unwrap_or(buf.len()));
        backend.output.extend_from_slice(&buf[..count]);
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
        !self.backend.lock().disconnected
    }
    fn poll_connect(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut backend = self.backend.lock();
        if std::mem::take(&mut backend.fail_connect) {
            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
        }
        if !std::mem::take(&mut backend.connect) {
            return Poll::Pending;
        }
        backend.disconnected = false;
        Poll::Ready(Ok(()))
    }
    fn poll_disconnect(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut backend = self.backend.lock();
        if std::mem::take(&mut backend.fail_disconnect) {
            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
        }
        if !std::mem::take(&mut backend.disconnect) {
            return Poll::Pending;
        }
        backend.disconnected = true;
        Poll::Ready(Ok(()))
    }
}

fn fixture() -> (
    Serial,
    SerialChannel<FlatRingMem>,
    MessagePipe<FlatRingMem>,
    Arc<Mutex<Backend>>,
) {
    let (host, guest) = vmbus_channel::connected_async_channels(16384);
    let backend = Arc::new(Mutex::new(Backend::default()));
    let serial = Serial::new(
        Port::Com1,
        Box::new(RecordingIo {
            backend: backend.clone(),
        }),
    );
    (
        serial,
        SerialChannel::new(MessagePipe::new(host).unwrap()),
        MessagePipe::new(guest).unwrap(),
        backend,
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

fn negotiate(channel: &mut SerialChannel<FlatRingMem>, guest: &mut MessagePipe<FlatRingMem>) {
    guest
        .try_send(
            protocol::VersionRequestMessage {
                header: protocol::Header::new_host_request(HostRequests::VERSION),
                requested_version: protocol::ProtocolVersions::MANGANESE,
            }
            .as_bytes(),
        )
        .unwrap();
    channel.process_init().now_or_never().unwrap().unwrap();
    assert_eq!(
        receive(guest),
        protocol::VersionRequestResponse {
            header: protocol::Header::new_host_response(HostRequests::VERSION),
            version_accepted: 1,
            pad: 0
        }
        .as_bytes()
    );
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
        ..Default::default()
    };
    message.buffer[..bytes.len()].copy_from_slice(bytes);
    message
}

// Test: Negotiate the ring protocol, observe the modem, receive 150 binary bytes
//       through repeated GET_RX_DATA requests, then query the empty buffer.
// Expected: Exact version/modem packets, one RX notification, ordered 64/64/22
//       chunks with correct more-data flags and zero padding, and no stale bytes.
#[test]
fn negotiated_rx_stream_has_exact_chunks_notifications_and_zero_padding() {
    let (mut serial, mut channel, mut guest, backend) = fixture();
    negotiate(&mut channel, &mut guest);
    step(&mut channel, &mut serial);
    assert_eq!(
        receive(&mut guest),
        protocol::SetModumStatusMessage {
            header: protocol::Header::new_guest_notification(
                protocol::GuestNotifications::SET_MODEM_STATUS
            ),
            modem_status: 0xbb,
            is_connected: 1
        }
        .as_bytes()
    );
    let input: Vec<_> = (0..150).map(|value| value as u8 ^ 0x80).collect();
    backend.lock().input.extend(&input);
    step(&mut channel, &mut serial);
    assert_eq!(
        receive(&mut guest),
        protocol::Header::new_guest_notification(protocol::GuestNotifications::RX_DATA_AVAILABLE)
            .as_bytes()
    );
    for (index, expected) in input.chunks(64).chain(std::iter::once(&[][..])).enumerate() {
        guest
            .try_send(protocol::Header::new_host_request(HostRequests::GET_RX_DATA).as_bytes())
            .unwrap();
        step(&mut channel, &mut serial);
        let bytes = receive(&mut guest);
        let response = protocol::RxDataResponse::read_from_bytes(&bytes).unwrap();
        assert_eq!(
            response.header,
            protocol::Header::new_host_response(HostRequests::GET_RX_DATA)
        );
        assert_eq!(response.buffer_length as usize, expected.len());
        assert_eq!(response.more_data_available, u8::from(index < 2));
        assert_eq!(&response.buffer[..expected.len()], expected);
        assert!(
            response.buffer[expected.len()..]
                .iter()
                .all(|&byte| byte == 0)
        );
    }
    let mut buffer = [0; 512];
    assert!(guest.recv(&mut buffer).now_or_never().is_none());
}

// Test: Send binary TX batches with two-byte backend writes, fail one batch,
//       then submit a later batch.
// Expected: Accepted bytes are written once in order, each batch completes once,
//       failed bytes are not replayed, and later TX still works.
#[test]
fn tx_partial_writes_complete_once_and_failed_batches_are_not_replayed() {
    let (mut serial, mut channel, mut guest, backend) = fixture();
    negotiate(&mut channel, &mut guest);
    step(&mut channel, &mut serial);
    receive(&mut guest);
    backend.lock().max_write = Some(2);
    for bytes in [&b"a\0\x81\xffz"[..], &b"second"[..]] {
        guest.try_send(tx_message(bytes).as_bytes()).unwrap();
        step(&mut channel, &mut serial);
        step(&mut channel, &mut serial);
        assert_eq!(
            receive(&mut guest),
            protocol::Header::new_guest_notification(protocol::GuestNotifications::TX_COMPLETED)
                .as_bytes()
        );
    }
    assert_eq!(backend.lock().output, b"a\0\x81\xffzsecond");
    backend.lock().fail_write = true;
    for bytes in [&b"drop-me"[..], &b"recovered"[..]] {
        guest.try_send(tx_message(bytes).as_bytes()).unwrap();
        step(&mut channel, &mut serial);
        step(&mut channel, &mut serial);
        assert_eq!(
            receive(&mut guest),
            protocol::Header::new_guest_notification(protocol::GuestNotifications::TX_COMPLETED)
                .as_bytes()
        );
    }
    assert_eq!(backend.lock().output, b"a\0\x81\xffzsecondrecovered");
    let mut buffer = [0; 512];
    assert!(guest.recv(&mut buffer).now_or_never().is_none());
}

// Test: Keep TX backpressured while clearing RX and reading fresh binary input.
// Expected: RX continues independently, its purge leaves pending TX intact,
//       and releasing TX delivers its exact bytes with one completion.
#[test]
fn rx_purge_and_delivery_continue_while_tx_is_backpressured() {
    let (mut serial, mut channel, mut guest, backend) = fixture();
    negotiate(&mut channel, &mut guest);
    step(&mut channel, &mut serial);
    receive(&mut guest);
    {
        let mut backend = backend.lock();
        backend.write_pending = true;
        backend.max_write = Some(2);
    }
    let transmitted = b"tx\0\x81\xff";
    guest.try_send(tx_message(transmitted).as_bytes()).unwrap();
    step(&mut channel, &mut serial);
    backend.lock().input.extend(b"discarded");
    step(&mut channel, &mut serial);
    assert_eq!(
        receive(&mut guest),
        protocol::Header::new_guest_notification(protocol::GuestNotifications::RX_DATA_AVAILABLE)
            .as_bytes()
    );
    guest
        .try_send(
            protocol::Header::new_host_notification(HostNotifications::RX_CLEAR_BUFFER).as_bytes(),
        )
        .unwrap();
    step(&mut channel, &mut serial);
    let received = [0xff, 0x81, 0, 9];
    backend.lock().input.extend(received);
    step(&mut channel, &mut serial);
    assert_eq!(
        receive(&mut guest),
        protocol::Header::new_guest_notification(protocol::GuestNotifications::RX_DATA_AVAILABLE)
            .as_bytes()
    );
    guest
        .try_send(protocol::Header::new_host_request(HostRequests::GET_RX_DATA).as_bytes())
        .unwrap();
    step(&mut channel, &mut serial);
    let response = protocol::RxDataResponse::read_from_bytes(&receive(&mut guest)).unwrap();
    assert_eq!(
        response.header,
        protocol::Header::new_host_response(HostRequests::GET_RX_DATA)
    );
    assert_eq!(response.buffer_length as usize, received.len());
    assert_eq!(response.more_data_available, 0);
    assert_eq!(&response.buffer[..received.len()], &received);
    assert!(
        response.buffer[received.len()..]
            .iter()
            .all(|byte| *byte == 0)
    );
    assert!(backend.lock().output.is_empty());
    let mut buffer = [0; 512];
    assert!(guest.recv(&mut buffer).now_or_never().is_none());
    backend.lock().write_pending = false;
    step(&mut channel, &mut serial);
    assert_eq!(
        receive(&mut guest),
        protocol::Header::new_guest_notification(protocol::GuestNotifications::TX_COMPLETED)
            .as_bytes()
    );
    assert_eq!(backend.lock().output, transmitted);
    assert!(guest.recv(&mut buffer).now_or_never().is_none());
}

// Test: Send empty, one-byte, near-full and full TX with nonzero unused payload.
// Expected: Only declared bytes reach the backend, in order; each accepted batch
//       completes exactly once, including the empty batch.
#[test]
fn tx_length_boundaries_do_not_transmit_unused_payload() {
    let (mut serial, mut channel, mut guest, backend) = fixture();
    negotiate(&mut channel, &mut guest);
    step(&mut channel, &mut serial);
    receive(&mut guest);
    backend.lock().max_write = Some(3);
    let mut expected = Vec::new();
    for length in [0, 1, 63, 64] {
        let bytes: Vec<_> = (0..length).map(|value| value as u8 ^ 0x80).collect();
        let mut message = tx_message(&bytes);
        message.buffer[length..].fill(0xff);
        guest.try_send(message.as_bytes()).unwrap();
        step(&mut channel, &mut serial);
        step(&mut channel, &mut serial);
        expected.extend_from_slice(&bytes);
        assert_eq!(backend.lock().output, expected);
        assert_eq!(
            receive(&mut guest),
            protocol::Header::new_guest_notification(protocol::GuestNotifications::TX_COMPLETED)
                .as_bytes()
        );
        let mut buffer = [0; protocol::MAX_MESSAGE_SIZE];
        assert!(guest.recv(&mut buffer).now_or_never().is_none());
    }
}

// Test: Request stop while the real worker admits binary TX, then restart it
//       and submit another batch after the first completion.
// Expected: Accepted bytes survive cancellation and partial writes, with one
//       completion per batch; the restarted worker remains usable.
#[async_test]
async fn accepted_tx_survives_stop_and_restart_without_replay(driver: DefaultDriver) {
    let (_thread, worker_driver) = pal_async::DefaultPool::spawn_on_thread("serial-tx-stop");
    let (host, guest, gate) = gated_channels(16384);
    let mut guest = MessagePipe::new(guest).unwrap();
    let backend = Arc::new(Mutex::new(Backend {
        write_pending: true,
        max_write: Some(2),
        ..Default::default()
    }));
    let mut task = TaskControl::new(Worker {
        serial: Serial::new(
            Port::Com1,
            Box::new(RecordingIo {
                backend: backend.clone(),
            }),
        ),
        channel: SerialChannel::new(MessagePipe::new(host).unwrap()),
    });
    task.insert(&worker_driver, "serial-tx", ());
    guest
        .try_send(
            protocol::VersionRequestMessage {
                header: protocol::Header::new_host_request(HostRequests::VERSION),
                requested_version: protocol::ProtocolVersions::MANGANESE,
            }
            .as_bytes(),
        )
        .unwrap();
    assert!(task.start());
    gate.stop(&mut task, &driver).await;
    let mut buffer = [0; protocol::MAX_MESSAGE_SIZE];
    let n = with_timeout(&driver, guest.recv(&mut buffer))
        .await
        .unwrap();
    assert_eq!(
        &buffer[..n],
        protocol::VersionRequestResponse {
            header: protocol::Header::new_host_response(HostRequests::VERSION),
            version_accepted: 1,
            pad: 0,
        }
        .as_bytes()
    );

    let accepted = b"accepted\0\x81\xff";
    gate.rearm();
    guest.try_send(tx_message(accepted).as_bytes()).unwrap();
    assert!(task.start());
    gate.stop(&mut task, &driver).await;
    let n = with_timeout(&driver, guest.recv(&mut buffer))
        .await
        .unwrap();
    assert_eq!(
        &buffer[..n],
        protocol::SetModumStatusMessage {
            header: protocol::Header::new_guest_notification(
                protocol::GuestNotifications::SET_MODEM_STATUS,
            ),
            is_connected: 1,
            modem_status: 0xbb,
        }
        .as_bytes()
    );
    assert!(guest.recv(&mut buffer).now_or_never().is_none());
    assert!(backend.lock().output.is_empty());

    backend.lock().write_pending = false;
    assert!(task.start());
    let completion =
        protocol::Header::new_guest_notification(protocol::GuestNotifications::TX_COMPLETED);
    let n = with_timeout(&driver, guest.recv(&mut buffer))
        .await
        .unwrap();
    assert_eq!(&buffer[..n], completion.as_bytes());
    assert_eq!(backend.lock().output, accepted);
    let later = b"later\xff\0";
    guest.try_send(tx_message(later).as_bytes()).unwrap();
    let n = with_timeout(&driver, guest.recv(&mut buffer))
        .await
        .unwrap();
    assert_eq!(&buffer[..n], completion.as_bytes());
    assert_eq!(
        backend.lock().output,
        [accepted.as_slice(), later.as_slice()].concat()
    );
    assert!(guest.recv(&mut buffer).now_or_never().is_none());
    stop_with_timeout(&mut task, &driver).await;
}
