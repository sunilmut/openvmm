// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::net::OpenSocketSerialConfig;
use crate::net::SocketSerialBackend;
use crate::net::SocketSerialResolver;
use futures::AsyncRead;
use futures::AsyncReadExt;
use futures::AsyncWriteExt;
use futures::future::poll_fn;
use pal_async::DefaultDriver;
use pal_async::async_test;
use serial_core::SerialIo;
use serial_core::resources::ResolveSerialBackendParams;
use serial_core::resources::SerialBackend;
use std::io::Read;
use std::io::Write;
use std::net::Shutdown;
use std::net::SocketAddr;
use std::net::TcpListener;
use std::net::TcpStream;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use std::time::Duration;
use test_with_tracing::test;
use vm_resource::ResolveResource;

const LOOPBACK_EPHEMERAL_ADDR: &str = "127.0.0.1:0";
const PEER_READ_TIMEOUT: Duration = Duration::from_secs(2);
const DISCARDED_OUTPUT: &[u8] = b"discarded";
const QUEUED_BEFORE_HANDOFF: &[u8] = b"queued-before-handoff";
const FIRST_RESPONSE: &[u8] = b"first-response";
const DISCARD_BETWEEN_PEERS: &[u8] = b"discard-between-peers";
const REPLACEMENT_INPUT: &[u8] = b"replacement";
const SECOND_RESPONSE: &[u8] = b"second-response";

#[cfg(unix)]
const BINARY_INPUT: &[u8] = &[0x00, 0xff, b'\r', b'\n'];
#[cfg(unix)]
const BINARY_OUTPUT: &[u8] = &[0xfe, 0x00, 0x01];

#[cfg(target_os = "linux")]
const ABSTRACT_SOCKET_NAME_LEN: usize = 16;
#[cfg(target_os = "linux")]
const ACCEPTED_INPUT: &[u8] = b"accepted";

fn bind_tcp_with_connected_peer() -> (TcpListener, SocketAddr, TcpStream, TcpStream) {
    let listener = TcpListener::bind(LOOPBACK_EPHEMERAL_ADDR).unwrap();
    let address = listener.local_addr().unwrap();
    let peer = connect_tcp_peer(address, &[]);
    let (current, _) = listener.accept().unwrap();
    (listener, address, current, peer)
}

fn connect_tcp_peer(address: SocketAddr, initial_input: &[u8]) -> TcpStream {
    let mut peer = TcpStream::connect(address).unwrap();
    peer.set_read_timeout(Some(PEER_READ_TIMEOUT)).unwrap();
    if !initial_input.is_empty() {
        peer.write_all(initial_input).unwrap();
    }
    peer
}

fn resolve_socket_backend(
    driver: DefaultDriver,
    config: OpenSocketSerialConfig,
) -> Box<dyn SerialBackend> {
    SocketSerialResolver
        .resolve(
            config,
            ResolveSerialBackendParams {
                driver: Box::new(driver),
                _async_trait_workaround: &(),
            },
        )
        .unwrap()
        .0
}

async fn read_exact_vec<R: AsyncRead + Unpin + ?Sized>(reader: &mut R, len: usize) -> Vec<u8> {
    let mut buf = vec![0; len];
    reader.read_exact(&mut buf).await.unwrap();
    buf
}

// Test: Poll a serial transport created with neither a socket nor a listener.
// Expected: Connect stays pending, disconnect/flush/close complete, reads
//           report EOF, and writes are discarded without restoring carrier.
#[async_test]
async fn disconnected_transport_remains_terminal(driver: DefaultDriver) {
    let mut backend = SocketSerialBackend::new(
        Box::new(driver),
        OpenSocketSerialConfig {
            current: None,
            listener: None,
        },
    )
    .unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(!backend.is_connected());
    assert!(matches!(backend.poll_connect(&mut cx), Poll::Pending));
    assert!(matches!(
        backend.poll_disconnect(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(backend.read(&mut [0; 4]).await.unwrap(), 0);
    assert_eq!(
        backend.write(DISCARDED_OUTPUT).await.unwrap(),
        DISCARDED_OUTPUT.len()
    );
    backend.flush().await.unwrap();
    backend.close().await.unwrap();
    assert!(!backend.is_connected());
    assert!(matches!(backend.poll_connect(&mut cx), Poll::Pending));
}

// Test: Transfer a connected TCP peer and listener through resource config.
// Expected: Queued input and bidirectional output survive handoff, and
//           disconnect stays pending while the current peer remains open.
#[async_test]
async fn tcp_handoff_preserves_queued_io(driver: DefaultDriver) {
    let (listener, address, current, mut first) = bind_tcp_with_connected_peer();
    let mut config = OpenSocketSerialConfig::from(current);
    config.listener = Some(listener.into());
    let backend = SocketSerialBackend::new(Box::new(driver.clone()), config).unwrap();
    first.write_all(QUEUED_BEFORE_HANDOFF).unwrap();
    let _queued_peer = connect_tcp_peer(address, REPLACEMENT_INPUT);

    let mut backend = resolve_socket_backend(driver, backend.into_config());
    poll_fn(|cx| backend.poll_connect(cx)).await.unwrap();
    assert_eq!(
        read_exact_vec(&mut *backend, QUEUED_BEFORE_HANDOFF.len()).await,
        QUEUED_BEFORE_HANDOFF
    );
    backend.write_all(FIRST_RESPONSE).await.unwrap();
    backend.flush().await.unwrap();

    let mut response = vec![0; FIRST_RESPONSE.len()];
    first.read_exact(&mut response).unwrap();
    assert_eq!(response, FIRST_RESPONSE);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(backend.poll_disconnect(&mut cx), Poll::Pending));
}

// Test: Half-close the active TCP peer while a replacement waits on listener.
// Expected: Peer FIN clears carrier without a read, output between peers is
//           discarded, and the retained listener accepts the replacement.
#[async_test]
async fn tcp_half_close_reconnection_accepts_replacement(driver: DefaultDriver) {
    let (listener, address, current, first) = bind_tcp_with_connected_peer();
    let mut config = OpenSocketSerialConfig::from(current);
    config.listener = Some(listener.into());
    let backend = SocketSerialBackend::new(Box::new(driver.clone()), config).unwrap();
    let mut next = connect_tcp_peer(address, REPLACEMENT_INPUT);
    let mut backend = resolve_socket_backend(driver, backend.into_config());

    first.shutdown(Shutdown::Write).unwrap();
    poll_fn(|cx| backend.poll_disconnect(cx)).await.unwrap();
    assert!(!backend.is_connected());
    backend.write_all(DISCARD_BETWEEN_PEERS).await.unwrap();

    poll_fn(|cx| backend.poll_connect(cx)).await.unwrap();
    assert_eq!(
        read_exact_vec(&mut *backend, REPLACEMENT_INPUT.len()).await,
        REPLACEMENT_INPUT
    );
    backend.write_all(SECOND_RESPONSE).await.unwrap();
    backend.close().await.unwrap();
    let mut response = Vec::new();
    next.read_to_end(&mut response).unwrap();
    assert_eq!(response, SECOND_RESPONSE);
}

// Test: Transfer a connected Unix stream through serial backend config.
// Expected: Binary input and output remain lossless across handoff and
//           closing the backend delivers EOF to the peer.
#[cfg(unix)]
#[async_test]
async fn unix_stream_handoff_preserves_binary_io(driver: DefaultDriver) {
    let (stream, mut peer) = unix_socket::UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(PEER_READ_TIMEOUT)).unwrap();
    let backend = SocketSerialBackend::new(Box::new(driver.clone()), stream.into()).unwrap();
    peer.write_all(BINARY_INPUT).unwrap();

    let mut backend = SocketSerialBackend::new(Box::new(driver), backend.into_config()).unwrap();
    assert_eq!(
        read_exact_vec(&mut backend, BINARY_INPUT.len()).await,
        BINARY_INPUT
    );
    backend.write_all(BINARY_OUTPUT).await.unwrap();
    backend.close().await.unwrap();

    let mut response = Vec::new();
    peer.read_to_end(&mut response).unwrap();
    assert_eq!(response, BINARY_OUTPUT);
}

// Test: Transfer an abstract Unix listener through serial backend config.
// Expected: The reconstructed backend accepts a peer without filesystem paths,
//           delivers its input, and clears carrier when the peer drops.
#[cfg(target_os = "linux")]
#[async_test]
async fn unix_abstract_listener_handoff_accepts_peer(driver: DefaultDriver) {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::SocketAddr;
    use unix_socket::UnixListener;
    use unix_socket::UnixStream;

    let mut name = [0; ABSTRACT_SOCKET_NAME_LEN];
    getrandom::fill(&mut name).unwrap();
    let address = SocketAddr::from_abstract_name(name).unwrap();
    let listener = UnixListener::bind_addr(&address).unwrap();
    let backend = SocketSerialBackend::new(Box::new(driver.clone()), listener.into()).unwrap();
    let mut backend = SocketSerialBackend::new(Box::new(driver), backend.into_config()).unwrap();

    let mut peer = UnixStream::connect_addr(&address).unwrap();
    peer.write_all(ACCEPTED_INPUT).unwrap();
    poll_fn(|cx| backend.poll_connect(cx)).await.unwrap();
    assert_eq!(
        read_exact_vec(&mut backend, ACCEPTED_INPUT.len()).await,
        ACCEPTED_INPUT
    );
    drop(peer);
    poll_fn(|cx| backend.poll_disconnect(cx)).await.unwrap();
    assert!(!backend.is_connected());
}
