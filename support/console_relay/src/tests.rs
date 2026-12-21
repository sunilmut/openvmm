// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Socket, relay, and connection tests for [`Console`].

use super::*;
use futures::future::try_join;
use futures::future::try_join3;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pal_async::socket::PolledSocket;
use std::task::Poll;
use std::task::Waker;
use unix_socket::UnixListener;

mod launch_tests;
mod relay_tests;

#[cfg(target_os = "linux")]
mod stdio_tests;

struct RelayFixture {
    _dir: tempfile::TempDir,
    console: Console,
    listener: PolledSocket<UnixListener>,
    terminal: PolledSocket<unix_socket::UnixStream>,
    application: PolledSocket<unix_socket::UnixStream>,
}

async fn setup_relay_fixture(driver: &DefaultDriver) -> RelayFixture {
    let dir = tempfile::tempdir().unwrap();
    let console_path = dir.path().join("console.sock");
    let app_path = dir.path().join("application.sock");
    let console = Console::new_from_path(driver.clone(), &console_path).unwrap();
    let listener = PolledSocket::new(driver, UnixListener::bind(&app_path).unwrap()).unwrap();
    let terminal = PolledSocket::connect_unix(driver, &console_path)
        .await
        .unwrap();
    let application = PolledSocket::connect_unix(driver, &app_path).await.unwrap();
    RelayFixture {
        _dir: dir,
        console,
        listener,
        terminal,
        application,
    }
}

// Test: Bind a second console at an occupied Unix socket path.
// Expected: Error preserves AddrInUse cause and console-socket context.
#[async_test]
async fn occupied_socket_path_preserves_addr_in_use_error(driver: DefaultDriver) {
    let directory = tempfile::tempdir().unwrap();
    let socket_path = directory.path().join("occupied.sock");
    let _console = Console::new_from_path(driver.clone(), &socket_path).unwrap();
    let error = Console::new_from_path(driver.clone(), &socket_path)
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "failed to create console socket");
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::AddrInUse
    );
}

// Test: Request launching an explicitly missing terminal executable.
// Expected: Error preserves NotFound cause and does not silently fall back.
#[test]
fn missing_explicit_terminal_preserves_not_found_error() {
    let directory = tempfile::tempdir().unwrap();
    let socket_path = directory.path().join("occupied.sock");
    let missing = directory.path().join("missing-terminal");
    let error = launch_console(
        Some(&missing),
        &socket_path,
        ConsoleLaunchOptions::default(),
    )
    .unwrap_err();
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::NotFound
    );
    assert!(error.to_string().contains("failed to launch terminal"));
    assert!(error.to_string().contains("missing-terminal"));
}

// Test: Request synchronous stdio relay to an absent Unix socket.
// Expected: Connection fails before entering terminal raw mode, with the
// original not-found cause and console-socket context intact.
#[test]
fn relay_connection_failure_does_not_require_a_terminal() {
    let directory = tempfile::tempdir().unwrap();
    let error = relay_console(&directory.path().join("absent.sock"), "not opened").unwrap_err();
    assert_eq!(error.to_string(), "failed to connect to console socket");
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::NotFound
    );
}

// Test: Poll read and flush on a console before any client connects.
// Expected: Read returns Pending and flush succeeds without waiting.
#[async_test]
async fn unconnected_console_read_is_pending_and_flush_succeeds(driver: DefaultDriver) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("console.sock");
    let mut console = Console::new_from_path(driver.clone(), &path).unwrap();
    let mut first = [0; 7];
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        Pin::new(&mut console)
            .poll_read(&mut cx, &mut first)
            .is_pending()
    );
    assert!(matches!(
        Pin::new(&mut console).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
}

// Test: Connect a client and transfer binary bytes with output half-close.
// Expected: Every byte arrives in order and output EOF still allows input.
#[async_test]
async fn console_accepts_connections_and_preserves_binary_half_closed_io(driver: DefaultDriver) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("console.sock");
    let mut console = Console::new_from_path(driver.clone(), &path).unwrap();
    let mut client = PolledSocket::connect_unix(&driver, &path).await.unwrap();
    let server = async {
        let mut first = [0; 7];
        console.read_exact(&mut first).await?;
        assert_eq!(&first, b"hello\0\xff");
        console.write_all(b"reply\0\xfe").await?;
        console.flush().await?;
        console.close().await?;
        let mut tail = Vec::new();
        console.read_to_end(&mut tail).await?;
        assert_eq!(tail, b"tail\n");
        std::io::Result::Ok(())
    };
    let peer = async {
        client.write_all(b"hello\0\xff").await?;
        let mut response = Vec::new();
        client.read_to_end(&mut response).await?;
        assert_eq!(response, b"reply\0\xfe");
        client.write_all(b"tail\n").await?;
        client.close().await?;
        std::io::Result::Ok(())
    };
    try_join(server, peer).await.unwrap();
}

// Test: Relay between console and application sockets with dual half-close.
// Expected: Each peer receives only the other's payload and EOF.
#[async_test]
async fn relay_drains_both_directions_and_propagates_half_close(driver: DefaultDriver) {
    let mut f = setup_relay_fixture(&driver).await;
    let relay = async {
        let (stream, _) = f.listener.accept().await?;
        f.console.relay(PolledSocket::new(&driver, stream)?).await
    };
    let term_peer = async {
        f.terminal.write_all(b"terminal\0\xff").await?;
        f.terminal.close().await?;
        let mut response = Vec::new();
        f.terminal.read_to_end(&mut response).await?;
        assert_eq!(response, b"application\0\xfe");
        anyhow::Ok(())
    };
    let app_peer = async {
        f.application.write_all(b"application\0\xfe").await?;
        f.application.close().await?;
        let mut response = Vec::new();
        f.application.read_to_end(&mut response).await?;
        assert_eq!(response, b"terminal\0\xff");
        anyhow::Ok(())
    };
    try_join3(relay, term_peer, app_peer).await.unwrap();
}

// Test: Relay a multi-MiB request, half-close it, then send a large response.
// Expected: Request EOF does not cut off the open response direction.
#[async_test]
async fn relay_preserves_large_response_started_after_request_eof(driver: DefaultDriver) {
    let mut f = setup_relay_fixture(&driver).await;
    let req: Vec<u8> = (0..2 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let resp: Vec<u8> = req.iter().rev().map(|b| b ^ 0x5a).collect();
    let relay = async {
        let (stream, _) = f.listener.accept().await?;
        f.console.relay(PolledSocket::new(&driver, stream)?).await
    };
    let term_peer = async {
        f.terminal.write_all(&req).await?;
        f.terminal.close().await?;
        let mut got = Vec::new();
        f.terminal.read_to_end(&mut got).await?;
        assert_eq!(got, resp);
        anyhow::Ok(())
    };
    let app_peer = async {
        let mut got = Vec::new();
        f.application.read_to_end(&mut got).await?;
        assert_eq!(got, req);
        f.application.write_all(&resp).await?;
        f.application.close().await?;
        anyhow::Ok(())
    };
    try_join3(relay, term_peer, app_peer).await.unwrap();
}
