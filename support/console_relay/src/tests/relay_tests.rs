// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Relay cancellation, error propagation, and output-first accept tests.

use super::*;
use std::io;
use unix_socket::UnixStream;

async fn verify_cancel_preserves_endpoints(driver: &DefaultDriver, accept_first: bool) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cancel.sock");
    let mut console = Console::new_from_path(driver.clone(), &path).unwrap();
    let mut terminal = if accept_first {
        let mut t = PolledSocket::connect_unix(driver, &path).await.unwrap();
        console.write_all(b"accepted").await.unwrap();
        let mut greeting = [0; 8];
        t.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"accepted");
        Some(t)
    } else {
        None
    };
    let (application, peer) = UnixStream::pair().unwrap();
    let mut application = PolledSocket::new(driver, application).unwrap();
    let mut peer = PolledSocket::new(driver, peer).unwrap();
    let mut relay = Box::pin(console.relay(&mut application));
    assert!(futures::poll!(relay.as_mut()).is_pending());
    drop(relay);
    let mut terminal = match terminal.take() {
        Some(t) => t,
        None => PolledSocket::connect_unix(driver, &path).await.unwrap(),
    };
    assert_bidirectional_io_and_eof(&mut console, &mut terminal, b"console\0\xff", b"term\0\xfe")
        .await;
    assert_bidirectional_io_and_eof(&mut application, &mut peer, b"app\0\xfd", b"peer\0\xfc").await;
}

async fn assert_bidirectional_io_and_eof<A, B>(a: &mut A, b: &mut B, ab: &[u8], ba: &[u8])
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    a.write_all(ab).await.unwrap();
    let mut got_ab = vec![0; ab.len()];
    b.read_exact(&mut got_ab).await.unwrap();
    assert_eq!(got_ab, ab);
    b.write_all(ba).await.unwrap();
    let mut got_ba = vec![0; ba.len()];
    a.read_exact(&mut got_ba).await.unwrap();
    assert_eq!(got_ba, ba);
    a.close().await.unwrap();
    assert_eq!(b.read(&mut got_ab).await.unwrap(), 0);
    b.close().await.unwrap();
    assert_eq!(a.read(&mut got_ba).await.unwrap(), 0);
}

async fn accept_console_pair(
    driver: &DefaultDriver,
) -> (tempfile::TempDir, Console, PolledSocket<UnixStream>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("error.sock");
    let mut console = Console::new_from_path(driver.clone(), &path).unwrap();
    let mut terminal = PolledSocket::connect_unix(driver, &path).await.unwrap();
    console.write_all(b"ready").await.unwrap();
    let mut greeting = [0; 5];
    terminal.read_exact(&mut greeting).await.unwrap();
    assert_eq!(&greeting, b"ready");
    (dir, console, terminal)
}

struct FaultIo {
    fail_read: bool,
    written: Vec<u8>,
    closes: usize,
}

impl AsyncRead for FaultIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if self.fail_read {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "application read refused",
            )))
        } else {
            Poll::Pending
        }
    }
}

impl AsyncWrite for FaultIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.written.extend_from_slice(buf);
        if self.fail_read {
            Poll::Ready(Ok(buf.len()))
        } else {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "application write refused",
            )))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.closes += 1;
        Poll::Ready(Ok(()))
    }
}

// Test: Cancel a pending relay before accepting a terminal, then reuse both.
// Expected: Cancellation leaves both endpoints open for full binary I/O.
#[async_test]
async fn cancelling_relay_before_accept_preserves_endpoints(driver: DefaultDriver) {
    verify_cancel_preserves_endpoints(&driver, false).await;
}

// Test: Cancel a pending relay after accepting a terminal, then reuse both.
// Expected: Cancellation leaves both endpoints open for full binary I/O.
#[async_test]
async fn cancelling_relay_after_accept_preserves_endpoints(driver: DefaultDriver) {
    verify_cancel_preserves_endpoints(&driver, true).await;
}

// Test: Relay to an application that fails reads while writes stay pending.
// Expected: PermissionDenied error propagates without closing application.
#[async_test]
async fn relay_preserves_application_read_error(driver: DefaultDriver) {
    let (_dir, mut console, mut terminal) = accept_console_pair(&driver).await;
    let mut app = FaultIo {
        fail_read: true,
        written: Vec::new(),
        closes: 0,
    };
    let error = console.relay(&mut app).await.unwrap_err();
    let cause = error.downcast_ref::<io::Error>().unwrap();
    assert_eq!(cause.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(cause.to_string(), "application read refused");
    assert!(app.written.is_empty());
    assert_eq!(app.closes, 0);
    let mut response = Vec::new();
    terminal.read_to_end(&mut response).await.unwrap();
    assert!(response.is_empty());
}

// Test: Relay to an application that fails writes while reads stay pending.
// Expected: BrokenPipe error propagates and closes application output once.
#[async_test]
async fn relay_preserves_application_write_error_and_closes_output(driver: DefaultDriver) {
    let (_dir, mut console, mut terminal) = accept_console_pair(&driver).await;
    let mut app = FaultIo {
        fail_read: false,
        written: Vec::new(),
        closes: 0,
    };
    terminal.write_all(b"rejected\0\xff").await.unwrap();
    let error = console.relay(&mut app).await.unwrap_err();
    let cause = error.downcast_ref::<io::Error>().unwrap();
    assert_eq!(cause.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(cause.to_string(), "application write refused");
    assert_eq!(app.written, b"rejected\0\xff");
    assert_eq!(app.closes, 1);
}

// Test: Flush and close output before connect, then write before reading.
// Expected: Idle ops keep the listener live, write accepts, half-close works.
#[async_test]
async fn output_first_accepts_client_after_idle_flush_and_close(driver: DefaultDriver) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("output-first.sock");
    let mut console = Console::new_from_path(driver.clone(), &path).unwrap();
    console.flush().await.unwrap();
    console.close().await.unwrap();
    let mut terminal = PolledSocket::connect_unix(&driver, &path).await.unwrap();
    console.write_all(b"output-first\0\xff").await.unwrap();
    console.flush().await.unwrap();
    console.close().await.unwrap();
    let mut output = Vec::new();
    terminal.read_to_end(&mut output).await.unwrap();
    assert_eq!(output, b"output-first\0\xff");
    terminal.write_all(b"input-after-eof\0\xfe").await.unwrap();
    terminal.close().await.unwrap();
    let mut input = Vec::new();
    console.read_to_end(&mut input).await.unwrap();
    assert_eq!(input, b"input-after-eof\0\xfe");
}
