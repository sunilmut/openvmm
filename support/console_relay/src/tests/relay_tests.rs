// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use std::io;
use test_with_tracing::test;
use unix_socket::UnixStream;

// Test: Cancel a pending relay before and after accepting a terminal, then
//       reuse both borrowed endpoints in both directions.
// Expected: Cancellation releases the borrows without closing either endpoint;
//       exact binary traffic and independent output EOF still work afterward.
#[async_test]
async fn cancelling_pending_relay_preserves_borrowed_endpoints(driver: DefaultDriver) {
    for accept_first in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cancel.sock");
        let mut console = Console::new_from_path(driver.clone(), &path).unwrap();
        let mut terminal = if accept_first {
            Some(PolledSocket::connect_unix(&driver, &path).await.unwrap())
        } else {
            None
        };
        if let Some(terminal) = &mut terminal {
            console.write_all(b"accepted").await.unwrap();
            let mut greeting = [0; 8];
            terminal.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, b"accepted");
        }
        let (application, peer) = UnixStream::pair().unwrap();
        let mut application = PolledSocket::new(&driver, application).unwrap();
        let mut peer = PolledSocket::new(&driver, peer).unwrap();

        let mut relay = Box::pin(console.relay(&mut application));
        assert!(futures::poll!(relay.as_mut()).is_pending());
        drop(relay);
        let mut terminal = match terminal {
            Some(terminal) => terminal,
            None => PolledSocket::connect_unix(&driver, &path).await.unwrap(),
        };

        console.write_all(b"console\0\xff").await.unwrap();
        let mut console_output = [0; 9];
        terminal.read_exact(&mut console_output).await.unwrap();
        assert_eq!(&console_output, b"console\0\xff");
        terminal.write_all(b"terminal\0\xfe").await.unwrap();
        let mut console_input = [0; 10];
        console.read_exact(&mut console_input).await.unwrap();
        assert_eq!(&console_input, b"terminal\0\xfe");

        application.write_all(b"application\0\xfd").await.unwrap();
        let mut app_output = [0; 13];
        peer.read_exact(&mut app_output).await.unwrap();
        assert_eq!(&app_output, b"application\0\xfd");
        peer.write_all(b"peer\0\xfc").await.unwrap();
        let mut app_input = [0; 6];
        application.read_exact(&mut app_input).await.unwrap();
        assert_eq!(&app_input, b"peer\0\xfc");

        console.close().await.unwrap();
        application.close().await.unwrap();
        assert_eq!(terminal.read(&mut console_output).await.unwrap(), 0);
        assert_eq!(peer.read(&mut app_output).await.unwrap(), 0);
        terminal.close().await.unwrap();
        peer.close().await.unwrap();
        assert_eq!(console.read(&mut console_input).await.unwrap(), 0);
        assert_eq!(application.read(&mut app_input).await.unwrap(), 0);
    }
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

// Test: Accept a terminal, then relay to an in-memory application that rejects
//       either reads or writes while the opposite direction remains pending.
// Expected: The original error kind/message reaches the caller without waiting
//       for the other direction; failed writes close the application output.
#[async_test]
async fn relay_preserves_application_errors_and_closes_failed_output(driver: DefaultDriver) {
    for fail_read in [true, false] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("error.sock");
        let mut console = Console::new_from_path(driver.clone(), &path).unwrap();
        let mut terminal = PolledSocket::connect_unix(&driver, &path).await.unwrap();
        console.write_all(b"ready").await.unwrap();
        let mut greeting = [0; 5];
        terminal.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"ready");
        let mut application = FaultIo {
            fail_read,
            written: Vec::new(),
            closes: 0,
        };
        if !fail_read {
            terminal.write_all(b"rejected\0\xff").await.unwrap();
        }

        let error = console.relay(&mut application).await.unwrap_err();
        let cause = error.downcast_ref::<io::Error>().unwrap();
        if fail_read {
            assert_eq!(cause.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(cause.to_string(), "application read refused");
            assert!(application.written.is_empty());
            assert_eq!(application.closes, 0);
            let mut response = Vec::new();
            terminal.read_to_end(&mut response).await.unwrap();
            assert!(response.is_empty());
        } else {
            assert_eq!(cause.kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(cause.to_string(), "application write refused");
            assert_eq!(application.written, b"rejected\0\xff");
            assert_eq!(application.closes, 1);
        }
    }
}

// Test: Flush and close output before a client connects, then make the first
//       connected operation a write rather than an input read.
// Expected: Idle operations do not consume the listener; output accepts the
//       client, preserves binary bytes, and half-close leaves input usable.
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
