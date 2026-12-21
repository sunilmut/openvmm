// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unix listener lifecycle and cancellation tests for the RPC server.

use super::*;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pal_async::task::Spawn;
use std::time::Duration;
use test_with_tracing::test;

pub(super) struct SocketPath(pub(super) std::path::PathBuf);

impl SocketPath {
    /// Binds a unique test socket before taking ownership of its path cleanup.
    pub(super) fn bind() -> (Self, unix_socket::UnixListener) {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rpc-{}-{stamp:x}-{sequence}.sock",
            std::process::id()
        ));
        let listener = unix_socket::UnixListener::bind(&path).unwrap();
        (Self(path), listener)
    }
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_file(&self.0) {
            if error.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(
                    path = %self.0.display(),
                    %error,
                    "Failed to remove test socket"
                );
            }
        }
    }
}

async fn run_listener_roundtrip(driver: &DefaultDriver) {
    let (path, listener) = SocketPath::bind();
    let mut server = Server::new();
    let mut incoming = server.add_service::<items::Example>();
    let (cancel, cancelled) = mesh::oneshot();
    let run_driver = driver.clone();
    let server_task = driver.spawn("ttrpc-listener", async move {
        server.run(&run_driver, listener, cancelled).await
    });
    let handler = driver.spawn("ttrpc-listener-handler", async move {
        let (context, rpc) = incoming.next().await.unwrap();
        assert!(context.deadline().is_some());
        match rpc {
            items::Example::Method1(input, response) => {
                assert_eq!(input.foo, "input");
                response.send(Ok(items::Method1Response {
                    foo: "output".into(),
                    bar: input.bar,
                }));
            }
            _ => panic!("unexpected method"),
        }
    });
    let dialer = crate::client::UnixDialier::new(driver.clone(), path.0.clone());
    let client = Client::new(driver, dialer);
    let output = client
        .call()
        .timeout(Some(Duration::from_secs(2)))
        .start(
            items::Example::Method1,
            items::Method1Request {
                foo: "input".into(),
                bar: "echo".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        (output.foo.as_str(), output.bar.as_str()),
        ("output", "echo")
    );
    client.shutdown().await;
    handler.await;
    cancel.send(());
    server_task.await.unwrap();
}

// Test: Serve a request through a Unix listener and cancel its accept loop.
// Expected: Call reaches the registered service and cancel stops cleanly.
#[async_test]
async fn listener_accepts_requests_and_stops_on_cancel(driver: DefaultDriver) {
    let mut timeout = mesh::CancelContext::new().with_timeout(Duration::from_secs(5));
    timeout
        .until_cancelled(run_listener_roundtrip(&driver))
        .await
        .expect("ttrpc listener test timed out");
}
