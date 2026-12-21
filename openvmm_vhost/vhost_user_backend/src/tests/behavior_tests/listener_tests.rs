// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unix socket listener path replacement and disconnect cleanup unit tests.

use super::*;
use test_with_tracing::test;

async fn run_listener_case(driver: &DefaultDriver, malformed: bool) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("device.sock");
    std::fs::write(&path, b"stale socket pathname").unwrap();
    let calls = Arc::new(Mutex::new(RegisterCalls::default()));
    let device = ConfigDevice {
        inner: MockDevice::new(),
        calls: calls.clone(),
    };
    let server = VhostUserDeviceServer::new(Box::new(device), VirtioDeviceControl::new()).unwrap();
    let mut serving = std::pin::pin!(server.run(driver, &path));
    assert!(futures::poll!(serving.as_mut()).is_pending());
    let conn = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
    conn.connect(&socket2::SockAddr::unix(&path).unwrap())
        .unwrap();
    let client = async {
        if malformed {
            assert_eq!(conn.send(&[0x91; 5]).unwrap(), 5);
            conn.shutdown(std::net::Shutdown::Write).unwrap();
            drop(conn);
        } else {
            let stream: UnixStream = conn.into();
            let frontend = VhostUserSocket::new(PolledSocket::new(driver, stream).unwrap());
            assert_eq!(
                exchange(&frontend, VhostUserRequestCode::GET_QUEUE_NUM, &[], false).await,
                2u64.to_le_bytes()
            );
            drop(frontend);
        }
    };
    let (result, ()) = futures::join!(serving, client);
    result.unwrap();
    assert_eq!(calls.lock().resets, 1);
    assert!(calls.lock().reads.is_empty() && calls.lock().writes.is_empty());
}

// Test: Listen over a stale file, then close cleanly or mid-header.
// Expected: Listener replaces stale path, serves replies, and resets once.
#[async_test]
async fn public_listener_replaces_stale_path_and_cleans_up_disconnects(driver: DefaultDriver) {
    for malformed in [false, true] {
        run_listener_case(&driver, malformed).await;
    }
}
