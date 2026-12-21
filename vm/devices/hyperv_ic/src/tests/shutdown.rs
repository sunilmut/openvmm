// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral tests for shutdown IC readiness, retry, and save/restore.

use crate::shutdown::ShutdownIc;
use crate::test_helpers::Guest;
use crate::test_helpers::restore;
use crate::test_helpers::start;
use hyperv_ic_protocol::MessageType;
use hyperv_ic_protocol::Status;
use hyperv_ic_protocol::shutdown as proto;
use hyperv_ic_resources::shutdown::ShutdownParams;
use hyperv_ic_resources::shutdown::ShutdownResult;
use hyperv_ic_resources::shutdown::ShutdownRpc;
use hyperv_ic_resources::shutdown::ShutdownType;
use mesh::rpc::RpcSend;
use pal_async::DefaultDriver;
use pal_async::async_test;
use test_with_tracing::test;
use vmbus_channel::test_helpers::stop_with_timeout;
use vmbus_channel::test_helpers::with_timeout;
use zerocopy::FromBytes;

async fn verify_restored_reboot(
    driver: &DefaultDriver,
    guest: &mut Guest,
    send: &mesh::Sender<ShutdownRpc>,
) {
    let _disconnected = with_timeout(driver, send.call(ShutdownRpc::WaitReady, ()))
        .await
        .unwrap();
    let result = send.call(
        ShutdownRpc::Shutdown,
        ShutdownParams {
            shutdown_type: ShutdownType::Reboot,
            force: true,
            message: String::new(),
        },
    );
    // A restored negotiated shutdown channel must not renegotiate first.
    let frame = guest.receive(MessageType::SHUTDOWN).await;
    assert_eq!(frame.header.message_version, proto::SHUTDOWN_VERSION_3_2);
    let message = proto::ShutdownMessage::read_from_bytes(&frame.body).unwrap();
    assert!(message.flags.force() && message.flags.restart() && !message.flags.hibernate());
    guest.respond(&frame, Status::SUCCESS, &[]).await;
    assert_eq!(
        with_timeout(driver, result).await.unwrap(),
        ShutdownResult::Ok
    );
}

fn power_off_params() -> ShutdownParams {
    ShutdownParams {
        shutdown_type: ShutdownType::PowerOff,
        force: false,
        message: String::new(),
    }
}

async fn check_duplicate_and_failed_shutdown(
    driver: &DefaultDriver,
    guest: &mut Guest,
    send: &mesh::Sender<ShutdownRpc>,
) {
    let result = send.call(ShutdownRpc::Shutdown, power_off_params());
    let frame = guest.receive(MessageType::SHUTDOWN).await;
    let dup = with_timeout(driver, send.call(ShutdownRpc::Shutdown, power_off_params()))
        .await
        .unwrap();
    assert_eq!(dup, ShutdownResult::AlreadyInProgress);
    guest.respond(&frame, Status::FAIL, &[]).await;
    let failed = with_timeout(driver, result).await.unwrap();
    assert_eq!(failed, ShutdownResult::Failed(Status::FAIL.0));
}

// Test: Request shutdown before ready, handle failure, and restore idle IC.
// Expected: NotReady/AlreadyInProgress stay distinct; restore keeps v3.2.
#[async_test]
async fn readiness_retry_and_restore_are_visible_to_clients(driver: DefaultDriver) {
    let (send, recv) = mesh::channel();
    let (mut task, mut guest) = start(&driver, ShutdownIc::new(recv));
    let early = with_timeout(
        &driver,
        send.call(ShutdownRpc::Shutdown, power_off_params()),
    )
    .await
    .unwrap();
    assert_eq!(early, ShutdownResult::NotReady);
    let first = send.call(ShutdownRpc::WaitReady, ());
    let second = send.call(ShutdownRpc::WaitReady, ());
    guest.negotiate(proto::SHUTDOWN_VERSION_3_2).await;
    drop(with_timeout(&driver, first).await.unwrap());
    let _second_disconnected = with_timeout(&driver, second).await.unwrap();
    let disconnected = with_timeout(&driver, send.call(ShutdownRpc::WaitReady, ()))
        .await
        .unwrap();
    check_duplicate_and_failed_shutdown(&driver, &mut guest, &send).await;
    stop_with_timeout(&mut task, &driver).await;
    let mut guest = restore(&driver, &mut task);
    assert!(with_timeout(&driver, disconnected).await.is_err());
    assert!(task.start());
    verify_restored_reboot(&driver, &mut guest, &send).await;
    stop_with_timeout(&mut task, &driver).await;
}
