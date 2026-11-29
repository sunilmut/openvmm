// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;

mod behavior_tests;

use futures::FutureExt;
use pal_async::DefaultDriver;
use pal_async::async_test;
use serial_core::disconnected::Disconnected;
use task_control::AsyncRun;
use task_control::TaskControl;
use test_with_tracing::test;
use vmbus_channel::test_helpers::GatedRingMem;
use vmbus_channel::test_helpers::gated_channels;
use vmbus_channel::test_helpers::stop_with_timeout;
use vmbus_channel::test_helpers::with_timeout;

struct Worker {
    serial: Serial,
    channel: SerialChannel<GatedRingMem>,
}

impl AsyncRun<()> for Worker {
    async fn run(
        &mut self,
        stop: &mut StopTask<'_>,
        _: &mut (),
    ) -> Result<(), task_control::Cancelled> {
        let check = stop.check_handle()?;
        match stop
            .until_stopped(self.channel.process(&mut self.serial, &check))
            .await?
        {
            Err(Error::Cancelled(cancelled)) => Err(cancelled),
            result => panic!("unexpected serial worker result: {result:?}"),
        }
    }
}

// Test: Stop during negotiation with a legal RX request queued, then restart.
// Expected: Negotiation completes once; the deferred modem packet and queued
//       request survive, and later requests work without renegotiation.
#[async_test]
async fn stop_after_negotiation_preserves_channel_state(driver: DefaultDriver) {
    let (_thread, worker_driver) = pal_async::DefaultPool::spawn_on_thread("serial-stop");
    let (host, guest, gate) = gated_channels(16384);
    let mut guest = MessagePipe::new(guest).unwrap();
    let request = protocol::VersionRequestMessage {
        header: protocol::Header::new_host_request(HostRequests::VERSION),
        requested_version: protocol::ProtocolVersions::MANGANESE,
    };
    let rx_request = protocol::Header::new_host_request(HostRequests::GET_RX_DATA);
    guest.try_send(request.as_bytes()).unwrap();
    guest.try_send(rx_request.as_bytes()).unwrap();
    let mut task = TaskControl::new(Worker {
        serial: Serial::new(Port::Com1, Box::new(Disconnected)),
        channel: SerialChannel::new(MessagePipe::new(host).unwrap()),
    });
    task.insert(&worker_driver, "serial", ());
    assert!(task.start());
    gate.stop(&mut task, &driver).await;
    let mut buffer = [0; 256];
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
    assert!(guest.recv(&mut buffer).now_or_never().is_none());
    assert!(task.start());
    let n = with_timeout(&driver, guest.recv(&mut buffer))
        .await
        .unwrap();
    assert_eq!(
        &buffer[..n],
        protocol::SetModumStatusMessage {
            header: protocol::Header::new_guest_notification(
                protocol::GuestNotifications::SET_MODEM_STATUS,
            ),
            is_connected: 0,
            modem_status: 0x0b,
        }
        .as_bytes()
    );
    let expected = protocol::RxDataResponse {
        header: protocol::Header::new_host_response(HostRequests::GET_RX_DATA),
        buffer_length: 0,
        more_data_available: 0,
        buffer: [0; protocol::UART_MSG_MAX_PAYLOAD],
    };
    for queued in [true, false] {
        if !queued {
            guest.try_send(rx_request.as_bytes()).unwrap();
        }
        let n = with_timeout(&driver, guest.recv(&mut buffer))
            .await
            .unwrap();
        assert_eq!(&buffer[..n], expected.as_bytes());
    }
    assert!(guest.recv(&mut buffer).now_or_never().is_none());
    stop_with_timeout(&mut task, &driver).await;
}
