// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use mesh::rpc::RpcSend;
use pal_async::DefaultDriver;
use pal_async::async_test;
use task_control::AsyncRun;
use task_control::TaskControl;
use test_with_tracing::test;
use vmbus_async::pipe::MessagePipe;
use vmbus_channel::test_helpers::GatedRingMem;
use vmbus_channel::test_helpers::gated_channels;
use vmbus_channel::test_helpers::stop_with_timeout;
use vmbus_channel::test_helpers::with_timeout;

struct Worker {
    ic: KvpIc,
    channel: KvpChannel<GatedRingMem>,
}

impl AsyncRun<()> for Worker {
    async fn run(&mut self, stop: &mut StopTask<'_>, _: &mut ()) -> Result<(), Cancelled> {
        let check = stop.check_handle()?;
        stop.until_stopped(self.channel.process(&mut self.ic, &check))
            .await?
    }
}

// Test: Stop after rejecting one packet with a valid negotiation already queued.
// Expected: Restart consumes the preserved response and public KVP RPCs progress
//       without sending another negotiation request.
#[async_test]
async fn stop_between_rejected_responses_keeps_kvp_negotiation(driver: DefaultDriver) {
    let (_thread, worker_driver) = pal_async::DefaultPool::spawn_on_thread("kvp-stop");
    for malformed in [false, true] {
        let (host, guest, gate) = gated_channels(16384);
        let mut guest = MessagePipe::new(guest).unwrap();
        let response = hyperv_ic_protocol::Header {
            message_type: hyperv_ic_protocol::MessageType::KVP_EXCHANGE,
            flags: HeaderFlags::new()
                .with_response(true)
                .with_transaction(true),
            ..FromZeros::new_zeroed()
        };
        guest
            .try_send(if malformed { &[0] } else { response.as_bytes() })
            .unwrap();
        guest
            .try_send(&crate::test_helpers::negotiation_response(
                proto::KVP_VERSION_5,
            ))
            .unwrap();
        let (send, recv) = mesh::channel();
        let mut task = TaskControl::new(Worker {
            ic: KvpIc::new(recv),
            channel: KvpChannel::new(host, None).unwrap(),
        });
        task.insert(&worker_driver, "kvp", ());
        assert!(task.start());
        gate.stop(&mut task, &driver).await;
        let mut guest = crate::test_helpers::Guest::from_pipe(&driver, guest);
        let offer = guest
            .receive(hyperv_ic_protocol::MessageType::VERSION_NEGOTIATION)
            .await;
        assert_eq!(offer.header.transaction_id, 0);
        let ready = send.call_failable(KvpConnectRpc::WaitForGuest, ());
        assert!(task.start());
        let (rpc, _disconnected) = with_timeout(&driver, ready).await.unwrap();
        let result = rpc.call_failable(
            KvpRpc::Enumerate,
            hyperv_ic_resources::kvp::EnumerateParams {
                pool: hyperv_ic_resources::kvp::KvpPool::Guest,
                index: 7,
            },
        );
        let frame = guest
            .receive(hyperv_ic_protocol::MessageType::KVP_EXCHANGE)
            .await;
        assert_eq!(frame.header.transaction_id, 1);
        guest.respond(&frame, Status::NO_MORE_ITEMS, &[]).await;
        assert!(with_timeout(&driver, result).await.unwrap().is_none());
        stop_with_timeout(&mut task, &driver).await;
    }
}
