// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use pal_async::DefaultDriver;
use pal_async::async_test;
use task_control::AsyncRun;
use task_control::TaskControl;
use test_with_tracing::test;
use vmbus_async::pipe::MessagePipe;
use vmbus_channel::test_helpers::GatedRingMem;
use vmbus_channel::test_helpers::gated_channels;
use vmbus_channel::test_helpers::stop_with_timeout;
use zerocopy::FromBytes;
use zerocopy::FromZeros;

struct Worker {
    ic: TimesyncIc,
    channel: TimesyncChannel<GatedRingMem>,
}

impl AsyncRun<()> for Worker {
    async fn run(&mut self, stop: &mut StopTask<'_>, _: &mut ()) -> Result<(), Cancelled> {
        let check = stop.check_handle()?;
        stop.until_stopped(self.channel.process(&mut self.ic, &check))
            .await?
    }
}

// Test: Stop after rejecting a response with valid negotiation already queued.
// Expected: Restart preserves the queued response and emits the initial sync
//       with the supplied timestamp rather than renegotiating or sampling.
#[async_test]
async fn stop_between_rejected_responses_keeps_timesync_negotiation(driver: DefaultDriver) {
    let (_thread, worker_driver) = pal_async::DefaultPool::spawn_on_thread("timesync-stop");
    for malformed in [false, true] {
        let (host, guest, gate) = gated_channels(16384);
        let mut guest = MessagePipe::new(guest).unwrap();
        let response = hyperv_ic_protocol::Header {
            message_type: hyperv_ic_protocol::MessageType::TIME_SYNC,
            flags: hyperv_ic_protocol::HeaderFlags::new()
                .with_response(true)
                .with_transaction(true),
            ..FromZeros::new_zeroed()
        };
        guest
            .try_send(if malformed { &[0] } else { response.as_bytes() })
            .unwrap();
        guest
            .try_send(&crate::test_helpers::negotiation_response(
                proto::TIMESYNC_VERSION_4,
            ))
            .unwrap();
        let mut task = TaskControl::new(Worker {
            ic: TimesyncIc::new(
                &worker_driver,
                ReferenceTimeSource::new(crate::tests::timesync::TimeSource {
                    snapshot: Some(jiff::Timestamp::new(1_700_000_000, 123_456_700).unwrap()),
                    counter: std::sync::atomic::AtomicU64::new(42),
                }),
            ),
            channel: TimesyncChannel::new(host, None).unwrap(),
        });
        task.insert(&worker_driver, "timesync", ());
        assert!(task.start());
        gate.stop(&mut task, &driver).await;
        let mut guest = crate::test_helpers::Guest::from_pipe(&driver, guest);
        let offer = guest
            .receive(hyperv_ic_protocol::MessageType::VERSION_NEGOTIATION)
            .await;
        assert_eq!(offer.header.transaction_id, 0);
        assert!(task.start());
        let frame = guest
            .receive(hyperv_ic_protocol::MessageType::TIME_SYNC)
            .await;
        assert_eq!(frame.header.transaction_id, 1);
        let message = proto::TimesyncMessageV4::read_from_bytes(&frame.body).unwrap();
        assert_eq!(message.parent_time.get(), 133_444_736_001_234_567);
        assert_eq!(message.vm_reference_time, 42);
        assert!(message.flags.sync());
        assert!(!message.flags.sample());
        stop_with_timeout(&mut task, &driver).await;
    }
}
