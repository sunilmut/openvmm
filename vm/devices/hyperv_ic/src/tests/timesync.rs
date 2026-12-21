// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral tests for timesync IC sync, periodic sample, and save/restore.

use crate::test_helpers::Frame;
use crate::test_helpers::Guest;
use crate::test_helpers::restore;
use crate::test_helpers::start;
use crate::timesync::TimesyncIc;
use hyperv_ic_protocol::MessageType;
use hyperv_ic_protocol::Status;
use hyperv_ic_protocol::timesync as proto;
use pal_async::DefaultDriver;
use pal_async::async_test;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use test_with_tracing::test;
use vmbus_async::async_dgram::AsyncRecvExt;
use vmbus_channel::test_helpers::stop_with_timeout;
use vmcore::reference_time::GetReferenceTime;
use vmcore::reference_time::ReferenceTimeResult;
use vmcore::reference_time::ReferenceTimeSource;
use zerocopy::FromBytes;

pub(crate) struct TimeSource {
    pub snapshot: Option<jiff::Timestamp>,
    pub counter: AtomicU64,
}

impl GetReferenceTime for TimeSource {
    fn now(&self) -> ReferenceTimeResult {
        ReferenceTimeResult {
            ref_time: self.counter.fetch_add(1, Ordering::SeqCst),
            system_time: self.snapshot,
        }
    }
}

async fn recv_periodic_sample(driver: &DefaultDriver, guest: &mut Guest) -> Frame {
    let mut bytes = vec![0; hyperv_ic_protocol::MAX_MESSAGE_SIZE];
    let mut timer = pal_async::timer::PolledTimer::new(driver);
    let size = match futures::future::select(
        std::pin::pin!(guest.pipe.recv(&mut bytes)),
        std::pin::pin!(timer.sleep(std::time::Duration::from_secs(10))),
    )
    .await
    {
        futures::future::Either::Left((result, _)) => result.unwrap(),
        futures::future::Either::Right(_) => panic!("periodic sample did not arrive"),
    };
    let (header, body) = hyperv_ic_protocol::Header::read_from_prefix(&bytes[..size]).unwrap();
    assert_eq!(header.message_type, MessageType::TIME_SYNC);
    assert_eq!(header.message_size as usize, body.len());
    assert!(header.flags.transaction() && header.flags.request());
    Frame {
        header,
        body: body.to_vec(),
    }
}

fn assert_timesync_v4_body(body: &[u8], parent_time: u64, ref_time: u64, flags_byte: u8) {
    let message = proto::TimesyncMessageV4::read_from_bytes(body).unwrap();
    assert_eq!(message.parent_time.get(), parent_time);
    assert_eq!(message.vm_reference_time, ref_time);
    let expected = [
        parent_time.to_le_bytes().as_slice(),
        ref_time.to_le_bytes().as_slice(),
        &[flags_byte, 0, 0, 0, 0, 0, 0, 0],
    ]
    .concat();
    assert_eq!(body, expected);
    assert_eq!(message.flags.sync(), flags_byte == 1);
    assert_eq!(message.flags.sample(), flags_byte == 2);
}

// Test: Negotiate timesync, receive initial sync and periodic sample, restore.
// Expected: Timestamps keep 100ns precision; restore renegotiates and syncs.
#[async_test]
async fn sync_sample_and_restore_preserve_timestamp_and_flags(driver: DefaultDriver) {
    let source = ReferenceTimeSource::new(TimeSource {
        snapshot: Some(jiff::Timestamp::new(1_700_000_000, 123_456_700).unwrap()),
        counter: AtomicU64::new(42),
    });
    let (mut task, mut guest) = start(&driver, TimesyncIc::new(&driver, source));
    guest.negotiate(proto::TIMESYNC_VERSION_4).await;
    let frame = guest.receive(MessageType::TIME_SYNC).await;
    assert_timesync_v4_body(&frame.body, 133_444_736_001_234_567, 42, 1);
    guest.respond(&frame, Status::SUCCESS, &[]).await;
    let sample = recv_periodic_sample(&driver, &mut guest).await;
    assert_timesync_v4_body(&sample.body, 133_444_736_001_234_567, 43, 2);
    stop_with_timeout(&mut task, &driver).await;
    let mut guest = restore(&driver, &mut task);
    assert!(task.start());
    guest.negotiate(proto::TIMESYNC_VERSION_4).await;
    let frame = guest.receive(MessageType::TIME_SYNC).await;
    assert_timesync_v4_body(&frame.body, 133_444_736_001_234_567, 44, 1);
    let message = proto::TimesyncMessageV4::read_from_bytes(&frame.body).unwrap();
    assert_eq!(
        (message.leap_indicator, message.stratum, message.reserved),
        (0, 0, [0; 5])
    );
    stop_with_timeout(&mut task, &driver).await;
}

// Test: Synchronize time using a reference source without a system snapshot.
// Expected: Reference time survives and wall time falls within before/after.
#[async_test]
async fn missing_snapshot_uses_current_system_time(driver: DefaultDriver) {
    let source = ReferenceTimeSource::new(TimeSource {
        snapshot: None,
        counter: AtomicU64::new(0x12345678),
    });
    let before = jiff::Timestamp::now();
    let (mut task, mut guest) = start(&driver, TimesyncIc::new(&driver, source));
    guest.negotiate(proto::TIMESYNC_VERSION_4).await;
    let frame = guest.receive(MessageType::TIME_SYNC).await;
    let after = jiff::Timestamp::now();
    let message = proto::TimesyncMessageV4::read_from_bytes(&frame.body).unwrap();
    let unix_ticks = message.parent_time.get() - 116_444_736_000_000_000;
    let actual = jiff::Timestamp::new(
        (unix_ticks / 10_000_000) as i64,
        ((unix_ticks % 10_000_000) * 100) as i32,
    )
    .unwrap();
    // Wire conversion rounds down to the nearest 100ns.
    assert!(actual >= before - jiff::SignedDuration::from_nanos(99));
    assert!(actual <= after);
    assert_eq!(message.vm_reference_time, 0x12345678);
    stop_with_timeout(&mut task, &driver).await;
}
