// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The Hyper-V Heartbeat IC (`{57164f39-9115-4e78-ab55-382f3bd5422d}`).
//!
//! Periodically sends transactional heartbeat requests to the guest OS and
//! validates incrementing sequence numbers to report live guest health
//! (`Disconnected`, `NoContact`, `Ok`, or `LostCommunication`).

use crate::common::IcPipe;
use crate::common::NegotiateState;
use crate::common::Versions;
use async_trait::async_trait;
use futures::future::Either;
use guestmem::GuestMemory;
use hyperv_ic_protocol::heartbeat as proto;
use hyperv_ic_resources::heartbeat::HeartbeatApplicationState;
use hyperv_ic_resources::heartbeat::HeartbeatStatus;
use inspect::Inspect;
use inspect::InspectMut;
use pal_async::driver::Driver;
use pal_async::timer::Instant;
use pal_async::timer::PolledTimer;
use std::pin::pin;
use std::time::Duration;
use task_control::Cancelled;
use task_control::StopTask;
use vmbus_channel::RawAsyncChannel;
use vmbus_channel::bus::ChannelType;
use vmbus_channel::bus::OfferParams;
use vmbus_channel::channel::ChannelOpenError;
use vmbus_channel::gpadl_ring::GpadlRingMem;
use vmbus_channel::simple::SaveRestoreSimpleVmbusDevice;
use vmbus_channel::simple::SimpleVmbusDevice;
use vmbus_ring::RingMem;
use vmcore::save_restore::NoSavedState;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

const HEARTBEAT_VERSIONS: &[hyperv_ic_protocol::Version] = &[
    proto::HEARTBEAT_VERSION_3_0,
    proto::HEARTBEAT_VERSION_3_1,
];

/// Default Hyper-V heartbeat polling interval (2 seconds).
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);
/// Timeout waiting for a single guest heartbeat response before counting a miss.
const HEARTBEAT_RESPONSE_TIMEOUT: Duration = Duration::from_secs(2);
/// Number of consecutive missed heartbeats before transitioning to `LostCommunication`.
const HEARTBEAT_ERROR_THRESHOLD: u32 = 5;
/// Hyper-V initial sequence number (guest increments by 1 in its response).
const INITIAL_SEQUENCE_NUMBER: u64 = 2;

/// Hyper-V Heartbeat IC device.
#[derive(InspectMut)]
pub struct HeartbeatIc {
    #[inspect(skip)]
    status_send: mesh::Sender<HeartbeatStatus>,
    #[inspect(skip)]
    timer: PolledTimer,
    #[inspect(debug)]
    status: HeartbeatStatus,
}

#[doc(hidden)]
#[derive(InspectMut)]
pub struct HeartbeatChannel<M: RingMem = GpadlRingMem> {
    #[inspect(mut)]
    pipe: IcPipe<M>,
    state: ChannelState,
    sequence_number: u64,
    missed_count: u32,
    ever_connected: bool,
}

#[derive(Inspect)]
#[inspect(external_tag)]
enum ChannelState {
    Negotiate(#[inspect(flatten)] NegotiateState),
    Ready {
        versions: Versions,
        state: ReadyState,
    },
    Failed,
}

#[derive(Inspect)]
#[inspect(external_tag)]
enum ReadyState {
    SendHeartbeat,
    WaitResponse {
        expected_seq: u64,
        #[inspect(skip)]
        deadline: Instant,
    },
    SleepUntilNext {
        #[inspect(skip)]
        next_tick: Instant,
    },
}

fn map_app_state(
    versions: &Versions,
    raw: proto::ApplicationState,
) -> HeartbeatApplicationState {
    if versions.message_version < proto::HEARTBEAT_VERSION_3_1 {
        return HeartbeatApplicationState::Unknown;
    }
    match raw {
        proto::ApplicationState::HEALTHY => HeartbeatApplicationState::Healthy,
        proto::ApplicationState::CRITICAL => HeartbeatApplicationState::Critical,
        proto::ApplicationState::STOPPED => HeartbeatApplicationState::Stopped,
        _ => HeartbeatApplicationState::Unknown,
    }
}

impl HeartbeatIc {
    /// Creates a new Heartbeat IC pushing status transitions to `status_send`.
    pub fn new(
        driver: &(impl Driver + ?Sized),
        status_send: mesh::Sender<HeartbeatStatus>,
    ) -> Self {
        Self {
            status_send,
            timer: PolledTimer::new(driver),
            status: HeartbeatStatus::Disconnected,
        }
    }

    fn set_status(&mut self, new_status: HeartbeatStatus) {
        if self.status != new_status {
            self.status = new_status;
            self.status_send.send(new_status);
        }
    }
}

#[async_trait]
impl SimpleVmbusDevice for HeartbeatIc {
    type SavedState = NoSavedState;
    type Runner = HeartbeatChannel;

    fn offer(&self) -> OfferParams {
        OfferParams {
            interface_name: "heartbeat_ic".to_owned(),
            instance_id: proto::INSTANCE_ID,
            interface_id: proto::INTERFACE_ID,
            channel_type: ChannelType::Pipe {
                message_mode: true,
                user_defined: Default::default(),
                pipe_flags: Default::default(),
            },
            ..Default::default()
        }
    }

    fn inspect(&mut self, req: inspect::Request<'_>, runner: Option<&mut Self::Runner>) {
        req.respond().merge(self).merge(runner);
    }

    fn open(
        &mut self,
        channel: RawAsyncChannel<GpadlRingMem>,
        _guest_memory: GuestMemory,
    ) -> Result<Self::Runner, ChannelOpenError> {
        self.set_status(HeartbeatStatus::Disconnected);
        HeartbeatChannel::new(channel)
    }

    async fn run(
        &mut self,
        stop: &mut StopTask<'_>,
        runner: &mut Self::Runner,
    ) -> Result<(), Cancelled> {
        let check = stop.check_handle()?;
        stop.until_stopped(runner.process(self, &check)).await?
    }

    async fn close(&mut self) {
        self.set_status(HeartbeatStatus::Disconnected);
    }

    fn supports_save_restore(
        &mut self,
    ) -> Option<
        &mut dyn SaveRestoreSimpleVmbusDevice<SavedState = Self::SavedState, Runner = Self::Runner>,
    > {
        Some(self)
    }
}

impl SaveRestoreSimpleVmbusDevice for HeartbeatIc {
    fn save_open(&mut self, _runner: &Self::Runner) -> Self::SavedState {
        NoSavedState
    }

    fn restore_open(
        &mut self,
        _state: Self::SavedState,
        channel: RawAsyncChannel<GpadlRingMem>,
    ) -> Result<Self::Runner, ChannelOpenError> {
        self.set_status(HeartbeatStatus::Disconnected);
        HeartbeatChannel::new(channel)
    }
}

impl<M: RingMem + Unpin> HeartbeatChannel<M> {
    fn new(channel: RawAsyncChannel<M>) -> Result<Self, ChannelOpenError> {
        let pipe = IcPipe::new(channel)?;
        Ok(Self {
            pipe,
            state: ChannelState::Negotiate(NegotiateState::default()),
            sequence_number: INITIAL_SEQUENCE_NUMBER,
            missed_count: 0,
            ever_connected: false,
        })
    }

    async fn process(
        &mut self,
        ic: &mut HeartbeatIc,
        check: &task_control::StopCheck<'_>,
    ) -> Result<(), Cancelled> {
        loop {
            check.check()?;
            if let Err(err) = self.process_state_machine(ic).await {
                tracing::error!(
                    error = err.as_ref() as &dyn std::error::Error,
                    "heartbeat ic error"
                );
                let next_status = if self.ever_connected {
                    HeartbeatStatus::LostCommunication
                } else {
                    HeartbeatStatus::Disconnected
                };
                ic.set_status(next_status);
                self.state = ChannelState::Failed;
            }
        }
    }

    async fn process_state_machine(&mut self, ic: &mut HeartbeatIc) -> anyhow::Result<()> {
        match self.state {
            ChannelState::Negotiate(ref mut neg) => {
                if let Some(versions) = self.pipe.negotiate(neg, HEARTBEAT_VERSIONS).await? {
                    tracelimit::info_ratelimited!(
                        framework = %versions.framework_version,
                        version = %versions.message_version,
                        "heartbeat versions negotiated"
                    );
                    ic.set_status(HeartbeatStatus::NoContact);
                    self.state = ChannelState::Ready {
                        versions,
                        state: ReadyState::SendHeartbeat,
                    };
                }
            }
            ChannelState::Ready {
                ref versions,
                ref mut state,
            } => match *state {
                ReadyState::SendHeartbeat => {
                    let message = proto::HeartbeatMessage {
                        sequence_number: self.sequence_number,
                        application_state: proto::ApplicationState::UNKNOWN,
                        reserved: [0; 4],
                    };
                    self.pipe
                        .write_message(
                            versions,
                            hyperv_ic_protocol::MessageType::HEARTBEAT,
                            hyperv_ic_protocol::HeaderFlags::new()
                                .with_request(true)
                                .with_transaction(true),
                            message.as_bytes(),
                        )
                        .await?;
                    let expected_seq = self.sequence_number.wrapping_add(1);
                    *state = ReadyState::WaitResponse {
                        expected_seq,
                        deadline: Instant::now() + HEARTBEAT_RESPONSE_TIMEOUT,
                    };
                }
                ReadyState::WaitResponse {
                    expected_seq,
                    deadline,
                } => {
                    let outcome = {
                        let read_fut = pin!(self.pipe.read_response(versions));
                        let sleep_fut = pin!(ic.timer.sleep_until(deadline));
                        match futures::future::select(read_fut, sleep_fut).await {
                            Either::Left((res, _)) => Either::Left(res),
                            Either::Right(_) => Either::Right(()),
                        }
                    };
                    match outcome {
                        Either::Left(Ok(Some((status, body)))) => {
                            if status != hyperv_ic_protocol::Status::SUCCESS {
                                tracing::warn!(
                                    ?status,
                                    "ignoring non-success heartbeat response"
                                );
                                return Ok(());
                            }
                            let (msg, _) = proto::HeartbeatMessage::read_from_prefix(body)
                                .map_err(|_| anyhow::anyhow!("heartbeat response too short"))?;
                            if msg.sequence_number >= expected_seq {
                                self.ever_connected = true;
                                self.missed_count = 0;
                                self.sequence_number = msg.sequence_number.wrapping_add(1);
                                let app_state = map_app_state(versions, msg.application_state);
                                ic.set_status(HeartbeatStatus::Ok {
                                    application_state: app_state,
                                });
                                *state = ReadyState::SleepUntilNext {
                                    next_tick: Instant::now() + HEARTBEAT_INTERVAL,
                                };
                            } else {
                                // Ignore stale sequence number and keep waiting until deadline.
                                tracing::debug!(
                                    got = msg.sequence_number,
                                    expected = expected_seq,
                                    "ignoring stale heartbeat response"
                                );
                            }
                        }
                        Either::Left(Ok(None)) => {}
                        Either::Left(Err(err)) => return Err(err),
                        Either::Right(()) => {
                            self.missed_count = self.missed_count.saturating_add(1);
                            self.sequence_number = self.sequence_number.wrapping_add(2);
                            if self.missed_count >= HEARTBEAT_ERROR_THRESHOLD {
                                let next_status = if self.ever_connected {
                                    HeartbeatStatus::LostCommunication
                                } else {
                                    HeartbeatStatus::NoContact
                                };
                                ic.set_status(next_status);
                            }
                            *state = ReadyState::SendHeartbeat;
                        }
                    }
                }
                ReadyState::SleepUntilNext { next_tick } => {
                    ic.timer.sleep_until(next_tick).await;
                    *state = ReadyState::SendHeartbeat;
                }
            },
            ChannelState::Failed => std::future::pending().await,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pal_async::DefaultDriver;
    use task_control::AsyncRun;
    use task_control::TaskControl;
    use vmbus_async::async_dgram::AsyncRecvExt as _;
    use vmbus_async::async_dgram::AsyncSendExt as _;
    use vmbus_async::pipe::MessagePipe;
    use vmbus_channel::connected_async_channels;
    use vmbus_ring::FlatRingMem;
    use zerocopy::FromZeros;

    struct Worker {
        ic: HeartbeatIc,
        channel: HeartbeatChannel<FlatRingMem>,
    }

    impl AsyncRun<()> for Worker {
        async fn run(&mut self, stop: &mut StopTask<'_>, _: &mut ()) -> Result<(), Cancelled> {
            let check = stop.check_handle()?;
            stop.until_stopped(self.channel.process(&mut self.ic, &check))
                .await?
        }
    }

    #[pal_async::async_test]
    async fn heartbeat_ic_negotiates_and_tracks_healthy_status(driver: DefaultDriver) {
        let (status_send, mut status_recv) = mesh::channel();
        let (host_channel, guest_channel) = connected_async_channels(16 * 1024);
        let mut guest_pipe = MessagePipe::new(guest_channel).unwrap();

        let mut task = TaskControl::new(Worker {
            ic: HeartbeatIc::new(&driver, status_send),
            channel: HeartbeatChannel::new(host_channel).unwrap(),
        });
        task.insert(&driver, "heartbeat", ());
        assert!(task.start());

        // 1. Receive version negotiation request from host and reply with v3.1.
        let mut buf = [0u8; 512];
        let n = guest_pipe.recv(&mut buf).await.unwrap();
        let (req_hdr, _) = hyperv_ic_protocol::Header::read_from_prefix(&buf[..n]).unwrap();
        assert_eq!(
            req_hdr.message_type,
            hyperv_ic_protocol::MessageType::VERSION_NEGOTIATION
        );

        let mut neg_resp = Vec::new();
        let resp_hdr = hyperv_ic_protocol::Header {
            framework_version: hyperv_ic_protocol::Version::new(0, 0),
            message_type: hyperv_ic_protocol::MessageType::VERSION_NEGOTIATION,
            message_version: hyperv_ic_protocol::Version::new(0, 0),
            message_size: (size_of::<hyperv_ic_protocol::NegotiateMessage>()
                + 2 * size_of::<hyperv_ic_protocol::Version>()) as u16,
            status: hyperv_ic_protocol::Status::SUCCESS,
            transaction_id: req_hdr.transaction_id,
            flags: hyperv_ic_protocol::HeaderFlags::new()
                .with_transaction(true)
                .with_response(true),
            reserved: [0; 2],
        };
        let neg_body = hyperv_ic_protocol::NegotiateMessage {
            framework_version_count: 1,
            message_version_count: 1,
            reserved: 0,
        };
        neg_resp.extend_from_slice(resp_hdr.as_bytes());
        neg_resp.extend_from_slice(neg_body.as_bytes());
        neg_resp.extend_from_slice(hyperv_ic_protocol::FRAMEWORK_VERSION_3.as_bytes());
        neg_resp.extend_from_slice(proto::HEARTBEAT_VERSION_3_1.as_bytes());
        guest_pipe.send(&neg_resp).await.unwrap();

        // 2. Negotiation transitions status to NoContact and sends seq = 2.
        assert_eq!(status_recv.recv().await.unwrap(), HeartbeatStatus::NoContact);

        let n = guest_pipe.recv(&mut buf).await.unwrap();
        let (hb_hdr, hb_rest) = hyperv_ic_protocol::Header::read_from_prefix(&buf[..n]).unwrap();
        assert_eq!(
            hb_hdr.message_type,
            hyperv_ic_protocol::MessageType::HEARTBEAT
        );
        let (hb_msg, _) = proto::HeartbeatMessage::read_from_prefix(hb_rest).unwrap();
        assert_eq!(hb_msg.sequence_number, INITIAL_SEQUENCE_NUMBER);

        // 3. Echo seq + 1 with HEALTHY -> host transitions to Ok { Healthy }.
        let mut hb_resp = Vec::new();
        let hb_resp_hdr = hyperv_ic_protocol::Header {
            flags: hyperv_ic_protocol::HeaderFlags::new()
                .with_transaction(true)
                .with_response(true),
            status: hyperv_ic_protocol::Status::SUCCESS,
            ..hb_hdr
        };
        let hb_resp_msg = proto::HeartbeatMessage {
            sequence_number: hb_msg.sequence_number + 1,
            application_state: proto::ApplicationState::HEALTHY,
            ..FromZeros::new_zeroed()
        };
        hb_resp.extend_from_slice(hb_resp_hdr.as_bytes());
        hb_resp.extend_from_slice(hb_resp_msg.as_bytes());
        guest_pipe.send(&hb_resp).await.unwrap();

        assert_eq!(
            status_recv.recv().await.unwrap(),
            HeartbeatStatus::Ok {
                application_state: HeartbeatApplicationState::Healthy
            }
        );

        task.stop().await;
    }
}
