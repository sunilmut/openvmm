// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for VMBFS offer metadata and GPADL save/restore lifecycle.

use super::*;
use guestmem::GuestMemory;
use test_with_tracing::test;
use vmbus_channel::RawAsyncChannel;
use vmbus_channel::gpadl::GpadlId;
use vmbus_channel::gpadl::GpadlMap;
use vmbus_channel::gpadl_ring::AlignedGpadlView;
use vmbus_ring::IncomingRing;
use vmbus_ring::OutgoingRing;
use vmbus_ring::gparange::MultiPagedRangeBuf;

fn pair() -> (
    GuestMemory,
    RawAsyncChannel<GpadlRingMem>,
    MessagePipe<GpadlRingMem>,
) {
    let memory = GuestMemory::allocate(10 * 4096);
    let map = GpadlMap::new();
    for (id, first) in [(1, 0), (2, 5)] {
        let range = std::iter::once(5 * 4096).chain(first..first + 5).collect();
        map.add(
            GpadlId(id),
            MultiPagedRangeBuf::from_range_buffer(1, range).unwrap(),
        );
    }
    let make_ring = |id| {
        let view = map.clone().view().map(GpadlId(id)).unwrap();
        GpadlRingMem::new(AlignedGpadlView::new(view).unwrap(), &memory).unwrap()
    };
    let (host_signals, guest_signals) = vmbus_channel::connected_async_channels(16384);
    let host = RawAsyncChannel {
        in_ring: IncomingRing::new(make_ring(1)).unwrap(),
        out_ring: OutgoingRing::new(make_ring(2)).unwrap(),
        signal: host_signals.signal,
    };
    let guest = RawAsyncChannel {
        in_ring: IncomingRing::new(make_ring(2)).unwrap(),
        out_ring: OutgoingRing::new(make_ring(1)).unwrap(),
        signal: guest_signals.signal,
    };
    (memory, host, MessagePipe::new(guest).unwrap())
}

struct SavedWorker {
    device: VmbfsDevice,
    channel: VmbfsChannel,
}

impl AsyncRun<()> for SavedWorker {
    async fn run(&mut self, stop: &mut StopTask<'_>, _: &mut ()) -> Result<(), Cancelled> {
        self.device.run(stop, &mut self.channel).await
    }
}

fn state_device() -> VmbfsDevice {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(&[0x91; 37]).unwrap();
    let backing = single_file_backing::VmbfsSingleFileBacking::new("state.bin", file).unwrap();
    VmbfsDevice::new(Box::new(backing))
}

async fn negotiate_win10(driver: &DefaultDriver, guest: &mut MessagePipe<GpadlRingMem>) {
    guest
        .try_send(&packet(
            protocol::MessageType::VERSION_REQUEST,
            protocol::VersionRequest {
                requested_version: protocol::Version::WIN10,
            }
            .as_bytes(),
        ))
        .unwrap();
    assert_eq!(
        receive(driver, guest).await,
        vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
}

// Test: Inspect VMBFS offer metadata and save/restore capability advertisement.
// Expected: Offer advertises vmbfs IMC pipe-packet channel and save/restore.
#[test]
fn vmbfs_offer_metadata_describes_imc_message_pipe() {
    let mut device = state_device();
    let offer = device.offer();
    assert_eq!(offer.interface_name, "vmbfs");
    assert_eq!(offer.instance_id, protocol::IMC_INSTANCE);
    assert_eq!(offer.interface_id, protocol::INTERFACE_TYPE);
    assert!(matches!(
        offer.channel_type,
        vmbus_channel::bus::ChannelType::Device { pipe_packets: true }
    ));
    assert!(device.supports_save_restore().is_some());
}

async fn assert_state_file_info(
    driver: &DefaultDriver,
    guest: &mut MessagePipe<GpadlRingMem>,
    expected_size: u64,
) {
    guest
        .try_send(&packet(
            protocol::MessageType::GET_FILE_INFO_REQUEST,
            &path_bytes("\\state.bin"),
        ))
        .unwrap();
    let reply = receive(driver, guest).await;
    let (hdr, body) = protocol::MessageHeader::read_from_prefix(&reply).unwrap();
    assert_eq!(
        hdr.message_type,
        protocol::MessageType::GET_FILE_INFO_RESPONSE
    );
    let (info, tail) = protocol::GetFileInfoResponse::read_from_prefix(body).unwrap();
    assert_eq!(
        (info.status, info.file_size, tail.is_empty()),
        (protocol::Status::SUCCESS, expected_size, true)
    );
}

// Test: Save/restore an unnegotiated GPADL device, negotiate WIN10, then
//       save/restore again without renegotiation.
// Expected: Both negotiation states survive restore and restored Ready state
//       serves exact file metadata.
#[async_test]
async fn gpadl_open_and_restore_preserve_both_negotiation_states(driver: DefaultDriver) {
    let mut device = state_device();
    let (memory, host, _guest) = pair();
    let channel = device.open(host, memory).unwrap();
    let saved = device.save_open(&channel);
    drop(channel);
    let (_memory, host, mut guest) = pair();
    let channel = device.restore_open(saved, host).unwrap();
    let mut task = TaskControl::new(SavedWorker { device, channel });
    task.insert(&driver, "vmbfs-restore", ());
    assert!(task.start());
    negotiate_win10(&driver, &mut guest).await;
    stop_with_timeout(&mut task, &driver).await;
    let worker = task.task_mut();
    let saved = worker.device.save_open(&worker.channel);
    let (_memory, host, mut guest) = pair();
    worker.channel = worker.device.restore_open(saved, host).unwrap();
    assert!(task.start());
    assert_state_file_info(&driver, &mut guest, 37).await;
    stop_with_timeout(&mut task, &driver).await;
}
