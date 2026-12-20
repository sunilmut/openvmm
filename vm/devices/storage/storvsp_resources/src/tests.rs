// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use mesh::OwnedMessage;
use mesh::rpc::RpcSend;
use pal_async::async_test;
use test_with_tracing::test;
use vm_resource::PlatformResource;

const TEST_INSTANCE_ID: Guid = guid::guid!("01234567-89ab-cdef-0123-456789abcdef");
const TEST_SUB_CHANNEL_COUNT: u16 = 7;
const TEST_POLL_QUEUE_DEPTH: u32 = 5;
const TEST_IO_QUEUE_DEPTH: u32 = 17;
const INITIAL_DEVICE_PATH: ScsiPath = ScsiPath {
    path: 1,
    target: 2,
    lun: 7,
};
const HOTPLUG_DEVICE_PATH: ScsiPath = ScsiPath {
    path: 0,
    target: 3,
    lun: 11,
};

fn roundtrip<T: MeshPayload + Send + 'static>(value: T) -> T {
    OwnedMessage::serialized(OwnedMessage::new(value).serialize())
        .parse()
        .unwrap()
}

fn transport_runtime_channel() -> (
    mesh::Sender<ScsiControllerRequest>,
    mesh::Receiver<ScsiControllerRequest>,
) {
    let (send, receive) = mesh::channel();
    let mut controller = roundtrip(ScsiControllerHandle {
        instance_id: Guid::ZERO,
        io_queue_depth: None,
        max_sub_channel_count: 0,
        devices: Vec::new(),
        requests: Some(receive),
        poll_mode_queue_depth: None,
    });
    (send, controller.requests.take().unwrap())
}

// Test: Transport SCSI controller configuration with a nontrivial device path
//       and separately selected I/O, subchannel, and polling depths.
// Expected: Queue policies, device addressing, and absent runtime channel
//           survive serialization without swapping independent fields.
#[test]
fn controller_configuration_transport() {
    let platform_id = <PlatformResource as ResourceId<ScsiDeviceHandleKind>>::ID;
    for (io_queue_depth, poll_mode_queue_depth) in [
        (None, Some(TEST_POLL_QUEUE_DEPTH)),
        (Some(TEST_IO_QUEUE_DEPTH), None),
    ] {
        let restored = roundtrip(ScsiControllerHandle {
            instance_id: TEST_INSTANCE_ID,
            io_queue_depth,
            max_sub_channel_count: TEST_SUB_CHANNEL_COUNT,
            devices: vec![ScsiDeviceAndPath {
                path: INITIAL_DEVICE_PATH,
                device: Resource::new(PlatformResource),
            }],
            requests: None,
            poll_mode_queue_depth,
        });
        assert_eq!(restored.instance_id, TEST_INSTANCE_ID);
        assert_eq!(restored.io_queue_depth, io_queue_depth);
        assert_eq!(restored.max_sub_channel_count, TEST_SUB_CHANNEL_COUNT);
        assert_eq!(restored.poll_mode_queue_depth, poll_mode_queue_depth);
        assert!(restored.requests.is_none());
        let [device] = restored.devices.as_slice() else {
            panic!("transport changed initial device count");
        };
        assert_eq!(device.path, INITIAL_DEVICE_PATH);
        assert_eq!(device.path.to_string(), "1:2:7");
        assert_eq!(device.device.id(), platform_id);
    }
}

// Test: Transfer a controller's runtime receiver and send a serialized
//       AddDevice request carrying a live RPC reply channel.
// Expected: The AddDevice variant retains its path and resource ID and delivers
//           the completion acknowledgment back to the original caller.
#[async_test]
async fn runtime_add_device_request_and_reply_survive_transport() {
    let platform_id = <PlatformResource as ResourceId<ScsiDeviceHandleKind>>::ID;
    let (send, mut receive) = transport_runtime_channel();
    let added = send.call_failable(
        |rpc| roundtrip(ScsiControllerRequest::AddDevice(rpc)),
        ScsiDeviceAndPath {
            path: HOTPLUG_DEVICE_PATH,
            device: Resource::new(PlatformResource),
        },
    );
    let ScsiControllerRequest::AddDevice(rpc) = receive.recv().await.unwrap() else {
        panic!("add request changed variant");
    };
    let (device, reply) = rpc.split();
    assert_eq!(device.path, HOTPLUG_DEVICE_PATH);
    assert_eq!(device.device.id(), platform_id);
    reply.complete(Ok(()));
    added.await.unwrap();
}

// Test: Transfer a controller's runtime receiver and send a serialized
//       RemoveDevice request carrying a live RPC reply channel.
// Expected: The RemoveDevice variant retains its SCSI path and delivers the
//           completion acknowledgment back to the original caller.
#[async_test]
async fn runtime_remove_device_request_and_reply_survive_transport() {
    let (send, mut receive) = transport_runtime_channel();
    let removed = send.call_failable(
        |rpc| roundtrip(ScsiControllerRequest::RemoveDevice(rpc)),
        HOTPLUG_DEVICE_PATH,
    );
    let ScsiControllerRequest::RemoveDevice(rpc) = receive.recv().await.unwrap() else {
        panic!("remove request changed variant");
    };
    let (received_path, reply) = rpc.split();
    assert_eq!(received_path, HOTPLUG_DEVICE_PATH);
    reply.complete(Ok(()));
    removed.await.unwrap();
}
