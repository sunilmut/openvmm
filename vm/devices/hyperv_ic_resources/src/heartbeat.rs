// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resources for the Heartbeat IC.

use mesh::MeshPayload;
use vm_resource::ResourceId;
use vm_resource::kind::VmbusDeviceHandleKind;

/// A handle to the Heartbeat IC.
#[derive(MeshPayload)]
pub struct HeartbeatIcHandle {
    /// Sender for pushing guest heartbeat status transitions to the VMM.
    pub status: mesh::Sender<HeartbeatStatus>,
}

impl ResourceId<VmbusDeviceHandleKind> for HeartbeatIcHandle {
    const ID: &'static str = "heartbeat_ic";
}

/// Guest application health state reported in Heartbeat v3.1+ responses.
#[derive(MeshPayload, Debug, Copy, Clone, Eq, PartialEq)]
pub enum HeartbeatApplicationState {
    /// Guest application health is unknown or protocol version is < 3.1.
    Unknown,
    /// Guest applications report healthy status.
    Healthy,
    /// Guest reported a critical application health failure.
    Critical,
    /// Guest reported application monitoring stopped.
    Stopped,
}

/// Current operational status of the Heartbeat IC.
#[derive(MeshPayload, Debug, Copy, Clone, Eq, PartialEq)]
pub enum HeartbeatStatus {
    /// VMBus channel is not open or version negotiation has not completed.
    Disconnected,
    /// Version negotiated, waiting for the first valid guest heartbeat response.
    NoContact,
    /// Guest is actively responding to heartbeats.
    Ok {
        /// Application health reported by the guest.
        application_state: HeartbeatApplicationState,
    },
    /// Guest previously responded but missed consecutive heartbeats past the threshold.
    LostCommunication,
}
