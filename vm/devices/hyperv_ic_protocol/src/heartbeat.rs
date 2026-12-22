// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Heartbeat component protocol.
use crate::Version;
use guid::Guid;
use open_enum::open_enum;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

/// The unique vmbus interface ID of the heartbeat IC.
pub const INTERFACE_ID: Guid = guid::guid!("57164f39-9115-4e78-ab55-382f3bd5422d");
/// The unique vmbus instance ID of the heartbeat IC.
pub const INSTANCE_ID: Guid = guid::guid!("fd149e91-82e0-4a7d-afa6-2a4166cbd7c0");

/// Version 3.0.
pub const HEARTBEAT_VERSION_3_0: Version = Version::new(3, 0);
/// Version 3.1 (adds `ApplicationState` reporting).
pub const HEARTBEAT_VERSION_3_1: Version = Version::new(3, 1);

/// Heartbeat message exchanged between host and guest.
#[repr(C)]
#[derive(Debug, Copy, Clone, IntoBytes, Immutable, KnownLayout, FromBytes)]
pub struct HeartbeatMessage {
    /// Incrementing sequence counter.
    pub sequence_number: u64,
    /// Current state of the guest.
    pub application_state: ApplicationState,
    /// Reserved.
    pub reserved: [u8; 4],
}

open_enum! {
    #[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
    /// Current state of guest.
    pub enum ApplicationState: u32 {
        /// Guest is in an unknown state.
        UNKNOWN = 0,
        /// Guest is healthy.
        HEALTHY = 1,
        /// Guest encountered a critical error.
        CRITICAL = 2,
        /// Guest is no longer running.
        STOPPED = 3,
    }
}
