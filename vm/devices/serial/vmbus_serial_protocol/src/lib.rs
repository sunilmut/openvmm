// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Protocol definitions for a VMBUS based serial device. Today this serial device is only offered to VTL2.

#![forbid(unsafe_code)]

use core::fmt::Debug;
use guid::Guid;
use open_enum::open_enum;
use static_assertions::const_assert_eq;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

/// Maximum message size for all messages.
pub const MAX_MESSAGE_SIZE: usize = 512;

// {8b60ccf6-709f-4c11-90b5-229c959a9e6a}
/// VMBUS Interface Type GUID
pub const UART_INTERFACE_TYPE: Guid = guid::guid!("8b60ccf6-709f-4c11-90b5-229c959a9e6a");

// {700df40e-b947-4776-b839-d1b0a35af034}
/// VMBUS Instance GUID for COM1
pub const UART_INTERFACE_INSTANCE_COM1: Guid = guid::guid!("700df40e-b947-4776-b839-d1b0a35af034");

// {7e55f4b8-af84-4e98-9f1a-8e8d0bde3744}
/// VMBUS Instance GUID for COM2
pub const UART_INTERFACE_INSTANCE_COM2: Guid = guid::guid!("7e55f4b8-af84-4e98-9f1a-8e8d0bde3744");

// {3f158fa1-b0aa-45e9-ba54-9fc73f6c59ec}
/// VMBUS Instance GUID for COM3
pub const UART_INTERFACE_INSTANCE_COM3: Guid = guid::guid!("3f158fa1-b0aa-45e9-ba54-9fc73f6c59ec");

// {8688a06f-9b53-48ce-b408-7581626228c5}
/// VMBUS Instance GUID for COM4
pub const UART_INTERFACE_INSTANCE_COM4: Guid = guid::guid!("8688a06f-9b53-48ce-b408-7581626228c5");

const fn make_version(major: u16, minor: u16) -> u32 {
    (minor as u32) | ((major as u32) << 16)
}

open_enum! {
    /// Protocol versions.
    #[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
    pub enum ProtocolVersions: u32 {
        /// Represents the MANGANESE protocol version.
        MANGANESE = make_version(1, 0),
    }
}

open_enum! {
    /// Header message versions.
    #[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
    pub enum MessageVersions: u8 {
        /// Invalid version.
        INVALID          = 0,
        /// Version 1
        HEADER_VERSION_1 = 1,
    }
}

open_enum! {
    /// Enum for the different message types.
    #[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
    pub enum MessageTypes: u8 {
        /// Invalid message type.
        INVALID            = 0,
        /// A [`HostNotifications`](crate::HostNotifications) message.
        HOST_NOTIFICATION  = 1,
        /// A [`HostRequests`](crate::HostRequests) message.
        HOST_REQUEST       = 2,
        /// A response to a [`HostRequests`](crate::HostRequests) message.
        HOST_RESPONSE      = 3,
        /// A [`GuestNotifications`](crate::GuestNotifications) message.
        GUEST_NOTIFICATION = 4,
    }
}

open_enum! {
    /// Enum for the different host notification messages.
    /// These are aysynchronous messages sent by the HCL to the Host.
    #[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
    pub enum HostNotifications: u8 {
        /// Invalid message.
        INVALID           = 0,
        /// Clear the associated RX buffer on the host side.
        RX_CLEAR_BUFFER   = 1,
        /// TX data from the guest, specified by [`TxDataAvailableMessage`](crate::TxDataAvailableMessage).
        TX_DATA_AVAILABLE = 2,
    }
}

open_enum! {
    /// Enum for the different guest notification messages.
    /// These are asynchronous messages sent by the Host to the HCL.
    #[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
    pub enum GuestNotifications: u8 {
        /// Invalid message.
        INVALID           = 0,
        /// RX data available to be requested from the host.
        RX_DATA_AVAILABLE = 1,
        /// UART modem status bits have changed.
        SET_MODEM_STATUS  = 2,
        /// The TX specified by a [`HostNotifications::TX_DATA_AVAILABLE`] message has finished and another can now
        /// be sent.
        TX_COMPLETED      = 3,
    }
}

open_enum! {
    /// Enum for the different host request and response messages.
    /// These are synchronous messages sent by the HCL to the host.
    /// Note that the host response shares the same enum.
    /// (Each request has a response of the same ID)
    #[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
    pub enum HostRequests: u16 {
        /// Invalid message.
        INVALID     = 0,
        /// Negotiate protocol version specified by the [`VersionRequestMessage`] with response
        /// [`VersionRequestResponse`].
        VERSION     = 1,
        /// Get RX data from the host with response [`RxDataResponse`].
        GET_RX_DATA = 2,
    }
}

/// A wrapper type for a protocol message id union.
///
/// NOTE: In C/C++, this is represented as a union like the following Rust definition:
///
/// ```ignore
/// #[repr(C)]
/// union MessageId {
///     as_u16: u16,
///     host_notification: HostNotifications,
///     host_request: HostRequests,
///     guest_notification: GuestNotifications,
/// }
/// ```
///
/// However, using unions in Rust requires unsafe code. Instead, since the upper byte is
/// currently unused for anything, just have a wrapper struct with accessor methods for
/// individual field types.
#[repr(transparent)]
#[derive(Copy, Clone, IntoBytes, Immutable, KnownLayout, FromBytes, PartialEq, Eq)]
pub struct MessageId(pub u16);

impl Debug for MessageId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MessageId")
            .field("as_u16", &self.0)
            .field("host_notification", &self.host_notification())
            .field("host_request", &self.host_request())
            .field("guest_notification", &self.guest_notification())
            .finish()
    }
}

impl MessageId {
    fn guest_notification(&self) -> GuestNotifications {
        GuestNotifications(self.0 as u8)
    }

    fn host_request(&self) -> HostRequests {
        HostRequests(self.0)
    }

    fn host_notification(&self) -> HostNotifications {
        HostNotifications(self.0 as u8)
    }

    fn new_guest_notification(guest_notification: GuestNotifications) -> Self {
        MessageId(guest_notification.0 as u16)
    }

    fn new_host_request(host_request: HostRequests) -> Self {
        MessageId(host_request.0)
    }

    fn new_host_notification(host_notification: HostNotifications) -> Self {
        MessageId(host_notification.0 as u16)
    }
}

/// A protocol message header.
#[repr(C)]
#[derive(Copy, Clone, IntoBytes, Immutable, KnownLayout, FromBytes, PartialEq, Eq)]
pub struct Header {
    /// The message version.
    pub message_version: MessageVersions,
    /// The message type.
    pub message_type: MessageTypes,
    /// The message id.
    pub message_id: MessageId,
}

impl Debug for Header {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let host_notification = self.message_id.host_notification();
        let host_request = self.message_id.host_request();
        let guest_notification = self.message_id.guest_notification();

        f.debug_struct("Header")
            .field("message_version", &self.message_version)
            .field("message_type", &self.message_type)
            .field(
                "message_id",
                match self.message_type {
                    MessageTypes::HOST_NOTIFICATION => &host_notification,
                    MessageTypes::HOST_REQUEST => &host_request,
                    MessageTypes::HOST_RESPONSE => &host_request,
                    MessageTypes::GUEST_NOTIFICATION => &guest_notification,
                    _ => &self.message_id.0,
                },
            )
            .finish()
    }
}

impl Default for Header {
    fn default() -> Self {
        Self {
            message_version: MessageVersions::INVALID,
            message_type: MessageTypes::INVALID,
            message_id: MessageId::new_zeroed(),
        }
    }
}

impl Header {
    /// Create a new header for a guest notification message.
    pub fn new_guest_notification(guest_notification: GuestNotifications) -> Self {
        Self {
            message_version: MessageVersions::HEADER_VERSION_1,
            message_type: MessageTypes::GUEST_NOTIFICATION,
            message_id: MessageId::new_guest_notification(guest_notification),
        }
    }

    /// The associated guest notification message id, if any.
    pub fn guest_notification(&self) -> Option<GuestNotifications> {
        if self.message_type == MessageTypes::GUEST_NOTIFICATION {
            Some(self.message_id.guest_notification())
        } else {
            None
        }
    }

    /// The associated host response message id, if any.
    pub fn host_response(&self) -> Option<HostRequests> {
        // NOTE: Host responses are encoded in the host_request field,
        //       but have message type HostResponse.
        if self.message_type == MessageTypes::HOST_RESPONSE {
            Some(self.message_id.host_request())
        } else {
            None
        }
    }

    /// Create a new header for a host response message.
    pub fn new_host_response(host_response: HostRequests) -> Self {
        Self {
            message_version: MessageVersions::HEADER_VERSION_1,
            message_type: MessageTypes::HOST_RESPONSE,
            message_id: MessageId::new_host_request(host_response),
        }
    }

    /// The associated host request message id, if any.
    pub fn host_request(&self) -> Option<HostRequests> {
        if self.message_type == MessageTypes::HOST_REQUEST {
            Some(self.message_id.host_request())
        } else {
            None
        }
    }

    /// Create a new header for a host request message.
    pub fn new_host_request(host_request: HostRequests) -> Self {
        Self {
            message_version: MessageVersions::HEADER_VERSION_1,
            message_type: MessageTypes::HOST_REQUEST,
            message_id: MessageId::new_host_request(host_request),
        }
    }

    /// Create a new header for a host notification message.
    pub fn new_host_notification(host_notification: HostNotifications) -> Self {
        Self {
            message_version: MessageVersions::HEADER_VERSION_1,
            message_type: MessageTypes::HOST_NOTIFICATION,
            message_id: MessageId::new_host_notification(host_notification),
        }
    }

    /// The associated host notification message id, if any.
    pub fn host_notification(&self) -> Option<HostNotifications> {
        if self.message_type == MessageTypes::HOST_NOTIFICATION {
            Some(self.message_id.host_notification())
        } else {
            None
        }
    }
}

const_assert_eq!(4, size_of::<Header>());

/// The maximum data size for a TX or RX.
pub const UART_MSG_MAX_PAYLOAD: usize = 64;

// Each protocol message starts with a header, and has potential additional data.
// Messages that do not have additional structures present below are header only messages.

// Host Notifications

/// Host notification message that TX data is available.
#[repr(C)]
#[derive(Copy, Clone, Debug, IntoBytes, Immutable, KnownLayout, FromBytes)]
pub struct TxDataAvailableMessage {
    /// The message header.
    pub header: Header,
    /// The number of bytes valid in buffer.
    pub buffer_length: u8,
    /// The TX data buffer.
    pub buffer: [u8; UART_MSG_MAX_PAYLOAD],
    /// Padding that must be zero.
    pub pad: u8,
}

impl Default for TxDataAvailableMessage {
    fn default() -> Self {
        Self {
            header: Header::default(),
            buffer_length: 0,
            buffer: [0; UART_MSG_MAX_PAYLOAD],
            pad: 0,
        }
    }
}

const_assert_eq!(70, size_of::<TxDataAvailableMessage>());

// Guest Notifications

/// Guest notification that the connection state of the serial port has changed.
#[repr(C)]
#[derive(Copy, Clone, Debug, IntoBytes, Immutable, KnownLayout, FromBytes)]
pub struct SetModumStatusMessage {
    /// The message header.
    pub header: Header,
    /// 16550-style modem status. Ignored.
    pub modem_status: u8,
    /// A boolean indicating if the modem is connected.
    pub is_connected: u8,
}

const_assert_eq!(6, size_of::<SetModumStatusMessage>());

// Host Requests and Responses

/// A version negotiation request sent from the guest to host.
#[repr(C)]
#[derive(Copy, Clone, Debug, IntoBytes, Immutable, KnownLayout, FromBytes)]
pub struct VersionRequestMessage {
    /// The message header.
    pub header: Header,
    /// The requested protocol version to use.
    pub requested_version: ProtocolVersions,
}

impl Default for VersionRequestMessage {
    fn default() -> Self {
        Self {
            header: Header::default(),
            requested_version: ProtocolVersions(0),
        }
    }
}

const_assert_eq!(8, size_of::<VersionRequestMessage>());

/// A version negotiation response sent from host to guest.
#[repr(C)]
#[derive(Copy, Clone, Debug, IntoBytes, Immutable, KnownLayout, FromBytes)]
pub struct VersionRequestResponse {
    /// The message header.
    pub header: Header,
    /// 1 if the host accepted the version requested. 0 if the version was rejected.
    pub version_accepted: u8,
    /// Padding that must be zero.
    pub pad: u8,
}

const_assert_eq!(6, size_of::<VersionRequestResponse>());

/// A response to an RX Data host request message that contains RX data.
#[repr(C)]
#[derive(Copy, Clone, Debug, IntoBytes, Immutable, KnownLayout, FromBytes)]
pub struct RxDataResponse {
    /// The message header.
    pub header: Header,
    /// The number of valid data bytes in buffer.
    pub buffer_length: u8,
    /// 1 if more RX data is available on the host. 0 if no further data is available.
    pub more_data_available: u8,
    /// The RX data buffer.
    pub buffer: [u8; UART_MSG_MAX_PAYLOAD],
}

const_assert_eq!(70, size_of::<RxDataResponse>());

impl Default for RxDataResponse {
    fn default() -> Self {
        Self {
            header: Header::default(),
            buffer_length: 0,
            more_data_available: 0,
            buffer: [0; UART_MSG_MAX_PAYLOAD],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    // Test: Encode and decode each message category, including future IDs.
    // Expected: Wire category selects exactly one ID view without losing
    //       the full request ID or accepting a different message category.
    #[test]
    fn header_wire_dispatch() {
        for (header, wire, guest, response, request, notification) in [
            (
                Header::new_guest_notification(GuestNotifications::TX_COMPLETED),
                [1, 4, 3, 0],
                Some(GuestNotifications::TX_COMPLETED),
                None,
                None,
                None,
            ),
            (
                Header::new_host_response(HostRequests(0x8123)),
                [1, 3, 0x23, 0x81],
                None,
                Some(HostRequests(0x8123)),
                None,
                None,
            ),
            (
                Header::new_host_request(HostRequests::GET_RX_DATA),
                [1, 2, 2, 0],
                None,
                None,
                Some(HostRequests::GET_RX_DATA),
                None,
            ),
            (
                Header::new_host_request(HostRequests(0x8002)),
                [1, 2, 2, 0x80],
                None,
                None,
                Some(HostRequests(0x8002)),
                None,
            ),
            (
                Header::new_host_notification(HostNotifications::TX_DATA_AVAILABLE),
                [1, 1, 2, 0],
                None,
                None,
                None,
                Some(HostNotifications::TX_DATA_AVAILABLE),
            ),
            (
                Header::read_from_bytes(&[1, 1, 2, 0xa5]).unwrap(),
                [1, 1, 2, 0xa5],
                None,
                None,
                None,
                Some(HostNotifications::TX_DATA_AVAILABLE),
            ),
            (
                Header::read_from_bytes(&[1, 4, 2, 0x5a]).unwrap(),
                [1, 4, 2, 0x5a],
                Some(GuestNotifications::SET_MODEM_STATUS),
                None,
                None,
                None,
            ),
            (
                Header::read_from_bytes(&[0xfd, 2, 0x34, 0x12]).unwrap(),
                [0xfd, 2, 0x34, 0x12],
                None,
                None,
                Some(HostRequests(0x1234)),
                None,
            ),
            (
                Header::read_from_bytes(&[1, 0xfe, 0xab, 0xcd]).unwrap(),
                [1, 0xfe, 0xab, 0xcd],
                None,
                None,
                None,
                None,
            ),
        ] {
            assert_eq!(header.as_bytes(), wire);
            let decoded = Header::read_from_bytes(&wire).unwrap();
            assert_eq!(decoded.as_bytes(), wire);
            assert_eq!(decoded.message_version, MessageVersions(wire[0]));
            assert_eq!(decoded.guest_notification(), guest);
            assert_eq!(decoded.host_response(), response);
            assert_eq!(decoded.host_request(), request);
            assert_eq!(decoded.host_notification(), notification);
        }
    }

    // Test: Assemble negotiation and full-capacity TX/RX packets from defaults.
    // Expected: C-compatible bytes contain the version, exact payload and
    //       zero padding; unused RX bytes remain zero, not stale TX data.
    #[test]
    fn negotiation_and_data_wire_layout() {
        let version = VersionRequestMessage {
            header: Header::new_host_request(HostRequests::VERSION),
            requested_version: ProtocolVersions::MANGANESE,
        };
        assert_eq!(version.as_bytes(), [1, 2, 1, 0, 0, 0, 1, 0]);

        let tx = TxDataAvailableMessage {
            header: Header::new_host_notification(HostNotifications::TX_DATA_AVAILABLE),
            buffer_length: 64,
            buffer: std::array::from_fn(|i| (i as u8).wrapping_mul(3)),
            ..Default::default()
        };
        let mut expected = vec![1, 1, 2, 0, 64];
        expected.extend((0..64u8).map(|i| i.wrapping_mul(3)));
        expected.push(0);
        assert_eq!(tx.as_bytes(), expected);
        let decoded = TxDataAvailableMessage::read_from_bytes(&expected).unwrap();
        assert_eq!(decoded.buffer, tx.buffer);
        assert_eq!(decoded.buffer_length, 64);
        assert_eq!(decoded.pad, 0);

        let mut rx = RxDataResponse {
            header: Header::new_host_response(HostRequests::GET_RX_DATA),
            buffer_length: 2,
            more_data_available: 1,
            ..Default::default()
        };
        rx.buffer[..2].copy_from_slice(&[0, 0xff]);
        let mut expected = vec![1, 3, 2, 0, 2, 1, 0, 0xff];
        expected.resize(70, 0);
        assert_eq!(rx.as_bytes(), expected);
        let decoded = RxDataResponse::read_from_bytes(&expected).unwrap();
        assert_eq!(&decoded.buffer[..decoded.buffer_length as usize], [0, 0xff]);
        assert_eq!(decoded.more_data_available, 1);
    }

    // Test: Exchange accepted/rejected versions and independent modem fields.
    // Expected: Complete packets preserve the response flag, zero padding,
    //       modem status and connection flag in their distinct wire positions.
    #[test]
    fn response_and_modem_wire_layout() {
        for accepted in [0, 1] {
            let response = VersionRequestResponse {
                header: Header::new_host_response(HostRequests::VERSION),
                version_accepted: accepted,
                pad: 0,
            };
            let wire = [1, 3, 1, 0, accepted, 0];
            assert_eq!(response.as_bytes(), wire);
            let decoded = VersionRequestResponse::read_from_bytes(&wire).unwrap();
            assert_eq!(decoded.header.host_response(), Some(HostRequests::VERSION));
            assert_eq!(decoded.version_accepted, accepted);
            assert_eq!(decoded.pad, 0);
        }

        for (modem_status, is_connected) in [(0xd0, 0), (0x30, 1), (0xff, 0), (0, 1)] {
            let status = SetModumStatusMessage {
                header: Header::new_guest_notification(GuestNotifications::SET_MODEM_STATUS),
                modem_status,
                is_connected,
            };
            let wire = [1, 4, 2, 0, modem_status, is_connected];
            assert_eq!(status.as_bytes(), wire);
            let decoded = SetModumStatusMessage::read_from_bytes(&wire).unwrap();
            assert_eq!(
                decoded.header.guest_notification(),
                Some(GuestNotifications::SET_MODEM_STATUS)
            );
            assert_eq!(decoded.modem_status, modem_status);
            assert_eq!(decoded.is_connected, is_connected);
        }
    }

    // Test: Render overlapping notification/request IDs and future wire values.
    // Expected: Diagnostics name IDs in the header's category and retain the
    //       full numeric value for unknown requests and message categories.
    #[test]
    fn diagnostics_disambiguate_message_ids() {
        for (wire, version, category, id) in [
            (
                [1, 1, 2, 0],
                "HEADER_VERSION_1",
                "HOST_NOTIFICATION",
                "TX_DATA_AVAILABLE",
            ),
            (
                [1, 2, 2, 0],
                "HEADER_VERSION_1",
                "HOST_REQUEST",
                "GET_RX_DATA",
            ),
            (
                [1, 3, 2, 0],
                "HEADER_VERSION_1",
                "HOST_RESPONSE",
                "GET_RX_DATA",
            ),
            (
                [1, 4, 2, 0],
                "HEADER_VERSION_1",
                "GUEST_NOTIFICATION",
                "SET_MODEM_STATUS",
            ),
            ([1, 2, 2, 0xab], "HEADER_VERSION_1", "HOST_REQUEST", "43778"),
            (
                [1, 1, 2, 0xab],
                "HEADER_VERSION_1",
                "HOST_NOTIFICATION",
                "TX_DATA_AVAILABLE",
            ),
            ([0xfe, 0xfd, 2, 0xab], "254", "253", "43778"),
        ] {
            let header = Header::read_from_bytes(&wire).unwrap();
            assert_eq!(
                format!("{header:?}"),
                format!(
                    "Header {{ message_version: {version}, message_type: {category}, message_id: {id} }}"
                )
            );
        }
        assert_eq!(
            format!("{:?}", MessageId(0xab02)),
            "MessageId { as_u16: 43778, host_notification: TX_DATA_AVAILABLE, host_request: 43778, guest_notification: SET_MODEM_STATUS }"
        );
    }

    // Test: Decode future notification IDs and reject truncated packets.
    // Expected: Unknown values survive wire round trips for consumer validation;
    //       truncated negotiation, modem and RX packets cannot be decoded.
    #[test]
    fn forward_compatible_ids_and_truncation() {
        let guest = Header::new_guest_notification(GuestNotifications(0xfe));
        let host = Header::new_host_notification(HostNotifications(0xfd));
        assert_eq!(guest.as_bytes(), [1, 4, 0xfe, 0]);
        assert_eq!(host.as_bytes(), [1, 1, 0xfd, 0]);
        assert_eq!(
            Header::read_from_bytes(guest.as_bytes())
                .unwrap()
                .guest_notification(),
            Some(GuestNotifications(0xfe))
        );
        assert_eq!(
            Header::read_from_bytes(host.as_bytes())
                .unwrap()
                .host_notification(),
            Some(HostNotifications(0xfd))
        );
        for length in 0..4 {
            assert!(Header::read_from_bytes(&[0; 4][..length]).is_err());
        }
        assert!(VersionRequestMessage::read_from_bytes(&[0; 7]).is_err());
        assert!(VersionRequestResponse::read_from_bytes(&[1, 3, 1, 0, 1]).is_err());
        assert!(SetModumStatusMessage::read_from_bytes(&[1, 4, 2, 0, 0]).is_err());
        assert!(RxDataResponse::read_from_bytes(&[0; 69]).is_err());
    }
}
