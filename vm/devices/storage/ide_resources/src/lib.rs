// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Client definitions for describing IDE controller configuration.
//!
//! TODO: refactor to support `Resource`-based instantiation of IDE controllers,
//! at which point this crate name makes sense.

#![forbid(unsafe_code)]

use inspect::Inspect;
use mesh::MeshPayload;
use vm_resource::Resource;
use vm_resource::kind::DiskHandleKind;
use vm_resource::kind::ScsiDeviceHandleKind;

/// The location of an IDE device on a controller.
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq, Hash, MeshPayload, Inspect)]
#[inspect(display)]
pub struct IdePath {
    /// The channel number. Must be zero or one.
    pub channel: u8,
    /// The device number on the channel. Must be zero or one.
    pub drive: u8,
}

impl std::fmt::Display for IdePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.channel, self.drive)
    }
}

/// Guest media for an IDE device.
#[derive(Debug, MeshPayload)]
pub enum GuestMedia {
    /// An ATAPI drive, backed by a SCSI device.
    Dvd(Resource<ScsiDeviceHandleKind>),
    /// An ATA disk, backed by a disk.
    Disk {
        /// The backing disk.
        disk_type: Resource<DiskHandleKind>,
        /// Whether the disk is read-only.
        read_only: bool,
    },
}

/// IDE device configuration.
#[derive(Debug, MeshPayload)]
pub struct IdeDeviceConfig {
    /// The location of the device on the controller.
    pub path: IdePath,
    /// The backing media for the device.
    pub guest_media: GuestMedia,
}

/// IDE controller configuration.
#[derive(Debug, MeshPayload)]
pub struct IdeControllerConfig {
    /// Disks on the primary channel.
    pub primary_channel_disks: Vec<IdeDeviceConfig>,
    /// Disks on the secondary channel.
    pub secondary_channel_disks: Vec<IdeDeviceConfig>,
    /// The maximum queue depth for the vmbus SCSI interface.
    pub io_queue_depth: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh::OwnedMessage;
    use test_with_tracing::test;
    use vm_resource::ResourceId;

    const PRIMARY_CHANNEL: u8 = 0;
    const SECONDARY_CHANNEL: u8 = 1;
    const MASTER_DRIVE: u8 = 0;
    const SLAVE_DRIVE: u8 = 1;
    const MIN_QUEUE_DEPTH: u32 = 1;
    const MAX_QUEUE_DEPTH: u32 = 31;
    const EXPECTED_MIXED_SLOTS: [(&str, Option<bool>); 4] = [
        ("0/0", Some(false)),
        ("0/1", None),
        ("1/0", None),
        ("1/1", Some(true)),
    ];

    #[derive(MeshPayload)]
    struct DiskBacking;

    impl ResourceId<DiskHandleKind> for DiskBacking {
        const ID: &'static str = "ide-test-disk";
    }

    #[derive(MeshPayload)]
    struct DvdBacking;

    impl ResourceId<ScsiDeviceHandleKind> for DvdBacking {
        const ID: &'static str = "ide-test-dvd";
    }

    fn roundtrip_config(config: IdeControllerConfig) -> IdeControllerConfig {
        let serialized = OwnedMessage::new(config).serialize();
        OwnedMessage::serialized(serialized).parse().unwrap()
    }

    fn disk_device(channel: u8, drive: u8, read_only: bool) -> IdeDeviceConfig {
        IdeDeviceConfig {
            path: IdePath { channel, drive },
            guest_media: GuestMedia::Disk {
                disk_type: Resource::new(DiskBacking),
                read_only,
            },
        }
    }

    fn dvd_device(channel: u8, drive: u8) -> IdeDeviceConfig {
        IdeDeviceConfig {
            path: IdePath { channel, drive },
            guest_media: GuestMedia::Dvd(Resource::new(DvdBacking)),
        }
    }

    fn assert_media_slot(
        device: IdeDeviceConfig,
        expected_label: &str,
        expected_disk_read_only: Option<bool>,
    ) {
        assert_eq!(device.path.to_string(), expected_label);
        match (device.guest_media, expected_disk_read_only) {
            (
                GuestMedia::Disk {
                    disk_type,
                    read_only,
                },
                Some(expected),
            ) => {
                assert_eq!(disk_type.id(), DiskBacking::ID);
                assert_eq!(read_only, expected);
            }
            (GuestMedia::Dvd(backing), None) => {
                assert_eq!(backing.id(), DvdBacking::ID);
            }
            _ => panic!("media kind changed at IDE slot {expected_label}"),
        }
    }

    // Test: Transport mixed ATA/ATAPI media in all four IDE slots via mesh.
    // Expected: Channel/drive labels, backing kinds, read-only policy, and
    //           optional queue depth survive serialization independently.
    #[test]
    fn transports_controller_slots_and_media() {
        for io_queue_depth in [None, Some(MIN_QUEUE_DEPTH), Some(MAX_QUEUE_DEPTH)] {
            let restored = roundtrip_config(IdeControllerConfig {
                primary_channel_disks: vec![
                    disk_device(PRIMARY_CHANNEL, MASTER_DRIVE, false),
                    dvd_device(PRIMARY_CHANNEL, SLAVE_DRIVE),
                ],
                secondary_channel_disks: vec![
                    dvd_device(SECONDARY_CHANNEL, MASTER_DRIVE),
                    disk_device(SECONDARY_CHANNEL, SLAVE_DRIVE, true),
                ],
                io_queue_depth,
            });
            assert_eq!(restored.io_queue_depth, io_queue_depth);
            assert_eq!(restored.primary_channel_disks.len(), 2);
            assert_eq!(restored.secondary_channel_disks.len(), 2);
            for (device, (label, policy)) in restored
                .primary_channel_disks
                .into_iter()
                .chain(restored.secondary_channel_disks)
                .zip(EXPECTED_MIXED_SLOTS)
            {
                assert_media_slot(device, label, policy);
            }
        }
    }

    // Test: Transport a controller with no primary devices and only a secondary
    //       slave, as can occur with sparse user-selected IDE locations.
    // Expected: Empty channels remain empty and the device is not renumbered.
    #[test]
    fn transports_sparse_secondary_channel() {
        let sparse_path = IdePath {
            channel: SECONDARY_CHANNEL,
            drive: SLAVE_DRIVE,
        };
        let restored = roundtrip_config(IdeControllerConfig {
            primary_channel_disks: Vec::new(),
            secondary_channel_disks: vec![dvd_device(SECONDARY_CHANNEL, SLAVE_DRIVE)],
            io_queue_depth: None,
        });
        assert!(restored.primary_channel_disks.is_empty());
        assert_eq!(restored.io_queue_depth, None);
        let [device] = restored.secondary_channel_disks.try_into().unwrap();
        assert_eq!(device.path, sparse_path);
        assert_media_slot(device, "1/1", None);
    }
}
