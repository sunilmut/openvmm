// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! VPCI client config shadowing, hotplug, MSI, TDISP, and protocol error tests.

use super::host::*;
use super::*;
use chipset_device::pci::PciConfigByteEnable;
use futures::FutureExt;
use futures::StreamExt;
use guestmem::MemoryRead;
use parking_lot::Mutex;
use test_with_tracing::test;
use vmbus_async::queue::IncomingPacket;
use vmbus_async::queue::OutgoingPacket;
use vmbus_async::queue::Queue;
use vmbus_ring::OutgoingPacketType;
use vpci_protocol as protocol;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

// Read the public PCI view without touching private shadow state.
fn read_cfg(device: &crate::VpciDevice, offset: u16) -> u32 {
    let mut value = 0;
    device.read_cfg(
        offset,
        ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
    );
    value
}

fn bar_flush_writes(slot: Option<u32>, bars: [u32; 6], command: u16) -> Vec<(u64, Vec<u8>)> {
    let mut expected = Vec::new();
    if let Some(s) = slot {
        expected.push((
            BASE + protocol::MMIO_PAGE_SLOT_NUMBER,
            s.to_ne_bytes().to_vec(),
        ));
    }
    for (index, value) in bars.into_iter().enumerate() {
        expected.push((
            BASE + protocol::MMIO_PAGE_CONFIG_SPACE + 0x10 + index as u64 * 4,
            value.to_ne_bytes().to_vec(),
        ));
    }
    expected.push((
        BASE + protocol::MMIO_PAGE_CONFIG_SPACE + 4,
        command.to_ne_bytes().to_vec(),
    ));
    expected
}

fn assert_config_partial_lanes(device: &crate::VpciDevice, log: &Arc<Mutex<MemoryLog>>) {
    log.lock().bytes[4..8].copy_from_slice(&0xaabb_0004u32.to_ne_bytes());
    assert_eq!(read_cfg(device, 4), 0xaabb_0006);
    let mut high = 0x1122_3344;
    device.read_cfg(
        4,
        ByteEnabledDwordRead::new(&mut high, PciConfigByteEnable::HIGH_WORD),
    );
    assert_eq!(high, 0xaabb_3344);
    log.lock().bytes[0x101] = 0x77;
    let mut partial = 0x1122_3344;
    device.read_cfg(
        0x100,
        ByteEnabledDwordRead::new(&mut partial, PciConfigByteEnable::BYTE1),
    );
    assert_eq!(partial, 0x1122_7744);
    device.write_cfg(
        0x100,
        ByteEnabledDwordWrite::new(0x0055_0000, PciConfigByteEnable::BYTE2),
    );
    assert_eq!(&log.lock().bytes[0x100..0x104], &[0, 0x77, 0x55, 0]);
}

fn program_shadowed_bars(device: &crate::VpciDevice, log: &Arc<Mutex<MemoryLog>>) {
    device.write_cfg(
        0x10,
        ByteEnabledDwordWrite::with_all_bytes_enabled(u32::MAX),
    );
    assert_eq!(read_cfg(device, 0x10), 0xffff_f008);
    device.write_cfg(
        0x10,
        ByteEnabledDwordWrite::with_all_bytes_enabled(0x1234_5678),
    );
    device.write_cfg(
        0x10,
        ByteEnabledDwordWrite::new(0xabcd_0000, PciConfigByteEnable::HIGH_WORD),
    );
    device.write_cfg(
        0x14,
        ByteEnabledDwordWrite::with_all_bytes_enabled(0x8765_4321),
    );
    device.write_cfg(0x18, ByteEnabledDwordWrite::with_all_bytes_enabled(1));
    assert_eq!(read_cfg(device, 0x10), 0xabcd_5008);
    assert_eq!(read_cfg(device, 0x14), 0x8765_4004);
    assert_eq!(read_cfg(device, 0x18), 1);
    assert!(log.lock().writes.is_empty());
    device.write_cfg(
        4,
        ByteEnabledDwordWrite::new(6, PciConfigByteEnable::LOW_WORD),
    );
    assert_eq!(
        log.lock().writes,
        bar_flush_writes(Some(3), [0xabcd_5008, 0x8765_4004, 1, 0, 0, 0], 6)
    );
}

// Test: Program 32/64-bit BARs, then enable MMIO with a partial command write.
// Expected: IDs and BAR encodings survive; BARs flush in order before command.
#[async_test]
async fn configuration_shadowing_preserves_byte_lanes_and_host_write_order(driver: DefaultDriver) {
    let (mut host, client, mut devices, added, log) = connect(&driver, &[description(3, 91)]).await;
    let desc = devices.pop().unwrap();
    assert_eq!(
        (desc.hw_ids().vendor_id, desc.numa_node(), desc.serial_num()),
        (0x1234, 7, 91)
    );
    let (device, eject) = host
        .init(desc, [0xffff_f008, 0xffff_e004, u32::MAX, 0, 0, 0])
        .await;
    assert_eq!(read_cfg(&device, 0), 0x5678_1234);
    assert_eq!(read_cfg(&device, 8), 0x0203_0405);
    assert_eq!(read_cfg(&device, 0x2c), 0xdef0_9abc);
    program_shadowed_bars(&device, &log);
    assert_config_partial_lanes(&device, &log);
    drop((device, eject, added));
    client.shutdown().await;
}

async fn init_default(
    desc: crate::VpciDeviceDescription,
) -> anyhow::Result<(crate::VpciDevice, crate::VpciDeviceEject)> {
    desc.init(
        Arc::new(TdispNoopResourceValidator::new()),
        IsolationType::None,
        Vtl::Vtl0,
        false,
    )
    .await
}

async fn next_eject(
    driver: &DefaultDriver,
    eject: &mut crate::VpciDeviceEject,
) -> Option<crate::VpciDeviceEjected> {
    vmbus_channel::test_helpers::with_timeout(driver, eject.next()).await
}

// Test: Remove an initialized device and an uninitialized description.
// Expected: Removal closes eject stream, blocks stale MMIO/MSI, and fails init.
#[async_test]
async fn surprise_removal_revokes_stale_device_access(driver: DefaultDriver) {
    let (mut host, client, mut devices, added, log) =
        connect(&driver, &[description(0, 1), description(3, 2)]).await;
    let stale = devices.pop().unwrap();
    let (device, mut eject) = host.init(devices.pop().unwrap(), [0; 6]).await;
    host.relations(&[]).await;
    assert!(next_eject(&driver, &mut eject).await.is_none());
    log.lock().writes.clear();
    assert_eq!(read_cfg(&device, 0x100), u32::MAX);
    device.write_cfg(0x100, ByteEnabledDwordWrite::with_all_bytes_enabled(5));
    assert!(log.lock().writes.is_empty());
    let params = VpciInterruptParameters {
        vector: 33,
        multicast: false,
        target_processors: &[0],
    };
    let err = device.register_interrupt(1, &params).await.unwrap_err();
    assert!(format!("{:#}", anyhow::Error::new(err)).contains("device is gone"));
    device.unregister_interrupt(0xfee0_1000, 33).await;
    let err = init_default(stale)
        .await
        .err()
        .expect("removed description initialized");
    assert!(err.to_string().contains("device is gone"));
    drop((device, eject, added));
    client.shutdown().await;
}

fn assert_eject_complete(bytes: &[u8], slot: u32) {
    let (complete, pad) = protocol::DeviceEjectComplete::read_from_prefix(bytes).unwrap();
    assert_eq!(complete.message_type, protocol::MessageType::EJECT_COMPLETE);
    assert_eq!(u32::from(complete.slot), slot);
    assert_eq!(complete.status, protocol::Status::SUCCESS);
    assert!(pad.iter().all(|&b| b == 0));
}

// Test: Repeat bus relations, request eject twice, then drop device.
// Expected: Announcements and ejects deduplicate; drop sends EJECT_COMPLETE.
#[async_test]
async fn eject_notifications_and_completion_are_delivered_once(driver: DefaultDriver) {
    let wire = description(3, 91);
    let (mut host, client, mut devices, mut added, _log) = connect(&driver, &[wire]).await;
    let (device, mut eject) = host.init(devices.pop().unwrap(), [0; 6]).await;
    host.relations(&[wire]).await;
    host.eject(3).await;
    host.eject(3).await;
    assert!(next_eject(&driver, &mut eject).await.is_some());
    assert!(eject.next().now_or_never().is_none());
    assert!(matches!(added.try_recv(), Err(mesh::TryRecvError::Empty)));
    drop(device);
    let (tx, bytes) = host.receive().await;
    assert!(tx.is_none());
    assert_eject_complete(&bytes, 3);
    host.relations(&[]).await;
    assert!(next_eject(&driver, &mut eject).await.is_none());
    drop((eject, added));
    client.shutdown().await;
}

// Test: Replace a device in the same slot while keeping its old description.
// Expected: Replacement arrives on added channel; stale generation fails init.
#[async_test]
async fn slot_replacement_invalidates_old_description_generations(driver: DefaultDriver) {
    let (mut host, client, mut devices, mut added, _log) =
        connect(&driver, &[description(3, 1)]).await;
    let stale = devices.pop().unwrap();
    host.relations(&[description(3, 2)]).await;
    let replacement = vmbus_channel::test_helpers::with_timeout(&driver, added.next())
        .await
        .unwrap();
    assert_eq!(replacement.serial_num(), 2);
    let err = stale
        .init(
            Arc::new(TdispNoopResourceValidator::new()),
            IsolationType::None,
            Vtl::Vtl0,
            false,
        )
        .await
        .err()
        .expect("stale generation initialized");
    assert!(err.to_string().contains("device is gone"));
    drop((replacement, added));
    client.shutdown().await;
}

// Test: Reject out-of-range interrupt parameters before host transactions.
// Expected: Vector, count, and processor errors identify the rejected value.
#[async_test]
async fn interrupt_parameter_errors_are_reported_before_host_io(driver: DefaultDriver) {
    let (mut host, client, mut devices, added, _log) = connect(&driver, &[description(0, 1)]).await;
    let (device, eject) = host.init(devices.pop().unwrap(), [0; 6]).await;
    for (count, vector, processors, message) in [
        (1, 256, vec![0], "starting vector too large: 256"),
        (65536, 1, vec![0], "invalid vector count: 65536"),
        (1, 1, vec![65536], "invalid processor number: 65536"),
    ] {
        let params = VpciInterruptParameters {
            vector,
            multicast: true,
            target_processors: &processors,
        };
        let err = vmbus_channel::test_helpers::with_timeout(
            &driver,
            device.register_interrupt(count, &params),
        )
        .await
        .unwrap_err();
        let err = anyhow::Error::new(err);
        assert!(format!("{err:#}").contains(message), "{err:#}");
    }
    assert!(host.queue.split().0.read().now_or_never().is_none());
    drop((device, eject, added));
    client.shutdown().await;
}

async fn assert_host_msi_failure_statuses(host: &mut Host, device: &crate::VpciDevice) {
    let params = VpciInterruptParameters {
        vector: 33,
        multicast: true,
        target_processors: &[0, 1],
    };
    let map = device.register_interrupt(1, &params);
    let fail = async {
        let (tx, bytes) = host.expect(protocol::MessageType::CREATE_INTERRUPT2).await;
        let req = protocol::CreateInterrupt2::read_from_prefix(&bytes)
            .unwrap()
            .0;
        assert_eq!(
            req.interrupt.delivery_mode,
            protocol::DeliveryMode::LOWEST_PRIORITY
        );
        host.complete(tx, protocol::Status::NOT_SUPPORTED.as_bytes())
            .await;
    };
    let (res, ()) = futures::join!(map, fail);
    assert!(
        format!("{:#}", anyhow::Error::new(res.unwrap_err()))
            .contains("failed to create interrupt")
    );
    let unmap = device.unregister_interrupt(0xfee0_1000, 33);
    let fail = async {
        let (tx, _) = host.expect(protocol::MessageType::DELETE_INTERRUPT).await;
        host.complete(tx, protocol::Status::NOT_SUPPORTED.as_bytes())
            .await;
    };
    futures::join!(unmap, fail);
}

// Test: Return explicit host failure statuses for resource and MSI requests.
// Expected: Public init and interrupt operations surface contextual errors.
#[async_test]
async fn host_failure_statuses_reach_public_callers(driver: DefaultDriver) {
    let (mut host, client, mut devices, added, _log) =
        connect(&driver, &[description(0, 1), description(3, 2)]).await;
    let invalid = devices.pop().unwrap();
    let init = invalid.init(
        Arc::new(TdispNoopResourceValidator::new()),
        IsolationType::None,
        Vtl::Vtl0,
        false,
    );
    let fail = async {
        let (tx, _) = host
            .expect(protocol::MessageType::CURRENT_RESOURCE_REQUIREMENTS)
            .await;
        host.complete(tx, protocol::Status::NOT_SUPPORTED.as_bytes())
            .await;
    };
    let (res, ()) = futures::join!(init, fail);
    assert!(
        res.err()
            .unwrap()
            .to_string()
            .contains("failed to query resource requirements")
    );
    let (device, eject) = host.init(devices.pop().unwrap(), [0; 6]).await;
    assert_host_msi_failure_statuses(&mut host, &device).await;
    drop((device, eject, added));
    client.shutdown().await;
}

fn malformed_host_packets() -> Vec<Vec<u8>> {
    let bad_rel = protocol::QueryBusRelations2 {
        message_type: protocol::MessageType::BUS_RELATIONS2,
        device_count: 1,
        device: [],
    }
    .as_bytes()
    .to_vec();
    let bad_eject = protocol::PdoMessage {
        message_type: protocol::MessageType::EJECT,
        slot: 77.into(),
    }
    .as_bytes()
    .to_vec();
    vec![0xdead_beefu32.to_ne_bytes().to_vec(), bad_rel, bad_eject]
}

// Test: Send malformed bus relations, unknown slot, or invalid message type.
// Expected: Worker closes cleanly and pending init fails with channel error.
#[async_test]
async fn malformed_host_packets_close_pending_operations(driver: DefaultDriver) {
    for bytes in malformed_host_packets() {
        let (mut host, client, mut devices, added, _log) =
            connect(&driver, &[description(0, 1)]).await;
        host.send(OutgoingPacketType::InBandNoCompletion, 0, &bytes)
            .await;
        let err = vmbus_channel::test_helpers::with_timeout(
            &driver,
            init_default(devices.pop().unwrap()),
        )
        .await
        .err()
        .expect("malformed packet did not close pending init");
        assert!(err.to_string().contains("channel closed"), "{err:#}");
        drop(added);
        client.shutdown().await;
    }
}

async fn run_negotiation_case(accept_older: bool) {
    let (host, guest) = vmbus_channel::connected_async_channels(32768);
    let mut host = Queue::new(host).unwrap();
    let mut connection = crate::VpciConnection {
        queue: Queue::new(guest).unwrap(),
    };
    let respond = async {
        for version in [protocol::ProtocolVersion::RB, protocol::ProtocolVersion::VB] {
            let (mut read, mut write) = host.split();
            let packet = read.read().await.unwrap();
            let IncomingPacket::Data(packet) = &*packet else {
                panic!("expected negotiation")
            };
            let query: protocol::QueryProtocolVersion = packet.reader().read_plain().unwrap();
            assert_eq!(query.protocol_version, version);
            let status = if version == protocol::ProtocolVersion::VB && accept_older {
                protocol::Status::SUCCESS
            } else {
                protocol::Status::NOT_SUPPORTED
            };
            write
                .write(OutgoingPacket {
                    transaction_id: packet.transaction_id().unwrap(),
                    packet_type: OutgoingPacketType::Completion,
                    payload: &[status.as_bytes()],
                })
                .await
                .unwrap();
        }
    };
    let (result, ()) = futures::join!(connection.negotiate(), respond);
    if accept_older {
        assert_eq!(result.unwrap(), protocol::ProtocolVersion::VB);
    } else {
        assert_eq!(
            result.unwrap_err().to_string(),
            "no supported VPCI protocol version found"
        );
    }
}

// Test: Negotiate when host rejects newest version or rejects all versions.
// Expected: Fallback preserves version order; exhaustion returns error.
#[async_test]
async fn negotiation_fallback_and_exhaustion_preserve_host_order() {
    run_negotiation_case(true).await;
    run_negotiation_case(false).await;
}

// Test: Request TDISP activation on a device in a VM without isolation.
// Expected: Activation fails without enabling MMIO or flushing pending BARs.
#[async_test]
async fn unsupported_tdisp_activation_leaves_device_disabled(driver: DefaultDriver) {
    let (mut host, client, mut devices, added, log) = connect(&driver, &[description(0, 1)]).await;
    let (device, eject) = host
        .init(devices.pop().unwrap(), [0xffff_f000, 0, 0, 0, 0, 0])
        .await;
    device.write_cfg(0x10, ByteEnabledDwordWrite::with_all_bytes_enabled(0x8000));
    assert!(
        !vmbus_channel::test_helpers::with_timeout(
            &driver,
            device.tdisp_on_device_activate(ByteEnabledDwordWrite::with_all_bytes_enabled(6)),
        )
        .await
    );
    assert!(log.lock().writes.is_empty());
    assert_eq!(read_cfg(&device, 4) & 6, 0);
    assert!(host.queue.split().0.read().now_or_never().is_none());
    drop((device, eject, added));
    client.shutdown().await;
}

fn invalid_tdisp_replies() -> Vec<Vec<u8>> {
    let oversized = protocol::VpciTdispCommandHeaderReply {
        status: protocol::Status::SUCCESS,
        slot: protocol::SlotNumber::from_bits(0),
        data_length: protocol::MAX_VPCI_TDISP_COMMAND_SIZE as u64 + 1,
    };
    let mut malformed = protocol::VpciTdispCommandHeaderReply {
        status: protocol::Status::SUCCESS,
        slot: protocol::SlotNumber::from_bits(0),
        data_length: 8,
    }
    .as_bytes()
    .to_vec();
    malformed.extend_from_slice(&[0xff; 8]);
    vec![
        oversized.as_bytes().to_vec(),
        malformed,
        protocol::Status::NOT_SUPPORTED.as_bytes().to_vec(),
        protocol::Status::UNSUCCESSFUL.as_bytes().to_vec(),
    ]
}

// Test: Return oversized, undecodable, and error replies to TDISP queries.
// Expected: Each query returns a transport error without poisoning the worker.
#[async_test]
async fn invalid_tdisp_responses_fail_without_poisoning_the_worker(driver: DefaultDriver) {
    let (mut host, client, mut devices, added, _log) = connect(&driver, &[description(0, 1)]).await;
    let (device, eject) = host.init(devices.pop().unwrap(), [0; 6]).await;
    for reply in invalid_tdisp_replies() {
        let query = device
            .tdisp()
            .get_device_interface_info(TDISP_MOCK_GUEST_PROTOCOL);
        let respond = async {
            let (tx, bytes) = host.expect(protocol::MessageType::VPCI_TDISP_COMMAND).await;
            let hdr = protocol::VpciTdispCommandHeader::read_from_prefix(&bytes)
                .unwrap()
                .0;
            assert_eq!(u32::from(hdr.slot), 0);
            host.complete(tx, &reply).await;
        };
        let (res, ()) = vmbus_channel::test_helpers::with_timeout(&driver, async {
            futures::join!(query, respond)
        })
        .await;
        assert!(format!("{:#}", res.unwrap_err()).contains("failed to send tdisp command"));
    }
    drop((device, eject, added));
    client.shutdown().await;
}

fn verify_bar_relocation(
    device: &crate::VpciDevice,
    log: &Arc<Mutex<MemoryLog>>,
    low: u32,
    high: u32,
) {
    device.write_cfg(
        4,
        ByteEnabledDwordWrite::new(0, PciConfigByteEnable::LOW_WORD),
    );
    assert_eq!(read_cfg(device, 4) & 6, 0);
    log.lock().writes.clear();
    device.write_cfg(0x10, ByteEnabledDwordWrite::with_all_bytes_enabled(low));
    device.write_cfg(0x14, ByteEnabledDwordWrite::with_all_bytes_enabled(high));
    assert_eq!(
        (read_cfg(device, 0x10), read_cfg(device, 0x14)),
        (low | 4, high)
    );
    assert!(log.lock().writes.is_empty());
    device.write_cfg(
        4,
        ByteEnabledDwordWrite::new(6, PciConfigByteEnable::LOW_WORD),
    );
    assert_eq!(
        log.lock().writes,
        bar_flush_writes(None, [low | 4, high, 0, 0, 0, 0], 6)
    );
    log.lock().writes.clear();
    device.write_cfg(
        4,
        ByteEnabledDwordWrite::new(0xa500_0000, PciConfigByteEnable::HIGH_WORD),
    );
    assert_eq!(
        log.lock().writes,
        [(
            BASE + protocol::MMIO_PAGE_CONFIG_SPACE + 6,
            0xa500u16.to_ne_bytes().to_vec()
        )]
    );
    assert_eq!(read_cfg(device, 4) & 6, 6);
}

// Test: Disable decoding and relocate a 64-bit BAR twice with status writes.
// Expected: Enable flushes current BARs before command; status-only writes
//       preserve command bits and do not trigger extra BAR flushes.
#[async_test]
async fn bar_relocation_cycles_preserve_status_and_command_byte_lanes(driver: DefaultDriver) {
    let (mut host, client, mut devices, added, log) = connect(&driver, &[description(0, 1)]).await;
    let (device, eject) = host
        .init(devices.pop().unwrap(), [0xffff_f004, u32::MAX, 0, 0, 0, 0])
        .await;
    for (low, high) in [(0x8000, 1), (0x9000, 2)] {
        verify_bar_relocation(&device, &log, low, high);
    }
    drop((device, eject, added));
    client.shutdown().await;
}

async fn verify_interrupt_wire_roundtrip(
    driver: &DefaultDriver,
    host: &mut Host,
    device: &crate::VpciDevice,
    multicast: bool,
    count: u32,
    processors: &[u32],
) {
    let params = VpciInterruptParameters {
        vector: 255,
        multicast,
        target_processors: processors,
    };
    let map = device.register_interrupt(count, &params);
    let respond = async {
        let (tx, bytes) = host.expect(protocol::MessageType::CREATE_INTERRUPT2).await;
        // VPCI v2: msg/slot, vector/mode/count, affinity count, 32 IDs, rsvd.
        let mut expected = vec![0x17, 0, 0x49, 0x42, 3, 0, 0, 0, 255, u8::from(multicast)];
        expected.extend_from_slice(&(count as u16).to_le_bytes());
        expected.extend_from_slice(&(processors.len() as u16).to_le_bytes());
        for index in 0..32 {
            let id = processors.get(index).copied().unwrap_or(0) as u16;
            expected.extend_from_slice(&id.to_le_bytes());
        }
        expected.extend_from_slice(&[0, 0]);
        assert_eq!(bytes, expected);
        let reply = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0x78, 0x56, 0x34, 0x12, 0x00, 0x10, 0xe0, 0xfe,
            0x02, 0, 0, 0,
        ];
        host.complete(tx, &reply).await;
    };
    let (res, ()) =
        vmbus_channel::test_helpers::with_timeout(driver, async { futures::join!(map, respond) })
            .await;
    let res = res.unwrap();
    assert_eq!((res.address, res.data), (0x2_fee0_1000, 0x1234_5678));
    let unmap = device.unregister_interrupt(res.address, res.data);
    let respond = async {
        let (tx, bytes) = host.expect(protocol::MessageType::DELETE_INTERRUPT).await;
        assert_eq!(
            bytes,
            [
                0x15, 0, 0x49, 0x42, 3, 0, 0, 0, 0, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 0x00, 0x10,
                0xe0, 0xfe, 0x02, 0, 0, 0,
            ]
        );
        host.complete(tx, &[0; 8]).await;
    };
    vmbus_channel::test_helpers::with_timeout(driver, async { futures::join!(unmap, respond) })
        .await;
}

// Test: Map interrupts with boundary vectors, processor IDs, and affinity.
// Expected: Wire bytes match VPCI v2 and delete echoes remapped MSI resources.
#[async_test]
async fn interrupt_wire_bytes_preserve_bounds_and_remapped_resources(driver: DefaultDriver) {
    let (mut host, client, mut devices, added, _log) = connect(&driver, &[description(3, 1)]).await;
    let (device, eject) = host.init(devices.pop().unwrap(), [0; 6]).await;
    let mut full: Vec<u32> = (0..32).collect();
    full[31] = 65535;
    verify_interrupt_wire_roundtrip(&driver, &mut host, &device, false, 1, &[1, 65535]).await;
    verify_interrupt_wire_roundtrip(&driver, &mut host, &device, true, 32, &full).await;
    drop((device, eject, added));
    client.shutdown().await;
}

async fn complete_cancelled_and_live_rpcs(host: &mut Host, cancelled_tx: u64) {
    let mut requests = Vec::new();
    for _ in 0..2 {
        let (tx, bytes) = host.expect(protocol::MessageType::CREATE_INTERRUPT2).await;
        assert_ne!(tx, cancelled_tx);
        requests.push((tx, bytes[8]));
    }
    assert_ne!(requests[0].0, requests[1].0);
    let mut vectors: Vec<_> = requests.iter().map(|(_, v)| *v).collect();
    vectors.sort();
    assert_eq!(vectors, [33, 44]);
    for (tx, vector) in std::iter::once((cancelled_tx, 22)).chain(requests.into_iter().rev()) {
        let mut reply = vec![0; 24];
        reply[10..12].copy_from_slice(&1u16.to_le_bytes());
        reply[12..16].copy_from_slice(&u32::from(vector).to_le_bytes());
        reply[16..24].copy_from_slice(&(0x1_fee0_0000u64 + u64::from(vector)).to_le_bytes());
        host.complete(tx, &reply).await;
    }
}

fn single_cpu_params(vector: u32) -> VpciInterruptParameters<'static> {
    VpciInterruptParameters {
        vector,
        multicast: false,
        target_processors: &[1],
    }
}

// Test: Cancel an accepted interrupt RPC, then complete two live RPCs reversed.
// Expected: Cancelled reply cannot steal or poison either live caller's result.
#[async_test]
async fn cancelled_interrupt_reply_preserves_concurrent_transaction_ownership(
    driver: DefaultDriver,
) {
    let (mut host, client, mut devices, added, _log) = connect(&driver, &[description(0, 1)]).await;
    let (device, eject) = host.init(devices.pop().unwrap(), [0; 6]).await;
    let cancelled_p = single_cpu_params(22);
    let mut cancelled = Box::pin(device.register_interrupt(1, &cancelled_p));
    assert!(cancelled.as_mut().now_or_never().is_none());
    let (cancelled_tx, _) = host.expect(protocol::MessageType::CREATE_INTERRUPT2).await;
    drop(cancelled);
    let (p1, p2) = (single_cpu_params(33), single_cpu_params(44));
    let (r1, r2, ()) = vmbus_channel::test_helpers::with_timeout(&driver, async {
        futures::join!(
            device.register_interrupt(1, &p1),
            device.register_interrupt(1, &p2),
            complete_cancelled_and_live_rpcs(&mut host, cancelled_tx),
        )
    })
    .await;
    for (res, v) in [(r1.unwrap(), 33), (r2.unwrap(), 44)] {
        assert_eq!((res.data, res.address), (v, 0x1_fee0_0000 + u64::from(v)));
    }
    drop((device, eject, added));
    client.shutdown().await;
}

async fn assert_replacement_and_peer_isolation(
    driver: &DefaultDriver,
    host: &mut Host,
    replacement: crate::VpciDevice,
    mut replacement_eject: crate::VpciDeviceEject,
    peer: crate::VpciDevice,
    mut peer_eject: crate::VpciDeviceEject,
    peer_wire: protocol::DeviceDescription2,
    log: &Arc<Mutex<MemoryLog>>,
) {
    host.eject(0).await;
    assert!(
        vmbus_channel::test_helpers::with_timeout(driver, replacement_eject.next())
            .await
            .is_some()
    );
    assert!(host.queue.split().0.read().now_or_never().is_none());
    assert!(peer_eject.next().now_or_never().is_none());
    log.lock().writes.clear();
    peer.write_cfg(
        0x100,
        ByteEnabledDwordWrite::with_all_bytes_enabled(0x1234_5678),
    );
    assert_eq!(read_cfg(&peer, 0x100), 0x1234_5678);
    assert_eq!(
        log.lock().writes,
        [
            (BASE, 3u32.to_le_bytes().to_vec()),
            (BASE + 0x1100, 0x1234_5678u32.to_le_bytes().to_vec()),
        ]
    );
    drop(replacement);
    let (tx, bytes) = host.receive().await;
    assert!(tx.is_none());
    let (complete, pad) = protocol::DeviceEjectComplete::read_from_prefix(&bytes).unwrap();
    assert_eq!(complete.message_type, protocol::MessageType::EJECT_COMPLETE);
    assert_eq!(u32::from(complete.slot), 0);
    assert_eq!(complete.status, protocol::Status::SUCCESS);
    assert!(pad.iter().all(|&b| b == 0));
    host.relations(&[peer_wire]).await;
    assert!(
        vmbus_channel::test_helpers::with_timeout(driver, replacement_eject.next())
            .await
            .is_none()
    );
}

// Test: Replace an initialized slot while keeping its old handle and a peer.
// Expected: Dropping old generation keeps replacement owner and peer intact.
#[async_test]
async fn initialized_slot_replacement_preserves_new_owner_and_peer(driver: DefaultDriver) {
    let peer_wire = description(3, 9);
    let (mut host, client, mut devices, mut added, log) =
        connect(&driver, &[description(0, 1), peer_wire]).await;
    let (peer, peer_eject) = host.init(devices.pop().unwrap(), [0; 6]).await;
    let (old, mut old_eject) = host.init(devices.pop().unwrap(), [0; 6]).await;
    host.relations(&[description(0, 2), peer_wire]).await;
    let repl_desc = vmbus_channel::test_helpers::with_timeout(&driver, added.next())
        .await
        .unwrap();
    assert_eq!(repl_desc.serial_num(), 2);
    assert!(next_eject(&driver, &mut old_eject).await.is_none());
    let (replacement, replacement_eject) = host.init(repl_desc, [0; 6]).await;
    drop(old);
    assert_replacement_and_peer_isolation(
        &driver,
        &mut host,
        replacement,
        replacement_eject,
        peer,
        peer_eject,
        peer_wire,
        &log,
    )
    .await;
    drop((old_eject, added));
    client.shutdown().await;
}

async fn run_invalid_init_case(driver: &DefaultDriver, pio: bool) {
    let (mut host, client, mut devices, added, _log) = connect(driver, &[description(3, 1)]).await;
    let init = devices.pop().unwrap().init(
        Arc::new(TdispNoopResourceValidator::new()),
        IsolationType::None,
        Vtl::Vtl0,
        false,
    );
    let respond = async {
        let (tx, bytes) = host
            .expect(protocol::MessageType::CURRENT_RESOURCE_REQUIREMENTS)
            .await;
        assert_eq!(bytes, [5, 0, 0x49, 0x42, 3, 0, 0, 0]);
        let mut reply = vec![0; 32];
        if pio {
            reply[4..8].copy_from_slice(&0xffff_ff01u32.to_le_bytes());
        }
        host.complete(tx, &reply).await;
        let (tx, bytes) = host.expect(protocol::MessageType::ASSIGNED_RESOURCES).await;
        // Six 20-byte MMIO descriptors, zero fields, and 80-byte placeholder.
        let mut expected = vec![0; 216];
        expected[..8].copy_from_slice(&[0x10, 0, 0x49, 0x42, 3, 0, 0, 0]);
        assert_eq!(bytes, expected);
        let status = if pio {
            &[0; 8][..]
        } else {
            &[0xbb, 0, 0, 0xc0, 0, 0, 0, 0][..]
        };
        host.complete(tx, status).await;
    };
    let (res, ()) =
        vmbus_channel::test_helpers::with_timeout(driver, async { futures::join!(init, respond) })
            .await;
    let err = res.err().expect("invalid initialization succeeded");
    let expected = if pio {
        "BAR 0 is PIO, which is not supported by VPCI"
    } else {
        "failed to initialize device"
    };
    assert!(err.to_string().contains(expected), "{err:#}");
    drop(added);
    client.shutdown().await;
}

// Test: Reject assigned resources on host or offer an unsupported PIO BAR.
// Expected: Public init returns specific error instead of a usable device.
#[async_test]
async fn initialization_rejects_assignment_failure_and_pio_bars(driver: DefaultDriver) {
    run_invalid_init_case(&driver, false).await;
    run_invalid_init_case(&driver, true).await;
}
