// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Device configuration ABI and queue-pair lifecycle tests.

use super::*;
use test_with_tracing::test;

fn queue_resources(harness: &TestHarness, rx: bool) -> QueueResources {
    QueueResources {
        params: QueueParams {
            size: QUEUE_SIZE,
            enable: true,
            desc_addr: if rx { RX_DESC_ADDR } else { TX_DESC_ADDR },
            avail_addr: if rx { RX_AVAIL_ADDR } else { TX_AVAIL_ADDR },
            used_addr: if rx { RX_USED_ADDR } else { TX_USED_ADDR },
        },
        notify: Interrupt::from_event(if rx {
            harness.rx_interrupt_event.clone()
        } else {
            harness.tx_interrupt_event.clone()
        }),
        event: if rx {
            harness.rx_event.clone()
        } else {
            harness.tx_event.clone()
        },
        guest_memory: harness.mem.clone(),
    }
}

async fn read_config_u32(device: &mut Device, offset: u16) -> u32 {
    let mut buf = [0u8; 4];
    let rev = device.read_config(offset, &mut buf).await;
    assert_eq!(rev, device.config_revision());
    u32::from_le_bytes(buf)
}

async fn receive_and_verify(harness: &mut TestHarness, backend: &mut MockQueueHandle, fill: u8) {
    let total = (header_size() + 64) as u32;
    let address = harness.post_rx_buffer_and_signal(0, total);
    backend.wait_for_rx_pending().await;
    backend.inject_rx_packet(&[fill; 64]);
    assert_eq!(harness.wait_for_rx_used().await, (0, total));
    let mut bytes = [0; 64];
    harness
        .mem
        .read_at(address + header_size() as u64, &mut bytes)
        .unwrap();
    assert_eq!(bytes, [fill; 64]);
}

// Test: Read configuration for a distinct MAC and speed, attempt writes to each
//       word and probe out-of-range offsets.
// Expected: Exact little-endian ABI, one queue pair, 1500-byte MTU, link up and
//       unknown duplex; writes are ignored and out-of-range reads return zero.
#[async_test]
async fn configuration_register_abi_is_exact_and_read_only(driver: DefaultDriver) {
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let mut device = Device::builder(Default::default())
        .build(
            &driver_source,
            Box::new(MockEndpointWithTxOffloads {
                offloads: TxOffloadSupport::default(),
                link_speed: 12_345 * BITS_PER_MEGABIT,
            }),
            MacAddress::new([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]),
        )
        .unwrap();
    let expected = [0x7856_3412, 0x0001_bc9a, (1500 << 16) | 1, 12_345, 0xff, 0];
    for (index, word) in expected.into_iter().enumerate() {
        let offset = index as u16 * 4;
        assert_eq!(read_config_u32(&mut device, offset).await, word);
        device.write_registers_u32(offset, !word).await;
        assert_eq!(read_config_u32(&mut device, offset).await, word);
    }
    for offset in [24, 28, u16::MAX] {
        assert_eq!(read_config_u32(&mut device, offset).await, 0);
        device.write_registers_u32(offset, u32::MAX).await;
        assert_eq!(read_config_u32(&mut device, offset).await, 0);
    }
}

async fn start_single_queue(
    harness: &mut TestHarness,
    idx: u16,
    features: &VirtioDeviceFeatures,
) -> anyhow::Result<()> {
    let res = queue_resources(harness, idx == 0);
    harness.device.start_queue(idx, res, features, None).await
}

// Test: Start TX first, reject duplicate half-open/active queues, stop the
//       unopened RX half, then receive a packet before restarting the pair.
// Expected: Specific errors preserve the accepted TX half, RX completes, and
//       stopping/restarting creates another functional backend queue.
#[async_test]
async fn tx_first_queue_pair_survives_duplicate_and_unopened_stop(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let features = VirtioDeviceFeatures::new();
    start_single_queue(&mut harness, 1, &features)
        .await
        .unwrap();
    let err = start_single_queue(&mut harness, 1, &features)
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "duplicate TX queue for pair 0");
    assert!(harness.device.stop_queue(0).await.is_none());
    start_single_queue(&mut harness, 0, &features)
        .await
        .unwrap();
    let mut backend = harness.wait_for_recreated_queue().await;
    let err = start_single_queue(&mut harness, 1, &features)
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "queue pair 0 already active");
    receive_and_verify(&mut harness, &mut backend, 0x91).await;
    assert!(harness.device.stop_queue(1).await.is_none());
    harness.reset_rings();
    let mut restarted = harness.enable_and_get_handle().await;
    receive_and_verify(&mut harness, &mut restarted, 0x27).await;
    harness.disable().await;
}
