// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use pal_event::Event;
use test_with_tracing::test;
use virtio::queue::QueueParams;
use virtio::spec::queue::DescriptorFlags;
use virtio::test_helpers::*;
use vmcore::interrupt::Interrupt;

const DESC: u64 = 0;
const AVAIL: u64 = 0x1000;
const USED: u64 = 0x2000;
const REQUEST: u64 = 0x3000;
const RESPONSE: u64 = 0x4000;
const QUEUE_SIZE: u16 = 8;

// Test: Submit flush, unsupported and inaccessible-memory requests for both
//       policies, then stop/resume the real queue with its returned state.
// Expected: Exact four-byte statuses and backing data are preserved; restored
//       cursors continue completing subsequent requests exactly once.
#[async_test]
async fn real_queue_flush_errors_and_stop_resume_preserve_protocol_and_data(driver: DefaultDriver) {
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    for writable in [false, true] {
        let mut file = tempfile::tempfile_in(".").unwrap();
        file.set_len(0x20_0000).unwrap();
        file.write_all(&[0x91; 64]).unwrap();
        let mut device = Device::new(&driver_source, file.try_clone().unwrap(), writable).unwrap();
        assert!(device.stop_queue(0).await.is_none());
        let mem = GuestMemory::allocate(0x5000);
        init_avail_ring(&mem, AVAIL);
        init_used_ring(&mem, USED);
        let event = Event::new();
        let interrupt = Event::new();
        let resources = || QueueResources {
            params: QueueParams {
                size: QUEUE_SIZE,
                enable: true,
                desc_addr: DESC,
                avail_addr: AVAIL,
                used_addr: USED,
            },
            notify: Interrupt::from_event(interrupt.clone()),
            event: event.clone(),
            guest_memory: mem.clone(),
        };
        device
            .start_queue(0, resources(), &VirtioDeviceFeatures::new(), None)
            .await
            .unwrap();
        let mut avail_index = 0;
        let mut used_index = 0;
        for (request, bad_address, expected) in [
            (0, false, 0),
            (1, false, u32::MAX),
            (u32::MAX, false, u32::MAX),
            (0, true, u32::MAX),
            (0, false, 0),
        ] {
            mem.write_at(REQUEST, &request.to_le_bytes()).unwrap();
            mem.write_at(RESPONSE, &[0xcc; 8]).unwrap();
            write_descriptor(
                &mem,
                DESC,
                0,
                if bad_address { 0x5000 } else { REQUEST },
                4,
                DescriptorFlags::new().with_next(true),
                1,
            );
            write_descriptor(
                &mem,
                DESC,
                1,
                RESPONSE,
                8,
                DescriptorFlags::new().with_write(true),
                0,
            );
            make_available(&mem, AVAIL, QUEUE_SIZE, 0, &mut avail_index);
            event.signal();
            assert_eq!(
                wait_for_used(&driver, &interrupt, &mem, USED, QUEUE_SIZE, &mut used_index).await,
                (0, 4)
            );
            let mut response = [0; 8];
            mem.read_at(RESPONSE, &mut response).unwrap();
            assert_eq!(&response[..4], expected.to_le_bytes());
            assert_eq!(&response[4..], &[0xcc; 4]);
            if request == 1 {
                let state = device.stop_queue(0).await.unwrap();
                assert_eq!(state.avail_index, avail_index);
                assert_eq!(state.used_index, used_index);
                assert!(device.stop_queue(0).await.is_none());
                device
                    .start_queue(0, resources(), &VirtioDeviceFeatures::new(), Some(state))
                    .await
                    .unwrap();
            }
        }
        device.stop_queue(0).await.unwrap();
        assert!(read_used(&mem, USED, QUEUE_SIZE, &mut used_index).is_none());
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut bytes = [0; 64];
        file.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, [0x91; 64]);
    }
}

// Test: Batch mixed requests and reuse descriptor IDs through ring-slot wraps.
// Expected: Unique completions retain identity and status with untouched guards;
//       unsupported requests do not stop subsequent flushes.
#[async_test]
async fn batched_flush_statuses_keep_descriptor_identity_across_ring_wrap(driver: DefaultDriver) {
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let file = tempfile::tempfile_in(".").unwrap();
    file.set_len(0x20_0000).unwrap();
    let mut device = Device::new(&driver_source, file, true).unwrap();
    let mem = GuestMemory::allocate(0x5000);
    init_avail_ring(&mem, AVAIL);
    init_used_ring(&mem, USED);
    let event = Event::new();
    let interrupt = Event::new();
    device
        .start_queue(
            0,
            QueueResources {
                params: QueueParams {
                    size: QUEUE_SIZE,
                    enable: true,
                    desc_addr: DESC,
                    avail_addr: AVAIL,
                    used_addr: USED,
                },
                notify: Interrupt::from_event(interrupt.clone()),
                event: event.clone(),
                guest_memory: mem.clone(),
            },
            &VirtioDeviceFeatures::new(),
            None,
        )
        .await
        .unwrap();
    let mut avail_index = 0;
    let mut used_index = 0;
    for batch in 0..5 {
        let requests = if batch % 2 == 0 {
            [0u32, 1, 0, u32::MAX]
        } else {
            [1u32, 0, u32::MAX, 0]
        };
        for (index, request) in requests.iter().enumerate() {
            let offset = index as u64 * 16;
            let descriptor = index as u16 * 2;
            mem.write_at(REQUEST + offset, &request.to_le_bytes())
                .unwrap();
            mem.write_at(RESPONSE + offset, &[0xcc; 16]).unwrap();
            write_descriptor(
                &mem,
                DESC,
                descriptor,
                REQUEST + offset,
                4,
                DescriptorFlags::new().with_next(true),
                descriptor + 1,
            );
            write_descriptor(
                &mem,
                DESC,
                descriptor + 1,
                RESPONSE + offset,
                8,
                DescriptorFlags::new().with_write(true),
                0,
            );
            make_available(&mem, AVAIL, QUEUE_SIZE, descriptor, &mut avail_index);
        }

        event.signal();
        let mut completed = [false; 4];
        for _ in 0..4 {
            let (descriptor, len) =
                wait_for_used(&driver, &interrupt, &mem, USED, QUEUE_SIZE, &mut used_index).await;
            assert_eq!(len, 4);
            assert!(descriptor < QUEUE_SIZE && descriptor % 2 == 0);
            let index = descriptor as usize / 2;
            assert!(!std::mem::replace(&mut completed[index], true));
            let mut response = [0; 16];
            mem.read_at(RESPONSE + index as u64 * 16, &mut response)
                .unwrap();
            let expected = if requests[index] == 0 { 0u32 } else { u32::MAX };
            assert_eq!(&response[..4], expected.to_le_bytes());
            assert_eq!(&response[4..], &[0xcc; 12]);
        }
        assert_eq!(completed, [true; 4]);
        assert_eq!(used_index, avail_index);
        assert!(read_used(&mem, USED, QUEUE_SIZE, &mut used_index).is_none());
    }
    let state = device.stop_queue(0).await.unwrap();
    assert_eq!(state.avail_index, 20);
    assert_eq!(state.used_index, 20);
    assert!(read_used(&mem, USED, QUEUE_SIZE, &mut used_index).is_none());
}

// Test: Split request/status words across discontiguous descriptors, including
//       unsupported types with only a high byte set and a later valid flush.
// Expected: The entire little-endian type is decoded, every status byte reaches
//       its descriptor, input/response guards survive, and the queue continues.
#[async_test]
async fn fragmented_request_and_response_words_preserve_wire_bytes(driver: DefaultDriver) {
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let mut file = tempfile::tempfile_in(".").unwrap();
    let backing: Vec<u8> = (0..0x20_0000).map(|offset| (offset % 251) as u8).collect();
    file.write_all(&backing).unwrap();
    let mut device = Device::new(&driver_source, file.try_clone().unwrap(), true).unwrap();
    let mem = GuestMemory::allocate(0x5000);
    init_avail_ring(&mem, AVAIL);
    init_used_ring(&mem, USED);
    let event = Event::new();
    let interrupt = Event::new();
    device
        .start_queue(
            0,
            QueueResources {
                params: QueueParams {
                    size: QUEUE_SIZE,
                    enable: true,
                    desc_addr: DESC,
                    avail_addr: AVAIL,
                    used_addr: USED,
                },
                notify: Interrupt::from_event(interrupt.clone()),
                event: event.clone(),
                guest_memory: mem.clone(),
            },
            &VirtioDeviceFeatures::new(),
            None,
        )
        .await
        .unwrap();
    let mut avail_index = 0;
    let mut used_index = 0;
    for request in [0x100u32, 0x100_0000, 0] {
        let word = request.to_le_bytes();
        let mut input = [0x79; 32];
        input[1] = word[0];
        input[17..20].copy_from_slice(&word[1..]);
        mem.write_at(REQUEST, &input).unwrap();
        mem.write_at(RESPONSE, &[0xcc; 32]).unwrap();
        for (index, address, len, writable) in [
            (0, REQUEST + 1, 1, false),
            (1, REQUEST + 17, 3, false),
            (2, RESPONSE + 1, 1, true),
            (3, RESPONSE + 17, 3, true),
        ] {
            write_descriptor(
                &mem,
                DESC,
                index,
                address,
                len,
                DescriptorFlags::new()
                    .with_next(index != 3)
                    .with_write(writable),
                index + 1,
            );
        }
        make_available(&mem, AVAIL, QUEUE_SIZE, 0, &mut avail_index);
        event.signal();
        assert_eq!(
            wait_for_used(&driver, &interrupt, &mem, USED, QUEUE_SIZE, &mut used_index).await,
            (0, 4)
        );
        let status = if request == 0 { 0u32 } else { u32::MAX }.to_le_bytes();
        let mut expected = [0xcc; 32];
        expected[1] = status[0];
        expected[17..20].copy_from_slice(&status[1..]);
        let mut bytes = [0; 32];
        mem.read_at(RESPONSE, &mut bytes).unwrap();
        assert_eq!(bytes, expected);
        mem.read_at(REQUEST, &mut bytes).unwrap();
        assert_eq!(bytes, input);
        assert!(read_used(&mem, USED, QUEUE_SIZE, &mut used_index).is_none());
    }
    let state = device.stop_queue(0).await.unwrap();
    assert_eq!(state.avail_index, 3);
    assert_eq!(state.used_index, 3);
    file.seek(SeekFrom::Start(0)).unwrap();
    let mut bytes = vec![0; backing.len()];
    file.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, backing);
}

// Test: Reject invalid split-queue sizes and descriptor memory, then start,
//       stop and restore an empty valid queue on the same device.
// Expected: Setup errors retain their cause and leave no worker state;
//       retries succeed and idle cancellation preserves both zero cursors.
#[async_test]
async fn invalid_queue_setup_allows_retry_and_idle_stop_restore(driver: DefaultDriver) {
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let file = tempfile::tempfile_in(".").unwrap();
    file.set_len(0x20_0000).unwrap();
    let mut device = Device::new(&driver_source, file, false).unwrap();
    let mem = GuestMemory::allocate(0x5000);
    init_avail_ring(&mem, AVAIL);
    init_used_ring(&mem, USED);
    let event = Event::new();
    let interrupt = Event::new();
    let resources = |size, desc_addr| QueueResources {
        params: QueueParams {
            size,
            enable: true,
            desc_addr,
            avail_addr: AVAIL,
            used_addr: USED,
        },
        notify: Interrupt::from_event(interrupt.clone()),
        event: event.clone(),
        guest_memory: mem.clone(),
    };
    for (size, address) in [(0, DESC), (3, DESC), (QUEUE_SIZE, 0x5000)] {
        let error = device
            .start_queue(
                0,
                resources(size, address),
                &VirtioDeviceFeatures::new(),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "failed to create virtio queue");
        let cause = error.downcast_ref::<virtio::queue::QueueError>().unwrap();
        if size == QUEUE_SIZE {
            assert!(matches!(cause, virtio::queue::QueueError::Memory(_)));
        } else {
            assert!(matches!(
                cause,
                virtio::queue::QueueError::InvalidQueueSize(actual) if *actual == size
            ));
        }
        assert!(device.stop_queue(0).await.is_none());
    }
    let mut restored = None;
    for _ in 0..2 {
        device
            .start_queue(
                0,
                resources(QUEUE_SIZE, DESC),
                &VirtioDeviceFeatures::new(),
                restored,
            )
            .await
            .unwrap();
        let state = device.stop_queue(0).await.unwrap();
        assert_eq!(state.avail_index, 0);
        assert_eq!(state.used_index, 0);
        assert!(device.stop_queue(0).await.is_none());
        assert_eq!(read_used_idx(&mem, USED), 0);
        restored = Some(state);
    }
}
