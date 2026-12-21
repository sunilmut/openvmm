// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for virtio-pmem flush queue processing, batching, and recovery.

use super::*;
use pal_event::Event;
use test_with_tracing::test;
use virtio::queue::QueueParams;
use virtio::queue::QueueState;
use virtio::spec::queue::DescriptorFlags;
use virtio::test_helpers::*;
use vmcore::interrupt::Interrupt;

const DESC: u64 = 0;
const AVAIL: u64 = 0x1000;
const USED: u64 = 0x2000;
const REQUEST: u64 = 0x3000;
const RESPONSE: u64 = 0x4000;
const QUEUE_SIZE: u16 = 8;

struct QueueHarness {
    driver: DefaultDriver,
    device: Device,
    file: fs::File,
    mem: GuestMemory,
    event: Event,
    interrupt: Event,
    avail_index: u16,
    used_index: u16,
}

impl QueueHarness {
    fn new(driver: DefaultDriver, writable: bool, file: fs::File) -> Self {
        let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
        let device = Device::new(&source, file.try_clone().unwrap(), writable).unwrap();
        let mem = GuestMemory::allocate(0x5000);
        init_avail_ring(&mem, AVAIL);
        init_used_ring(&mem, USED);
        Self {
            driver,
            device,
            file,
            mem,
            event: Event::new(),
            interrupt: Event::new(),
            avail_index: 0,
            used_index: 0,
        }
    }

    fn resources(&self, size: u16, desc_addr: u64) -> QueueResources {
        QueueResources {
            params: QueueParams {
                size,
                enable: true,
                desc_addr,
                avail_addr: AVAIL,
                used_addr: USED,
            },
            notify: Interrupt::from_event(self.interrupt.clone()),
            event: self.event.clone(),
            guest_memory: self.mem.clone(),
        }
    }

    async fn start(&mut self, state: Option<QueueState>) {
        let res = self.resources(QUEUE_SIZE, DESC);
        self.device
            .start_queue(0, res, &VirtioDeviceFeatures::new(), state)
            .await
            .unwrap();
    }

    fn submit_pair(&mut self, desc: u16, req_addr: u64, resp_addr: u64) {
        let next = DescriptorFlags::new().with_next(true);
        let write = DescriptorFlags::new().with_write(true);
        write_descriptor(&self.mem, DESC, desc, req_addr, 4, next, desc + 1);
        write_descriptor(&self.mem, DESC, desc + 1, resp_addr, 8, write, 0);
        make_available(&self.mem, AVAIL, QUEUE_SIZE, desc, &mut self.avail_index);
    }

    async fn next_used(&mut self) -> (u16, u32) {
        wait_for_used(
            &self.driver,
            &self.interrupt,
            &self.mem,
            USED,
            QUEUE_SIZE,
            &mut self.used_index,
        )
        .await
    }

    fn has_more_used(&mut self) -> bool {
        read_used(&self.mem, USED, QUEUE_SIZE, &mut self.used_index).is_some()
    }
}

async fn run_request(h: &mut QueueHarness, request: u32, bad_addr: bool, expected: u32) {
    h.mem.write_at(REQUEST, &request.to_le_bytes()).unwrap();
    h.mem.write_at(RESPONSE, &[0xcc; 8]).unwrap();
    let req_addr = if bad_addr { 0x5000 } else { REQUEST };
    h.submit_pair(0, req_addr, RESPONSE);
    h.event.signal();
    assert_eq!(h.next_used().await, (0, 4));
    let mut response = [0; 8];
    h.mem.read_at(RESPONSE, &mut response).unwrap();
    assert_eq!(&response[..4], expected.to_le_bytes());
    assert_eq!(&response[4..], &[0xcc; 4]);
}

async fn run_batch_round(h: &mut QueueHarness, requests: [u32; 4]) {
    for (index, request) in requests.iter().enumerate() {
        let offset = index as u64 * 16;
        let desc = index as u16 * 2;
        h.mem
            .write_at(REQUEST + offset, &request.to_le_bytes())
            .unwrap();
        h.mem.write_at(RESPONSE + offset, &[0xcc; 16]).unwrap();
        h.submit_pair(desc, REQUEST + offset, RESPONSE + offset);
    }
    h.event.signal();
    let mut completed = [false; 4];
    for _ in 0..4 {
        let (desc, len) = h.next_used().await;
        assert_eq!(len, 4);
        assert!(desc < QUEUE_SIZE && desc % 2 == 0);
        let index = desc as usize / 2;
        assert!(!std::mem::replace(&mut completed[index], true));
        let mut response = [0; 16];
        h.mem
            .read_at(RESPONSE + index as u64 * 16, &mut response)
            .unwrap();
        let expected = if requests[index] == 0 { 0u32 } else { u32::MAX };
        assert_eq!(&response[..4], expected.to_le_bytes());
        assert_eq!(&response[4..], &[0xcc; 12]);
    }
    assert_eq!(completed, [true; 4]);
    assert_eq!(h.used_index, h.avail_index);
    assert!(!h.has_more_used());
}

async fn run_fragmented_request(h: &mut QueueHarness, request: u32) {
    let word = request.to_le_bytes();
    let mut input = [0x79; 32];
    input[1] = word[0];
    input[17..20].copy_from_slice(&word[1..]);
    h.mem.write_at(REQUEST, &input).unwrap();
    h.mem.write_at(RESPONSE, &[0xcc; 32]).unwrap();
    let descs = [
        (0, REQUEST + 1, 1, false),
        (1, REQUEST + 17, 3, false),
        (2, RESPONSE + 1, 1, true),
        (3, RESPONSE + 17, 3, true),
    ];
    for (idx, addr, len, writable) in descs {
        let flags = DescriptorFlags::new()
            .with_next(idx != 3)
            .with_write(writable);
        write_descriptor(&h.mem, DESC, idx, addr, len, flags, idx + 1);
    }
    make_available(&h.mem, AVAIL, QUEUE_SIZE, 0, &mut h.avail_index);
    h.event.signal();
    assert_eq!(h.next_used().await, (0, 4));
    let status = if request == 0 { 0u32 } else { u32::MAX }.to_le_bytes();
    let mut expected = [0xcc; 32];
    expected[1] = status[0];
    expected[17..20].copy_from_slice(&status[1..]);
    let mut bytes = [0; 32];
    h.mem.read_at(RESPONSE, &mut bytes).unwrap();
    assert_eq!(bytes, expected);
    h.mem.read_at(REQUEST, &mut bytes).unwrap();
    assert_eq!(bytes, input);
    assert!(!h.has_more_used());
}

// Test: Submit flush, unsupported, and bad-address requests for both policies,
// then stop and resume the queue with its returned cursors.
// Expected: Four-byte statuses and backing data survive stop/resume cleanly.
#[async_test]
async fn real_queue_flush_errors_and_stop_resume_preserve_protocol(driver: DefaultDriver) {
    for writable in [false, true] {
        let file = new_backing_file(PMEM_ALIGN, Some(0x91));
        let mut h = QueueHarness::new(driver.clone(), writable, file);
        assert!(h.device.stop_queue(0).await.is_none());
        h.start(None).await;
        for (req, bad, expected) in [
            (0, false, 0),
            (1, false, u32::MAX),
            (u32::MAX, false, u32::MAX),
            (0, true, u32::MAX),
            (0, false, 0),
        ] {
            run_request(&mut h, req, bad, expected).await;
            if req == 1 {
                let state = h.device.stop_queue(0).await.unwrap();
                assert_eq!(
                    (state.avail_index, state.used_index),
                    (h.avail_index, h.used_index)
                );
                assert!(h.device.stop_queue(0).await.is_none());
                h.start(Some(state)).await;
            }
        }
        h.device.stop_queue(0).await.unwrap();
        assert!(!h.has_more_used());
        assert_eq!(read_prefix(&mut h.file, 0), [0x91; 64]);
    }
}

// Test: Batch mixed flush/unsupported requests across multiple ring wraps.
// Expected: Completions retain descriptor identity, statuses, and guards.
#[async_test]
async fn batched_flush_statuses_keep_descriptor_identity_across_wrap(driver: DefaultDriver) {
    let file = new_backing_file(PMEM_ALIGN, None);
    let mut h = QueueHarness::new(driver, true, file);
    h.start(None).await;
    for batch in 0..5 {
        let requests = if batch % 2 == 0 {
            [0u32, 1, 0, u32::MAX]
        } else {
            [1u32, 0, u32::MAX, 0]
        };
        run_batch_round(&mut h, requests).await;
    }
    let state = h.device.stop_queue(0).await.unwrap();
    assert_eq!((state.avail_index, state.used_index), (20, 20));
    assert!(!h.has_more_used());
}

// Test: Split request/status words across discontiguous descriptors.
// Expected: High-byte unsupported types fail, valid flush succeeds, guards
// stay intact, and backing bytes remain unchanged.
#[async_test]
async fn fragmented_request_and_response_words_preserve_wire_bytes(driver: DefaultDriver) {
    let backing: Vec<u8> = (0..PMEM_ALIGN as usize).map(|o| (o % 251) as u8).collect();
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(&backing).unwrap();
    let mut h = QueueHarness::new(driver, true, file);
    h.start(None).await;
    for request in [0x100u32, 0x100_0000, 0] {
        run_fragmented_request(&mut h, request).await;
    }
    let state = h.device.stop_queue(0).await.unwrap();
    assert_eq!((state.avail_index, state.used_index), (3, 3));
    h.file.seek(SeekFrom::Start(0)).unwrap();
    let mut bytes = vec![0; backing.len()];
    h.file.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, backing);
}

async fn assert_start_queue_fails(h: &mut QueueHarness, size: u16, addr: u64) {
    let res = h.resources(size, addr);
    let features = VirtioDeviceFeatures::new();
    let err = h
        .device
        .start_queue(0, res, &features, None)
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "failed to create virtio queue");
    let cause = err.downcast_ref::<virtio::queue::QueueError>().unwrap();
    if size == QUEUE_SIZE {
        assert!(matches!(cause, virtio::queue::QueueError::Memory(_)));
    } else {
        assert!(matches!(
            cause,
            virtio::queue::QueueError::InvalidQueueSize(s) if *s == size
        ));
    }
    assert!(h.device.stop_queue(0).await.is_none());
}

// Test: Reject invalid queue sizes and OOB descriptor tables, then start,
// stop, and restore an idle valid queue on the same device.
// Expected: Setup errors return typed QueueError causes and retries succeed.
#[async_test]
async fn invalid_queue_setup_allows_retry_and_idle_stop_restore(driver: DefaultDriver) {
    let file = new_backing_file(PMEM_ALIGN, None);
    let mut h = QueueHarness::new(driver, false, file);
    for (size, addr) in [(0, DESC), (3, DESC), (QUEUE_SIZE, 0x5000)] {
        assert_start_queue_fails(&mut h, size, addr).await;
    }
    let mut restored = None;
    for _ in 0..2 {
        h.start(restored).await;
        let state = h.device.stop_queue(0).await.unwrap();
        assert_eq!((state.avail_index, state.used_index), (0, 0));
        assert!(h.device.stop_queue(0).await.is_none());
        assert_eq!(read_used_idx(&h.mem, USED), 0);
        restored = Some(state);
    }
}
