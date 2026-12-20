// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

const UNROUNDED_ALLOC_LEN: usize = 5000;
const ROUNDED_ALLOC_LEN: usize = 2 * PAGE_BYTES;
const DENIED_ALLOC_LEN: usize = 17;
const ATTACH_FIRST_MSG: &[u8; 15] = b"callback buffer";
const ATTACH_SECOND_MSG: &[u8; 15] = b"second response";
const SHARED_MSG: &[u8; 12] = b"shared bytes";
const RETAINED_HEAD: [u8; 4] = [0x81, 0, 0xff, 0x27];
const RETAINED_TAIL: [u8; 2] = [0x12, 0x34];
const RETAINED_OVERWRITE: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];
const RETAINED_PAYLOAD_VAL: u32 = 0x5566_7788;

struct Callbacks {
    calls: Arc<Mutex<Vec<usize>>>,
    fail: bool,
}

impl DeviceTestDmaClientCallbacks for Callbacks {
    fn allocate_dma_buffer(
        &self,
        allocator: &PagePoolAllocator,
        total_size: usize,
    ) -> anyhow::Result<user_driver::memory::MemoryBlock> {
        self.calls.lock().push(total_size);
        if self.fail {
            anyhow::bail!("callback allocation denied");
        }
        allocator.allocate_dma_buffer(total_size.next_multiple_of(PAGE_BYTES))
    }

    fn attach_pending_buffers(
        &self,
        allocator: &PagePoolAllocator,
    ) -> anyhow::Result<Vec<user_driver::memory::MemoryBlock>> {
        self.calls.lock().push(0);
        if self.fail {
            anyhow::bail!("callback attach denied");
        }
        let first = allocator.allocate_dma_buffer(PAGE_BYTES)?;
        first.write_at(0, ATTACH_FIRST_MSG);
        let second = allocator.allocate_dma_buffer(PAGE_BYTES)?;
        second.write_at(0, ATTACH_SECOND_MSG);
        Ok(vec![first, second])
    }
}

fn make_callback_client(
    memory: &DeviceTestMemory,
    calls: &Arc<Mutex<Vec<usize>>>,
    fail: bool,
) -> DeviceTestDmaClient<Callbacks> {
    DeviceTestDmaClient::new(
        memory.dma_client(),
        Callbacks {
            calls: calls.clone(),
            fail,
        },
    )
}

// Test: Forward unrounded allocation and pending-buffer attachment through
//       recording callbacks backed by PagePoolAllocator.
// Expected: Unrounded requests reach callbacks, returned blocks share guest
//       memory, and attached buffers keep exact order, bytes, and PFNs.
#[test]
fn dma_callbacks_forward_allocations_and_attached_buffers() {
    let memory = DeviceTestMemory::new(SHARED_TEST_PAGES, false, "callback-test");
    let calls = Arc::new(Mutex::new(Vec::new()));
    let client = make_callback_client(&memory, &calls, false);
    let buffer = client.allocate_dma_buffer(UNROUNDED_ALLOC_LEN).unwrap();
    assert_eq!(buffer.len(), ROUNDED_ALLOC_LEN);
    buffer.write_at(0, SHARED_MSG);
    let guest = memory.guest_memory();
    let pfn0_addr = buffer.pfns()[0] * PAGE_SIZE64;
    assert_eq!(
        guest.read_plain::<[u8; 12]>(pfn0_addr).unwrap(),
        *SHARED_MSG
    );
    let attached = client.attach_pending_buffers().unwrap();
    assert_eq!(attached.len(), 2);
    assert_ne!(attached[0].pfns(), attached[1].pfns());
    for (block, expected) in attached.iter().zip([*ATTACH_FIRST_MSG, *ATTACH_SECOND_MSG]) {
        let mut bytes = [0; 15];
        block.read_at(0, &mut bytes);
        assert_eq!(bytes, expected);
        let addr = block.pfns()[0] * PAGE_SIZE64;
        assert_eq!(guest.read_plain::<[u8; 15]>(addr).unwrap(), expected);
    }
    assert_eq!(*calls.lock(), [UNROUNDED_ALLOC_LEN, 0]);
}

// Test: Return errors from both allocate_dma_buffer and attach_pending_buffers
//       callback methods.
// Expected: Both errors propagate unchanged and record each callback request.
#[test]
fn dma_callbacks_propagate_allocation_and_attach_errors() {
    let memory = DeviceTestMemory::new(SHARED_TEST_PAGES, false, "callback-err");
    let calls = Arc::new(Mutex::new(Vec::new()));
    let client = make_callback_client(&memory, &calls, true);
    assert_eq!(
        client
            .allocate_dma_buffer(DENIED_ALLOC_LEN)
            .unwrap_err()
            .to_string(),
        "callback allocation denied"
    );
    assert_eq!(
        client.attach_pending_buffers().unwrap_err().to_string(),
        "callback attach denied"
    );
    assert_eq!(*calls.lock(), [DENIED_ALLOC_LEN, 0]);
}

// Test: Retain exported guest/payload views and a live DMA block after
//       dropping DeviceTestMemory, then drop handles sequentially.
// Expected: Live handles keep their backing, DMA and guest views stay shared,
//       and payload contents and IOVA survive after guest and DMA drops.
#[test]
fn exported_views_and_dma_block_retain_backing_after_fixture_drop() {
    let half = HALF_TEST_PAGES * PAGE_SIZE64;
    for allow_dma in [false, true] {
        let (guest, payload, buffer) = {
            let mem = DeviceTestMemory::new(SHARED_TEST_PAGES, allow_dma, "retained-backing");
            let buf = mem.dma_client().allocate_dma_buffer(PAGE_BYTES).unwrap();
            buf.write_at(0, &RETAINED_HEAD);
            (mem.guest_memory(), mem.payload_mem(), buf)
        };
        let addr = buffer.pfns()[0] * PAGE_SIZE64;
        assert_eq!(guest.read_plain::<[u8; 4]>(addr).unwrap(), RETAINED_HEAD);
        guest
            .write_plain(addr + PAGE_SIZE64 - 2, &RETAINED_TAIL)
            .unwrap();
        assert_eq!(read_block_array(&buffer, PAGE_BYTES - 2), RETAINED_TAIL);
        payload.write_plain(0, &RETAINED_PAYLOAD_VAL).unwrap();
        assert_eq!(guest.read_plain::<u32>(half).unwrap(), RETAINED_PAYLOAD_VAL);
        drop(guest);
        buffer.write_at(0, &RETAINED_OVERWRITE);
        assert_eq!(read_block_array(&buffer, 0), RETAINED_OVERWRITE);
        drop(buffer);
        assert_eq!(payload.read_plain::<u32>(0).unwrap(), RETAINED_PAYLOAD_VAL);
        assert_eq!(
            payload.iova(PAYLOAD_IOVA_OFFSET),
            allow_dma.then_some(half + PAYLOAD_IOVA_OFFSET)
        );
    }
}
