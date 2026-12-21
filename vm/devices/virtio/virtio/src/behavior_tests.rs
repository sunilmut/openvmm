// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Queue payload scatter-gather, config space, snapshot, and rollover tests.

use super::*;
use crate::ConfigRevision;
use crate::VirtioDeviceControl;
use crate::test_helpers::make_available;
use crate::test_helpers::read_used_entry;
use crate::test_helpers::write_descriptor;
use test_with_tracing::test;
use vmcore::save_restore::AsyncSaveRestore;
use vmcore::save_restore::RestoreError;

fn payload_chain(driver: &DefaultDriver) -> (GuestMemory, VirtioQueue) {
    let (memory, queue) = new_bound_test_queue(driver, false, None);
    for (index, address, length, writable) in [
        (0, 0x8000, 4, false),
        (1, 0x8200, 3, true),
        (2, 0x8100, 5, false),
        (3, 0x8300, 4, true),
    ] {
        write_descriptor(
            &memory,
            BOUND_TEST_DESC_ADDR,
            index,
            address,
            length,
            DescriptorFlags::new()
                .with_write(writable)
                .with_next(index != 3),
            index + 1,
        );
    }
    memory.write_at(0x8000, b"ABCD").unwrap();
    memory.write_at(0x8100, b"efghi").unwrap();
    memory.write_at(0x8200, &[0xa5; 3]).unwrap();
    memory.write_at(0x8300, &[0xa5; 4]).unwrap();
    make_available(
        &memory,
        BOUND_TEST_AVAIL_ADDR,
        BOUND_TEST_QUEUE_SIZE,
        0,
        &mut 0,
    );
    (memory, queue)
}

fn read_writable_pair(memory: &GuestMemory) -> ([u8; 3], [u8; 4]) {
    let mut first = [0; 3];
    let mut second = [0; 4];
    memory.read_at(0x8200, &mut first).unwrap();
    memory.read_at(0x8300, &mut second).unwrap();
    (first, second)
}

fn assert_peek_offsets(peek: &crate::PeekedWork<'_>, memory: &GuestMemory) {
    for (offset, expected) in [
        (0, &b"ABC"[..]),
        (3, &b"Def"[..]),
        (4, &b"efg"[..]),
        (8, &b"i"[..]),
        (9, &b""[..]),
        (20, &b""[..]),
    ] {
        let mut out = [0xcc; 3];
        assert_eq!(
            peek.read_at_offset(offset, memory, &mut out).unwrap(),
            expected.len()
        );
        assert_eq!(&out[..expected.len()], expected);
        assert!(out[expected.len()..].iter().all(|b| *b == 0xcc));
    }
}

// Test: Peek an interleaved chain and read across readable buffer spans.
// Expected: Writable buffers are skipped, offsets hold, and drop keeps work.
#[async_test]
async fn peeked_payload_reads_respect_direction_offsets_and_capacity(driver: DefaultDriver) {
    let (memory, mut queue) = payload_chain(&driver);
    {
        let peek = queue.peek().await.unwrap();
        assert_eq!(peek.descriptor_index(), 0);
        assert_eq!(peek.readable_length(), 9);
        assert_eq!(peek.payload().len(), 4);
        let mut bytes = [0xcc; 12];
        assert_eq!(peek.read(&memory, &mut bytes).unwrap(), 9);
        assert_eq!(&bytes[..9], b"ABCDefghi");
        assert_eq!(&bytes[9..], &[0xcc; 3]);
        assert_peek_offsets(&peek, &memory);
    }
    let work = queue.try_peek().unwrap().unwrap().consume();
    queue.complete(work, 0);
    assert_eq!(
        read_used_entry(&memory, BOUND_TEST_USED_ADDR, BOUND_TEST_QUEUE_SIZE, 0),
        (0, 0)
    );
    assert!(queue.try_next().unwrap().is_none());
}

// Test: Scatter-gather read and write through a consumed descriptor chain.
// Expected: Lengths match directions; short destinations report NotAllWritten.
#[async_test]
async fn consumed_payload_scatter_gather_preserves_unwritten_bytes(driver: DefaultDriver) {
    let (memory, mut queue) = payload_chain(&driver);
    let work = queue.try_next().unwrap().unwrap();
    assert_eq!(work.get_payload_length(false), 9);
    assert_eq!(work.get_payload_length(true), 7);
    let mut bytes = [0; 9];
    assert_eq!(work.read(&memory, &mut bytes).unwrap(), 9);
    assert_eq!(&bytes, b"ABCDefghi");
    let mut suffix = [0; 7];
    assert_eq!(work.read_at_offset(2, &memory, &mut suffix).unwrap(), 7);
    assert_eq!(&suffix, b"CDefghi");
    work.write_at_offset(1, &memory, b"123456").unwrap();
    assert_eq!(read_writable_pair(&memory), ([0xa5, b'1', b'2'], *b"3456"));
    assert!(matches!(
        work.write_at_offset(6, &memory, b"XY"),
        Err(crate::VirtioWriteError::NotAllWritten(2))
    ));
    work.write(&memory, b"7654321").unwrap();
    assert_eq!(read_writable_pair(&memory), (*b"765", *b"4321"));
    queue.complete(work, 7);
    assert_eq!(
        read_used_entry(&memory, BOUND_TEST_USED_ADDR, BOUND_TEST_QUEUE_SIZE, 0),
        (0, 7)
    );
}

fn overwrite_inaccessible_descriptors(memory: &GuestMemory) {
    write_descriptor(
        memory,
        BOUND_TEST_DESC_ADDR,
        0,
        u64::MAX - 2,
        8,
        DescriptorFlags::new().with_next(true),
        1,
    );
    write_descriptor(
        memory,
        BOUND_TEST_DESC_ADDR,
        1,
        0x10000,
        4,
        DescriptorFlags::new().with_write(true),
        0,
    );
}

// Test: Access readable and writable payloads with out-of-range GPAs.
// Expected: Memory errors surface without corrupting low guest addresses.
#[async_test]
async fn inaccessible_payloads_surface_memory_errors(driver: DefaultDriver) {
    let (memory, mut queue) = payload_chain(&driver);
    overwrite_inaccessible_descriptors(&memory);
    let work = queue.try_next().unwrap().unwrap();
    let r1 = work.read(&memory, &mut [0; 1]).unwrap_err();
    let r2 = work.read_at_offset(4, &memory, &mut [0; 1]).unwrap_err();
    assert!(r1.to_string().contains("read error"));
    assert!(r2.to_string().contains("read error"));
    assert!(matches!(
        work.write(&memory, b"bad"),
        Err(crate::VirtioWriteError::Memory(_))
    ));
    let mut untouched = [1; 8];
    memory.read_at(0, &mut untouched).unwrap();
    assert_eq!(untouched, [0; 8]);
    queue.complete(work, 0);
}

#[derive(InspectMut)]
#[inspect(skip)]
struct Registers {
    bytes: Arc<Mutex<[u8; 16]>>,
    queue_size: u16,
}

impl VirtioDevice for Registers {
    fn traits(&self) -> DeviceTraits {
        DeviceTraits {
            device_id: VirtioDeviceType::CONSOLE,
            max_queues: 1,
            device_register_length: 16,
            ..Default::default()
        }
    }

    fn queue_size(&self, _: u16) -> u16 {
        self.queue_size
    }

    async fn read_config(&mut self, offset: u16, dst: &mut [u8]) -> ConfigRevision {
        let bytes = self.bytes.lock();
        let start = offset as usize;
        dst.copy_from_slice(&bytes[start..start + dst.len()]);
        ConfigRevision::FIXED
    }

    async fn write_registers_u32(&mut self, offset: u16, value: u32) {
        self.bytes.lock()[offset as usize..offset as usize + 4]
            .copy_from_slice(&value.to_le_bytes());
    }

    async fn start_queue(
        &mut self,
        _: u16,
        _: QueueResources,
        _: &VirtioDeviceFeatures,
        _: Option<QueueState>,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    async fn stop_queue(&mut self, _: u16) -> Option<QueueState> {
        None
    }
}

fn new_mmio_registers(driver: &DefaultDriver, queue_size: u16) -> io::Result<VirtioMmioDevice> {
    let bytes = Arc::new(Mutex::new(std::array::from_fn(|i| i as u8)));
    VirtioMmioDevice::new(
        Box::new(Registers { bytes, queue_size }),
        VirtioDeviceControl::new(),
        driver,
        GuestMemory::empty(),
        LineInterrupt::detached(),
        None,
        0x1000,
        0x1000,
    )
}

// Test: Read and write MMIO device config using unaligned 1-to-8 byte spans.
// Expected: Neighboring bytes stay intact and reads return exact spans.
#[async_test]
async fn deferred_mmio_device_config_preserves_partial_words(driver: DefaultDriver) {
    let mut device = new_mmio_registers(&driver, 256).unwrap();
    let mut expected = std::array::from_fn::<_, 16, _>(|i| i as u8);
    for (offset, length) in [(0, 4), (1, 1), (2, 2), (3, 8), (6, 3), (9, 7)] {
        let data = vec![0xa0 + offset as u8; length];
        let IoResult::Defer(write) = device.mmio_write(0x1100 + offset as u64, &data) else {
            panic!("expected deferred write")
        };
        write.write_future().await.unwrap();
        expected[offset..offset + length].copy_from_slice(&data);
        for start in [0, 8] {
            let mut actual = [0; 8];
            let IoResult::Defer(read) = device.mmio_read(0x1100 + start as u64, &mut actual) else {
                panic!("expected deferred read")
            };
            read.read_future(&mut actual).await.unwrap();
            assert_eq!(&actual, &expected[start..start + 8]);
        }
    }
    device.teardown().await;
}

// Test: Construct MMIO transports with invalid backend queue sizes.
// Expected: Zero, non-power-of-two, and oversized queues return InvalidInput.
#[async_test]
async fn invalid_backend_queue_sizes_are_rejected(driver: DefaultDriver) {
    for queue_size in [0, 3, 2048] {
        match new_mmio_registers(&driver, queue_size) {
            Ok(_) => panic!("invalid queue size {queue_size} accepted"),
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::InvalidInput),
        }
    }
}

async fn pci_class_for_device(driver: &DefaultDriver, device_id: VirtioDeviceType) -> u32 {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let control = VirtioDeviceControl::new();
    let endpoint = TestDevice::new(
        &source,
        control.clone(),
        DeviceTraits {
            device_id,
            max_queues: 1,
            ..Default::default()
        },
        None,
    );
    let msi = MsiConnection::new();
    let mut device = VirtioPciDevice::new(
        Box::new(endpoint),
        control,
        driver,
        GuestMemory::empty(),
        PciInterruptModel::Msix(&msi.target()),
        None,
        &mut ExternallyManagedMmioIntercepts,
        None,
    )
    .unwrap();
    let mut value = 0;
    device
        .pci_cfg_read(8, ByteEnabledDwordRead::with_all_bytes_enabled(&mut value))
        .unwrap();
    device.teardown().await;
    value >> 16
}

// Test: Inspect PCI class/subclass codes across virtio device categories.
// Expected: Each device reports its virtio category PCI class/subclass.
#[async_test]
async fn pci_device_classes_follow_virtio_device_identity(driver: DefaultDriver) {
    for (device_id, expected) in [
        (VirtioDeviceType::NET, 0x0200),
        (VirtioDeviceType::BLK, 0x0100),
        (VirtioDeviceType::CONSOLE, 0x0780),
        (VirtioDeviceType::RTC, 0x0803),
        (VirtioDeviceType::RNG, 0x0880),
        (VirtioDeviceType::P9, 0x0880),
        (VirtioDeviceType::VSOCK, 0x0880),
        (VirtioDeviceType::FS, 0x0880),
        (VirtioDeviceType::PMEM, 0x0880),
        (VirtioDeviceType(100), 0x0880),
    ] {
        assert_eq!(
            pci_class_for_device(&driver, device_id).await,
            expected,
            "{device_id:?}"
        );
    }
}

// Test: Restore PCI snapshots with bad feature banks, queue counts, or sizes.
// Expected: Restore rejects each malformed snapshot as InvalidSavedState.
#[async_test]
async fn pci_snapshots_validate_feature_and_queue_shapes(driver: DefaultDriver) {
    for case in 0..3 {
        let memory = VirtioTestMemoryAccess::new();
        let mut original = VirtioPciTestDevice::new(&driver, 1, &memory, None);
        original.pci_device.stop().await;
        let mut saved = original.pci_device.save().await.unwrap();
        match case {
            0 => saved.common.driver_feature_banks = vec![0; 3],
            1 => saved.queues.clear(),
            2 => saved.queues[0].common.size = 2048,
            _ => unreachable!(),
        }
        let mut restored = VirtioPciTestDevice::new(&driver, 1, &memory, None);
        let err = restored.pci_device.restore(saved).await.unwrap_err();
        assert!(
            matches!(err, RestoreError::InvalidSavedState(_)),
            "case {case}: unexpected error {err:?}"
        );
        original.pci_device.teardown().await;
        restored.pci_device.teardown().await;
    }
}

fn setup_wrapped_split_queue(driver: &DefaultDriver, initial: u16) -> (GuestMemory, VirtioQueue) {
    let (memory, queue) = new_bound_test_queue(
        driver,
        false,
        Some(QueueState {
            avail_index: initial,
            used_index: initial,
        }),
    );
    memory
        .write_at(
            BOUND_TEST_AVAIL_ADDR + AVAIL_OFFSET_IDX,
            &initial.to_le_bytes(),
        )
        .unwrap();
    memory
        .write_at(
            BOUND_TEST_USED_ADDR + USED_OFFSET_IDX,
            &initial.to_le_bytes(),
        )
        .unwrap();
    (memory, queue)
}

fn step_wrapped_desc(
    memory: &GuestMemory,
    queue: &mut VirtioQueue,
    avail: &mut u16,
    head: u16,
    slot: u16,
    next_used: u16,
) {
    assert!(queue.try_next().unwrap().is_none());
    make_available(
        memory,
        BOUND_TEST_AVAIL_ADDR,
        BOUND_TEST_QUEUE_SIZE,
        head,
        avail,
    );
    let work = queue.try_next().unwrap().expect("published descriptor");
    assert_eq!(work.descriptor_index(), head);
    work.write(memory, &[head as u8 + 1]).unwrap();
    queue.complete(work, 1);
    assert_eq!(
        crate::test_helpers::read_used_idx(memory, BOUND_TEST_USED_ADDR),
        next_used
    );
    assert_eq!(
        read_used_entry(memory, BOUND_TEST_USED_ADDR, BOUND_TEST_QUEUE_SIZE, slot),
        (u32::from(head), 1)
    );
    let mut bytes = [0xff; 2];
    memory
        .read_at(BOUND_TEST_DATA_ADDR + u64::from(head) * 0x100, &mut bytes)
        .unwrap();
    assert_eq!(bytes, [head as u8 + 1, 0]);
    assert!(queue.try_next().unwrap().is_none());
}

// Test: Resume a split queue right before 16-bit index rollover and wrap.
// Expected: Descriptors complete once with exact payloads and ring indices.
#[async_test]
async fn split_queue_completions_survive_u16_index_wrap(driver: DefaultDriver) {
    let initial = u16::MAX - 1;
    let (memory, mut queue) = setup_wrapped_split_queue(&driver, initial);
    let mut avail = initial;
    for (head, slot, next_used) in [
        (3, initial, u16::MAX),
        (1, u16::MAX, 0),
        (0, 0, 1),
        (2, 1, 2),
    ] {
        step_wrapped_desc(&memory, &mut queue, &mut avail, head, slot, next_used);
    }
}
