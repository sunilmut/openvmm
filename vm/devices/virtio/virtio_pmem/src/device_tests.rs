// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for virtio-pmem backing file validation, mappings, and queues.

use super::*;
use pal_async::DefaultDriver;
use pal_async::async_test;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use test_with_tracing::test;
use vmcore::vm_task::SingleDriverBackend;

mod mapping_tests;
mod queue_tests;

const PMEM_ALIGN: u64 = 0x20_0000;

fn new_backing_file(len: u64, fill: Option<u8>) -> fs::File {
    let mut file = tempfile::tempfile().unwrap();
    file.set_len(len).unwrap();
    if let Some(byte) = fill {
        file.write_all(&[byte; 64]).unwrap();
    }
    file
}

fn read_prefix(file: &mut fs::File, offset: u64) -> [u8; 64] {
    let mut buf = [0; 64];
    file.seek(SeekFrom::Start(offset)).unwrap();
    file.read_exact(&mut buf).unwrap();
    buf
}

// Test: Reject empty and unaligned persistent memory backing files.
// Expected: Device::new returns the exact size-validation error messages.
#[async_test]
async fn backing_file_validation_rejects_empty_and_unaligned_files(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let cases = [
        (0, "persistent memory file must not be empty"),
        (
            4095,
            "persistent memory file size must be a multiple of 4 KiB",
        ),
    ];
    for (len, expected) in cases {
        let file = new_backing_file(len, None);
        let error = Device::new(&source, file, true).err().unwrap();
        assert_eq!(error.to_string(), expected);
    }
}

// Test: Construct devices from short read-only, short writable, and aligned
// writable backing files, and verify device traits and unmapped config reads.
// Expected: Writable short files zero-pad to 2 MiB; read-only files preserve
// data and length; traits and zeroed config reads match the pmem contract.
#[async_test]
async fn backing_file_alignment_and_traits_preserve_data(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    for (len, writable, expected_len) in [
        (4096, false, 4096),
        (4096, true, PMEM_ALIGN),
        (PMEM_ALIGN, true, PMEM_ALIGN),
    ] {
        let mut backing = new_backing_file(len, Some(0x91));
        let mut device = Device::new(&source, backing.try_clone().unwrap(), writable).unwrap();
        let traits = device.traits();
        assert_eq!(traits.device_id, virtio::spec::VirtioDeviceType::PMEM);
        assert_eq!((traits.max_queues, traits.shared_memory.id), (1, 0));
        assert_eq!(traits.shared_memory.size, PMEM_ALIGN);
        assert_eq!(traits.device_register_length, 16);
        assert!(device.supports_save_restore());
        assert_eq!(backing.metadata().unwrap().len(), expected_len);
        assert_eq!(read_prefix(&mut backing, 0), [0x91; 64]);
        if expected_len > len {
            assert_eq!(read_prefix(&mut backing, len), [0; 64]);
        }
        let mut buf = [0xff; 4];
        device.write_registers_u32(0, u32::MAX).await;
        device.read_config(0, &mut buf).await;
        assert_eq!(buf, [0; 4]);
    }
}
