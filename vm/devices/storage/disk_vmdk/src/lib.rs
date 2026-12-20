// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! VMDK disk format support.

#![deny(unsafe_code)]

mod errors;
mod flat;
#[cfg(target_os = "linux")]
mod io_uring;

pub use errors::OpenError;
pub use errors::ParseError;
pub use flat::FlatVmdkResolver;
pub use flat::ResolveFlatVmdkError;

use std::path::Path;
use vm_resource::Resource;
use vm_resource::kind::DiskHandleKind;

// Reject VMDK descriptor files larger than 1 MiB.
pub(crate) const MAX_DESCRIPTOR_SIZE: u64 = 1 << 20;

/// Opens and validates a VMDK descriptor and its extent files.
pub fn open_vmdk(path: &Path, read_only: bool) -> Result<Resource<DiskHandleKind>, OpenError> {
    Ok(Resource::new(flat::open_flat_vmdk(path, read_only)?))
}

#[cfg(test)]
mod contract_tests {
    use super::*;
    use disk_backend::Disk;
    use disk_backend::DiskError;
    use disk_backend::resolve::ResolveDiskParameters;
    use disk_backend::resolve::ResolvedDisk;
    use disk_backend_resources::FlatVmdkDiskHandle;
    use disk_backend_resources::FlatVmdkExtent;
    use disk_backend_resources::VmdkExtentAccess;
    use guestmem::GuestMemory;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use scsi_buffers::OwnedRequestBuffers;
    use std::path::PathBuf;
    use test_with_tracing::test;
    use vm_resource::AsyncResolveResource;
    use vm_resource::ResourceResolver;
    use vmcore::vm_task::SingleDriverBackend;
    use vmcore::vm_task::VmTaskDriverSource;

    const SECTOR_BYTES: usize = 512;
    const TOTAL_SECTORS: usize = 3;
    const DISK_BYTES: usize = SECTOR_BYTES * TOTAL_SECTORS;
    const SECTOR0_BYTE: u8 = 0x21;
    const SECTOR1_BYTE: u8 = 0x76;
    const TAIL_BYTES: [u8; 7] = [0x80, 0x00, 0xff, 0x45, 0x11, 0x73, 0x22];
    const REPLACEMENT_BYTE: u8 = 0xee;
    const SCRATCH_FILL_BYTE: u8 = 0xcc;
    const TRANSPORTED_DESCRIPTOR: &str = concat!(
        "# Disk DescriptorFile\nversion=1\ncreateType=\"twoGbMaxExtentFlat\"\n",
        "RW 1 FLAT \"source.bin\" 1\n",
        "RDONLY 1 FLAT \"source.bin\" 2\n",
        "RW 1 FLAT \"source.bin\" 0\n",
    );

    fn write_source_and_descriptor(
        dir: &Path,
        source_name: &str,
        source_bytes: &[u8],
        descriptor_name: &str,
        descriptor: &str,
    ) -> (PathBuf, PathBuf) {
        let source_path = dir.join(source_name);
        let descriptor_path = dir.join(descriptor_name);
        std::fs::write(&source_path, source_bytes).unwrap();
        std::fs::write(&descriptor_path, descriptor).unwrap();
        (source_path, descriptor_path)
    }

    fn roundtrip_disk_resource(handle: Resource<DiskHandleKind>) -> Resource<DiskHandleKind> {
        let (bytes, resources) = mesh::Message::new(handle).serialize();
        mesh::Message::serialized(&bytes, resources)
            .parse()
            .unwrap()
    }

    async fn resolve_vmdk_resource(
        driver: DefaultDriver,
        resource: Resource<DiskHandleKind>,
        read_only: bool,
    ) -> ResolvedDisk {
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
        let mut resolver = ResourceResolver::new();
        resolver.add_async_resolver(FlatVmdkResolver);
        resolver
            .resolve(
                resource,
                ResolveDiskParameters {
                    read_only,
                    driver_source: &driver_source,
                },
            )
            .await
            .unwrap()
    }

    async fn read_disk_bytes(
        disk: &Disk,
        start_sector: u64,
        byte_len: usize,
        scratch_fill: u8,
    ) -> (GuestMemory, OwnedRequestBuffers, Vec<u8>) {
        let memory = GuestMemory::allocate(byte_len);
        memory.fill_at(0, scratch_fill, byte_len).unwrap();
        let buffers = OwnedRequestBuffers::linear(0, byte_len, true);
        disk.read_vectored(&buffers.buffer(&memory), start_sector)
            .await
            .unwrap();
        let mut actual = vec![0; byte_len];
        memory.read_at(0, &mut actual).unwrap();
        (memory, buffers, actual)
    }

    fn invalid_source_handle(file_index: u32, sector_count: u64) -> FlatVmdkDiskHandle {
        FlatVmdkDiskHandle {
            files: Vec::new(),
            extents: vec![FlatVmdkExtent {
                file_index,
                access: VmdkExtentAccess::ReadOnly,
                sector_count,
                source_start_sector: 0,
            }],
        }
    }

    // Test: Transport an opened descriptor resource before resolving the disk.
    // Expected: Open source ownership outlives path replacement; repeated-file
    //           extents keep descriptor order, offsets, and final padding.
    #[async_test]
    async fn transported_descriptor_retains_opened_source_identity(driver: DefaultDriver) {
        let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let source = [
            [SECTOR0_BYTE; SECTOR_BYTES].as_slice(),
            &[SECTOR1_BYTE; SECTOR_BYTES],
            &TAIL_BYTES,
        ]
        .concat();
        let (src, desc) = write_source_and_descriptor(
            dir.path(),
            "source.bin",
            &source,
            "disk.vmdk",
            TRANSPORTED_DESCRIPTOR,
        );
        let transferred = roundtrip_disk_resource(open_vmdk(&desc, true).unwrap());
        std::fs::rename(&src, dir.path().join("original.bin")).unwrap();
        std::fs::write(&src, [REPLACEMENT_BYTE; DISK_BYTES]).unwrap();
        std::fs::remove_file(desc).unwrap();

        let disk = resolve_vmdk_resource(driver, transferred, true).await;
        let (mem, bufs, actual) = read_disk_bytes(&disk.0, 0, DISK_BYTES, SCRATCH_FILL_BYTE).await;
        let mut expected = [vec![SECTOR1_BYTE; SECTOR_BYTES], TAIL_BYTES.to_vec()].concat();
        expected.resize(SECTOR_BYTES * 2, 0);
        expected.extend_from_slice(&[SECTOR0_BYTE; SECTOR_BYTES]);
        assert_eq!(actual, expected);
        let write_err = disk.0.write_vectored(&bufs.buffer(&mem), 0, false).await;
        assert!(matches!(write_err, Err(DiskError::ReadOnly)));
        assert_eq!(std::fs::read(src).unwrap(), [REPLACEMENT_BYTE; DISK_BYTES]);
    }

    // Test: Resolve transported extent records with a missing source entry.
    // Expected: Writable mode and invalid source references return typed
    //           resolver errors before a disk can expose guest I/O.
    #[async_test]
    async fn resolver_revalidates_transported_source_indices(driver: DefaultDriver) {
        let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
        for read_only in [false, true] {
            let result = FlatVmdkResolver
                .resolve(
                    &ResourceResolver::new(),
                    invalid_source_handle(0, 1),
                    ResolveDiskParameters {
                        read_only,
                        driver_source: &source,
                    },
                )
                .await;
            if read_only {
                assert!(matches!(
                    result,
                    Err(ResolveFlatVmdkError::Open(OpenError::InvalidExtentMap(_)))
                ));
            } else {
                assert!(matches!(
                    result,
                    Err(ResolveFlatVmdkError::ReadWriteUnsupported)
                ));
            }
        }
    }
}
