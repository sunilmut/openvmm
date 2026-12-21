// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Additional test helpers for tracked UNMAP/sync-cache operations and guarded
//! SCSI response verification.

use crate::scsi;
use disk_backend::DiskError;
use disk_backend::DiskIo;
use disk_backend::UnmapBehavior;
use guestmem::GuestMemory;
use guestmem::MemoryRead;
use guestmem::MemoryWrite;
use hvdef::HV_PAGE_SIZE;
use inspect::Inspect;
use parking_lot::Mutex;
use scsi::ScsiStatus;
use scsi_buffers::OwnedRequestBuffers;
use scsi_buffers::RequestBuffers;
use scsi_core::AsyncScsiDisk;
use scsi_core::Request;
use std::sync::Arc;

#[derive(Debug)]
pub struct TrackedDiskState {
    pub storage: Vec<u8>,
    pub is_fua_set: bool,
    pub sector_count: u64,
    pub unmap_calls: Vec<(u64, u64, bool)>,
    pub sync_cache_calls: usize,
}

#[derive(Debug)]
pub struct TrackedDisk {
    pub sector_size: u32,
    pub physical_sector_size: u32,
    pub read_only: bool,
    pub unmap_behavior: UnmapBehavior,
    pub fail_unmap: bool,
    pub fail_sync: bool,
    pub state: Arc<Mutex<TrackedDiskState>>,
}

impl Inspect for TrackedDisk {
    fn inspect(&self, req: inspect::Request<'_>) {
        req.respond();
    }
}

impl TrackedDisk {
    pub fn new(
        logical_sector_size: u32,
        physical_sector_size: u32,
        sector_count: u64,
        read_only: bool,
        storage: bool,
    ) -> (Self, Arc<Mutex<TrackedDiskState>>) {
        let mut buffer = Vec::new();
        if storage {
            buffer.resize(sector_count as usize * logical_sector_size as usize, 0);
        }
        let state = Arc::new(Mutex::new(TrackedDiskState {
            storage: buffer,
            is_fua_set: false,
            sector_count,
            unmap_calls: Vec::new(),
            sync_cache_calls: 0,
        }));
        (
            Self {
                sector_size: logical_sector_size,
                physical_sector_size,
                read_only,
                unmap_behavior: UnmapBehavior::Ignored,
                fail_unmap: false,
                fail_sync: false,
                state: state.clone(),
            },
            state,
        )
    }
}

impl DiskIo for TrackedDisk {
    fn disk_type(&self) -> &str {
        "tracked-test"
    }

    fn sector_count(&self) -> u64 {
        self.state.lock().sector_count
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn disk_id(&self) -> Option<[u8; 16]> {
        None
    }

    fn physical_sector_size(&self) -> u32 {
        self.physical_sector_size
    }

    fn is_fua_respected(&self) -> bool {
        false
    }

    async fn read_vectored(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
    ) -> Result<(), DiskError> {
        let offset = sector as usize * self.sector_size() as usize;
        let end_point = offset + buffers.len();
        let mut state = self.state.lock();
        if state.storage.len() < end_point {
            return Err(DiskError::IllegalBlock);
        }
        buffers.writer().write(&state.storage[offset..end_point])?;
        state.is_fua_set = false;
        Ok(())
    }

    async fn write_vectored(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
        fua: bool,
    ) -> Result<(), DiskError> {
        let offset = sector as usize * self.sector_size() as usize;
        let end_point = offset + buffers.len();
        let mut state = self.state.lock();
        if state.storage.len() < end_point {
            return Err(DiskError::IllegalBlock);
        }
        buffers
            .reader()
            .read(&mut state.storage[offset..end_point])?;
        state.is_fua_set = fua;
        Ok(())
    }

    async fn sync_cache(&self) -> Result<(), DiskError> {
        self.state.lock().sync_cache_calls += 1;
        if self.fail_sync {
            Err(DiskError::IllegalBlock)
        } else {
            Ok(())
        }
    }

    async fn unmap(
        &self,
        sector: u64,
        count: u64,
        block_level_only: bool,
    ) -> Result<(), DiskError> {
        self.state
            .lock()
            .unmap_calls
            .push((sector, count, block_level_only));
        if self.fail_unmap {
            Err(DiskError::IllegalBlock)
        } else {
            Ok(())
        }
    }

    fn unmap_behavior(&self) -> UnmapBehavior {
        self.unmap_behavior
    }
}

pub async fn check_response(
    disk: &dyn AsyncScsiDisk,
    cdb: [u8; 16],
    buffer_len: usize,
    expected: &[u8],
) {
    let memory_len = (buffer_len + 32).div_ceil(HV_PAGE_SIZE as usize) * HV_PAGE_SIZE as usize;
    let memory = GuestMemory::allocate(memory_len);
    let mut guarded_expected = vec![0xa5; memory_len];
    memory.write_at(0, &guarded_expected).unwrap();
    let pages: Vec<_> = (0..(16 + buffer_len).div_ceil(HV_PAGE_SIZE as usize).max(1))
        .map(|page| page as u64)
        .collect();
    let buffers = OwnedRequestBuffers::new_unaligned(&pages, 16, buffer_len);
    let result = disk
        .execute_scsi(&buffers.buffer(&memory), &Request { cdb, srb_flags: 0 })
        .await;
    assert_eq!(result.scsi_status, ScsiStatus::GOOD, "{cdb:?}");
    assert_eq!(result.srb_status, scsi::srb::SrbStatus::SUCCESS);
    assert!(result.sense_data.is_none(), "{result:?}");
    assert_eq!(result.tx, expected.len());
    let mut actual = vec![0; memory_len];
    memory.read_at(0, &mut actual).unwrap();
    guarded_expected[16..16 + expected.len()].copy_from_slice(expected);
    assert_eq!(actual, guarded_expected, "{cdb:?}");
}
