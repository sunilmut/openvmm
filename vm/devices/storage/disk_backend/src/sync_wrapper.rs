// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! A wrapper around [`Disk`] that adapts the trait for use with
//! synchronous [`std::io`] traits (such as `Read`, `Write`, `Seek`, etc...).
//!
//! NOTE: this is _not_ code that should see wide use across the OpenVMM
//! codebase! It was written to support a very-specific use-case: leveraging
//! existing, synchronous, Rust/C library code that reformats/repartitions
//! drives.
//!
//! The fact that this adapter exists should be considered a implementation
//! wart, and it would be great if we could swap out any dependant code with
//! native-async implementations at some point in the future.

use crate::Disk;
use futures::executor::block_on;
use guestmem::GuestMemory;
use scsi_buffers::OwnedRequestBuffers;
use std::io;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;

/// Wrapper around [`Disk`] that implements the synchronous [`std::io`]
/// traits (such as `Read`, `Write`, `Seek`, etc...) using [`block_on`].
pub struct BlockingDisk {
    /// Inner disk instance for base operations.
    inner: Disk,
    /// The current position in the disk.
    pos: u64,
    /// Buffer for temporary data storage during read/write operations.
    buffer: Vec<u8>,
    /// A flag to indicate whether the buffer has been modified (true) or not (false).
    buffer_dirty: bool,
}

impl BlockingDisk {
    /// Create a new blocking disk wrapping `inner`.
    pub fn new(inner: Disk) -> Self {
        let sector_size = inner.sector_size();
        BlockingDisk {
            inner,
            pos: 0,
            buffer: vec![0; sector_size as usize],
            buffer_dirty: false,
        }
    }

    /// Fetches data from the disk into the buffer, flushing the buffer if it is dirty.
    async fn fetch(&mut self) -> io::Result<()> {
        if self.buffer_dirty {
            block_on(self.flush())?;
        }
        let guest_mem = GuestMemory::allocate(self.inner.sector_size() as usize);
        let read_buffers = OwnedRequestBuffers::linear(0, self.inner.sector_size() as usize, true);
        let binding = read_buffers.buffer(&guest_mem);
        let result = self
            .inner
            .read_vectored(&binding, self.pos / self.inner.sector_size() as u64)
            .await;
        guest_mem
            .read_at(0, &mut self.buffer)
            .map_err(|e| io::Error::other(format!("Fetch error: {}", e)))?;
        result.map_err(|e| io::Error::other(format!("Fetch error: {}", e)))
    }

    /// Writes the buffer to the disk if it is dirty.
    async fn flush(&mut self) -> io::Result<()> {
        if self.buffer_dirty {
            let guest_mem = GuestMemory::allocate(self.inner.sector_size() as usize);
            guest_mem.write_at(0, &self.buffer).unwrap();
            let write_buffers =
                OwnedRequestBuffers::linear(0, self.inner.sector_size() as usize, true);
            let binding = write_buffers.buffer(&guest_mem);
            self.inner
                .write_vectored(&binding, self.pos / self.inner.sector_size() as u64, true)
                .await
                .map_err(|e| io::Error::other(format!("Flush error: {}", e)))?;
            self.buffer_dirty = false;
        }
        Ok(())
    }

    /// Reads data from the disk into the provided buffer.
    fn read(&mut self, mut buf: &mut [u8]) -> io::Result<usize> {
        let sector_size = self.inner.sector_size() as usize;
        // If the position and buffer size are sector-aligned and the buffer is
        // not dirty, use the read_full_sector method.
        if !buf.is_empty()
            && self.pos.is_multiple_of(sector_size as u64)
            && buf.len().is_multiple_of(sector_size)
            && !self.buffer_dirty
        {
            return self.read_full_sector(buf);
        }
        let total_bytes_read = buf.len();
        if self.buffer_dirty {
            block_on(self.flush())?;
        }
        while !buf.is_empty() {
            block_on(self.fetch())?;
            let offset = (self.pos % sector_size as u64) as usize;
            let bytes_to_copy = std::cmp::min(buf.len(), sector_size - offset);
            buf.write_all(&self.buffer[offset..offset + bytes_to_copy])?;
            self.pos += bytes_to_copy as u64;
        }
        Ok(total_bytes_read)
    }

    /// Writes data from the provided buffer to the disk.
    fn write(&mut self, mut buf: &[u8]) -> io::Result<usize> {
        let sector_size = self.inner.sector_size() as usize;
        // If the position and buffer size are sector-aligned and the buffer is
        // not dirty, use the write_full_sector method.
        if !buf.is_empty()
            && self.pos.is_multiple_of(sector_size as u64)
            && buf.len().is_multiple_of(sector_size)
            && !self.buffer_dirty
        {
            return self.write_full_sector(buf);
        }
        let total_bytes_written = buf.len();
        while !buf.is_empty() {
            let offset = (self.pos % sector_size as u64) as usize;
            let bytes_to_copy = std::cmp::min(buf.len(), sector_size - offset);
            if self.buffer_dirty {
                block_on(self.flush())?;
            } else if bytes_to_copy < sector_size {
                // Fetch the current sector if we are not writing a full sector
                block_on(self.fetch())?;
            }
            buf.read_exact(&mut self.buffer[offset..offset + bytes_to_copy])?;
            self.buffer_dirty = true;
            // Reached the end of a sector, flush the buffer
            if offset + bytes_to_copy == sector_size {
                block_on(self.flush())?;
            }
            self.pos += bytes_to_copy as u64;
        }
        Ok(total_bytes_written)
    }

    /// Adjusts the current position in the disk.
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        if self.buffer_dirty {
            block_on(self.flush())?;
        }
        let new_pos = match pos {
            SeekFrom::Start(offset) => offset,
            SeekFrom::Current(offset) => self.pos.wrapping_add(offset as u64),
            SeekFrom::End(offset) => {
                let end =
                    self.inner.sector_count() as i64 * self.inner.sector_size() as i64 + offset;
                end.try_into().unwrap()
            }
        };
        self.pos = new_pos;
        Ok(new_pos)
    }

    /// Reads a full sector from the disk into the provided buffer.
    fn read_full_sector(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        assert!(
            self.pos.is_multiple_of(self.inner.sector_size() as u64),
            "Position must be a multiple of sector size"
        );
        assert_eq!(
            buf.len() % self.inner.sector_size() as usize,
            0,
            "Buffer size must be a multiple of sector size"
        );
        let guest_mem = GuestMemory::allocate(buf.len());
        let read_buffers = OwnedRequestBuffers::linear(0, buf.len(), true);
        let binding = read_buffers.buffer(&guest_mem);
        let future = self
            .inner
            .read_vectored(&binding, self.pos / self.inner.sector_size() as u64);
        block_on(future).map_err(|e| io::Error::other(format!("Read error: {}", e)))?;

        // Copy the data read from guest memory to the input buffer
        guest_mem
            .read_at(0, buf)
            .map_err(|e| io::Error::other(format!("Fetch error: {}", e)))?;
        // Update the position based on the bytes read
        self.pos += buf.len() as u64;
        Ok(buf.len())
    }

    /// Writes a full sector from the provided buffer to the disk.
    fn write_full_sector(&mut self, buf: &[u8]) -> io::Result<usize> {
        assert!(
            self.pos.is_multiple_of(self.inner.sector_size() as u64),
            "Position must be a multiple of sector size"
        );
        assert_eq!(
            buf.len() % self.inner.sector_size() as usize,
            0,
            "Buffer size must be a multiple of sector size"
        );
        let guest_mem = GuestMemory::allocate(buf.len());
        guest_mem.write_at(0, buf).unwrap();
        let write_buffers = OwnedRequestBuffers::linear(0, buf.len(), true);
        let binding = write_buffers.buffer(&guest_mem);
        let future =
            self.inner
                .write_vectored(&binding, self.pos / self.inner.sector_size() as u64, true);
        block_on(future).map_err(|e| io::Error::other(format!("Write error: {}", e)))?;
        // Update the position based on the bytes written
        self.pos += buf.len() as u64;
        Ok(buf.len())
    }
}

impl Read for BlockingDisk {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read(buf)
    }
}

impl Write for BlockingDisk {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        block_on(self.flush())
    }
}

impl Seek for BlockingDisk {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.seek(pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DiskError;
    use crate::DiskIo;
    use crate::UnmapBehavior;
    use guestmem::MemoryRead;
    use guestmem::MemoryWrite;
    use inspect::Inspect;
    use scsi_buffers::RequestBuffers;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;

    const SECTOR_SIZE: usize = 512;
    const SECTOR_COUNT: usize = 4;
    const DISK_SIZE: usize = SECTOR_SIZE * SECTOR_COUNT;

    #[derive(Inspect)]
    struct MockDisk {
        #[inspect(skip)]
        data: GuestMemory,
        #[inspect(skip)]
        fail_writes: Arc<AtomicBool>,
    }

    impl MockDisk {
        fn new() -> (Self, GuestMemory, Arc<AtomicBool>) {
            let initial: Vec<u8> = (0..DISK_SIZE)
                .map(|i| ((i * 131 + 17) & 0xff) as u8)
                .collect();
            let data = GuestMemory::allocate(DISK_SIZE);
            data.write_at(0, &initial).unwrap();
            let fail_writes = Arc::new(AtomicBool::new(false));
            (
                Self {
                    data: data.clone(),
                    fail_writes: fail_writes.clone(),
                },
                data,
                fail_writes,
            )
        }
    }

    fn snapshot(mem: &GuestMemory) -> Vec<u8> {
        let mut buf = vec![0u8; DISK_SIZE];
        mem.read_at(0, &mut buf).unwrap();
        buf
    }

    impl DiskIo for MockDisk {
        fn disk_type(&self) -> &str {
            "mock"
        }

        fn sector_count(&self) -> u64 {
            SECTOR_COUNT as u64
        }

        fn sector_size(&self) -> u32 {
            SECTOR_SIZE as u32
        }

        fn disk_id(&self) -> Option<[u8; 16]> {
            None
        }

        fn physical_sector_size(&self) -> u32 {
            SECTOR_SIZE as u32
        }

        fn is_fua_respected(&self) -> bool {
            true
        }

        fn is_read_only(&self) -> bool {
            false
        }

        async fn unmap(
            &self,
            _sector: u64,
            _count: u64,
            _block_level_only: bool,
        ) -> Result<(), DiskError> {
            Ok(())
        }

        fn unmap_behavior(&self) -> UnmapBehavior {
            UnmapBehavior::Ignored
        }

        async fn read_vectored(
            &self,
            buffers: &RequestBuffers<'_>,
            sector: u64,
        ) -> Result<(), DiskError> {
            let mut tmp = vec![0u8; buffers.len()];
            self.data
                .read_at(sector * SECTOR_SIZE as u64, &mut tmp)
                .map_err(|_| DiskError::IllegalBlock)?;
            buffers.writer().write(&tmp)?;
            Ok(())
        }

        async fn write_vectored(
            &self,
            buffers: &RequestBuffers<'_>,
            sector: u64,
            _fua: bool,
        ) -> Result<(), DiskError> {
            if self.fail_writes.load(Ordering::SeqCst) {
                return Err(DiskError::Io(io::Error::other("injected write error")));
            }
            let mut tmp = vec![0u8; buffers.len()];
            buffers.reader().read(&mut tmp)?;
            self.data
                .write_at(sector * SECTOR_SIZE as u64, &tmp)
                .map_err(|_| DiskError::IllegalBlock)?;
            Ok(())
        }

        async fn sync_cache(&self) -> Result<(), DiskError> {
            Ok(())
        }
    }

    // Test: Read sector-multiple buffers from unaligned cursor positions.
    // Expected: Bytes start at the exact unaligned offset and advance cursor.
    #[test]
    fn unaligned_full_sector_read_honors_cursor_offset() {
        let (backend, storage, _) = MockDisk::new();
        let expected = snapshot(&storage);
        let mut disk = BlockingDisk::new(Disk::new(backend).unwrap());

        for (offset, len) in [(1usize, SECTOR_SIZE), (137, SECTOR_SIZE * 2)] {
            disk.seek(SeekFrom::Start(offset as u64)).unwrap();
            let mut buf = vec![0u8; len];
            disk.read_exact(&mut buf).unwrap();
            assert_eq!(buf, expected[offset..offset + len]);
            assert_eq!(disk.stream_position().unwrap(), (offset + len) as u64);
        }
    }

    // Test: Write sector-multiple buffers at unaligned cursor positions.
    // Expected: Writes land at exact offsets and preserve neighboring bytes.
    #[test]
    fn unaligned_full_sector_write_honors_cursor_offset() {
        let (backend, storage, _) = MockDisk::new();
        let mut expected = snapshot(&storage);
        let mut disk = BlockingDisk::new(Disk::new(backend).unwrap());

        for (offset, len, fill) in [(1usize, SECTOR_SIZE, 0x5au8), (137, SECTOR_SIZE * 2, 0xc3)] {
            let payload = vec![fill; len];
            disk.seek(SeekFrom::Start(offset as u64)).unwrap();
            disk.write_all(&payload).unwrap();
            Write::flush(&mut disk).unwrap();

            expected[offset..offset + len].copy_from_slice(&payload);
            assert_eq!(snapshot(&storage), expected);
            assert_eq!(disk.stream_position().unwrap(), (offset + len) as u64);
        }
    }

    // Test: Fail flush after an accepted partial write, then retry flush.
    // Expected: Dirty flag stays set on failure and retry commits all bytes.
    #[test]
    fn failed_flush_retains_dirty_buffer_for_retry() {
        let (backend, storage, fail_writes) = MockDisk::new();
        let mut expected = snapshot(&storage);
        let mut disk = BlockingDisk::new(Disk::new(backend).unwrap());

        let payload = [0x77u8; 19];
        disk.write_all(&payload).unwrap();

        fail_writes.store(true, Ordering::SeqCst);
        assert!(Write::flush(&mut disk).is_err());
        assert!(disk.seek(SeekFrom::Start(SECTOR_SIZE as u64)).is_err());
        fail_writes.store(false, Ordering::SeqCst);

        Write::flush(&mut disk).unwrap();

        expected[..payload.len()].copy_from_slice(&payload);
        assert_eq!(snapshot(&storage), expected);

        disk.seek(SeekFrom::Start(0)).unwrap();
        let mut readback = [0u8; 19];
        disk.read_exact(&mut readback).unwrap();
        assert_eq!(readback, payload);
    }
}
