// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::io::IoSlice;
use std::io::Write;

/// A simple, single-threaded byte ring buffer with a fixed capacity.
pub struct RingBuffer {
    buf: Box<[u8]>,
    /// Index of the first readable byte.
    head: usize,
    /// Number of bytes currently stored.
    len: usize,
}

impl RingBuffer {
    /// Creates a new ring buffer that can hold up to `capacity` bytes.
    pub fn new(capacity: usize) -> Self {
        Self {
            buf: vec![0; capacity].into_boxed_slice(),
            head: 0,
            len: 0,
        }
    }

    /// Number of bytes currently stored.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the buffer contains no data.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Number of bytes that can still be written before the buffer is full.
    pub fn available(&self) -> usize {
        self.buf.len() - self.len
    }

    /// Writes bytes from the given I/O slices into the buffer, starting at byte `offset` into the
    /// logical concatenation of `bufs`.
    ///
    /// All bytes from `offset` to the end of the slices are written.
    ///
    /// # Panics
    ///
    /// Panics if the number of bytes to write exceeds `self.available()`.
    pub fn write(&mut self, bufs: &[IoSlice<'_>], offset: usize) {
        let mut skip = offset;
        let mut tail = (self.head + self.len) % self.buf.len();
        let mut written = 0;

        for slice in bufs {
            let slice: &[u8] = slice;
            if skip >= slice.len() {
                skip -= slice.len();
                continue;
            }
            let chunk = &slice[skip..];
            skip = 0;

            assert!(
                chunk.len() <= self.available() - written,
                "write of {} bytes exceeds available space of {}",
                chunk.len(),
                self.available() - written,
            );

            let first = chunk.len().min(self.buf.len() - tail);
            self.buf[tail..tail + first].copy_from_slice(&chunk[..first]);
            let second = chunk.len() - first;
            if second > 0 {
                self.buf[..second].copy_from_slice(&chunk[first..]);
            }
            tail = (tail + chunk.len()) % self.buf.len();
            written += chunk.len();
        }

        self.len += written;
    }

    /// Writes the current contents of the ring buffer to `writer`, using `write_vectored` when the
    /// data wraps around. Advances the read position by the number of bytes written and returns
    /// that count.
    pub fn read_to(&mut self, writer: &mut impl Write) -> std::io::Result<usize> {
        let mut total_written = 0;

        while !self.is_empty() {
            let first_end = (self.head + self.len).min(self.buf.len());
            let first = &self.buf[self.head..first_end];
            let written = if first.len() < self.len {
                // Data wraps around — use write_vectored with two slices.
                let second = &self.buf[..self.len - first.len()];
                writer.write_vectored(&[IoSlice::new(first), IoSlice::new(second)])?
            } else {
                writer.write(first)?
            };

            self.head = (self.head + written) % self.buf.len();
            self.len -= written;
            total_written += written;
        }

        Ok(total_written)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    /// Helper: write a single byte slice with no offset.
    fn write_bytes(ring: &mut RingBuffer, data: &[u8]) {
        ring.write(&[IoSlice::new(data)], 0);
    }

    // Test: Construct an unused receive buffer.
    // Expected: No bytes are readable and the entire capacity is writable.
    #[test]
    fn new_buffer_is_empty() {
        let ring = RingBuffer::new(16);
        assert_eq!(ring.len(), 0);
        assert!(ring.is_empty());
        assert_eq!(ring.available(), 16);
    }

    // Test: Buffer and drain a short byte sequence.
    // Expected: Bytes retain their order and draining restores empty capacity.
    #[test]
    fn write_and_read() {
        let mut ring = RingBuffer::new(8);
        write_bytes(&mut ring, b"hello");
        assert_eq!(ring.len(), 5);
        assert_eq!(ring.available(), 3);

        let buf = read_to_vec(&mut ring);
        assert_eq!(buf.len(), 5);
        assert_eq!(&buf, b"hello");
        assert!(ring.is_empty());
    }

    // Test: Drain one sequence, then write across the physical end of the ring.
    // Expected: The second sequence is returned in logical byte order.
    #[test]
    fn write_wraps_around() {
        let mut ring = RingBuffer::new(8);
        write_bytes(&mut ring, b"abcdef");
        let buf = read_to_vec(&mut ring);
        assert_eq!(&buf, b"abcdef");
        write_bytes(&mut ring, b"ghijk");
        assert_eq!(ring.len(), 5);

        let buf = read_to_vec(&mut ring);
        assert_eq!(&buf, b"ghijk");
    }

    // Test: Write a sequence larger than the buffer capacity.
    // Expected: The capacity invariant rejects the overflowing write.
    #[test]
    #[should_panic(expected = "write of 6 bytes exceeds available space of 4")]
    fn write_panics_when_overflowing() {
        let mut ring = RingBuffer::new(4);
        write_bytes(&mut ring, b"abcdef");
    }

    // Test: Append a byte to a completely full buffer.
    // Expected: The capacity invariant rejects overwriting unread bytes.
    #[test]
    #[should_panic(expected = "exceeds available space")]
    fn write_panics_when_full() {
        let mut ring = RingBuffer::new(4);
        write_bytes(&mut ring, b"abcd");
        write_bytes(&mut ring, b"x");
    }

    // Test: Buffer data supplied in multiple I/O slices.
    // Expected: Draining returns their concatenation without losing boundaries.
    #[test]
    fn write_multiple_slices() {
        let mut ring = RingBuffer::new(16);
        let a = b"hello";
        let b = b" world";
        ring.write(&[IoSlice::new(a), IoSlice::new(b)], 0);
        assert_eq!(ring.len(), 11);

        let buf = read_to_vec(&mut ring);
        assert_eq!(&buf, b"hello world");
    }

    // Test: Start a vectored write at a slice boundary.
    // Expected: Bytes before the logical offset are omitted from the output.
    #[test]
    fn write_with_offset_skips_bytes() {
        let mut ring = RingBuffer::new(16);
        // "hello world" with offset 6 => "world"
        let a = b"hello ";
        let b = b"world";
        ring.write(&[IoSlice::new(a), IoSlice::new(b)], 6);
        assert_eq!(ring.len(), 5);

        let buf = read_to_vec(&mut ring);
        assert_eq!(&buf, b"world");
    }

    // Test: Start a vectored write inside a slice after skipping an earlier one.
    // Expected: Only the suffix of the logical concatenation is returned.
    #[test]
    fn write_with_offset_spanning_slices() {
        let mut ring = RingBuffer::new(16);
        // offset 3 into ["ab", "cdef", "gh"] => skip "ab" + 1 byte of "cdef" => "defgh"
        let s1 = b"ab";
        let s2 = b"cdef";
        let s3 = b"gh";
        ring.write(&[IoSlice::new(s1), IoSlice::new(s2), IoSlice::new(s3)], 3);
        assert_eq!(ring.len(), 5);

        let buf = read_to_vec(&mut ring);
        assert_eq!(&buf, b"defgh");
    }

    // Test: Start a write at the end of its input.
    // Expected: No input bytes are buffered.
    #[test]
    fn write_with_offset_equal_to_total_writes_nothing() {
        let mut ring = RingBuffer::new(8);
        ring.write(&[IoSlice::new(b"abc")], 3);
        assert!(ring.is_empty());
    }

    // Test: Drain a contiguous sequence to an external writer.
    // Expected: The count and full output match the input and the ring empties.
    #[test]
    fn read_to_contiguous() {
        let mut ring = RingBuffer::new(16);
        write_bytes(&mut ring, b"hello");
        let mut out = Vec::new();
        let n = ring.read_to(&mut out).unwrap();
        assert_eq!(n, 5);
        assert_eq!(&out, b"hello");
        assert!(ring.is_empty());
    }

    // Test: Drain data spanning the physical end of the ring.
    // Expected: Both fragments reach the writer in logical order.
    #[test]
    fn read_to_wrapped() {
        let mut ring = RingBuffer::new(8);
        // Fill and partially drain to move head forward.
        write_bytes(&mut ring, b"abcd");
        read_to_vec(&mut ring);
        write_bytes(&mut ring, b"efghij"); // wraps: buf=[i,j,_,_,e,f,g,h]
        assert_eq!(ring.len(), 6);

        let mut out = Vec::new();
        let n = ring.read_to(&mut out).unwrap();
        assert_eq!(n, 6);
        assert_eq!(&out, b"efghij");
        assert!(ring.is_empty());
    }

    // Test: Drain an empty buffer.
    // Expected: The writer receives no bytes and the returned count is zero.
    #[test]
    fn read_to_empty() {
        let mut ring = RingBuffer::new(8);
        let mut out = Vec::new();
        let n = ring.read_to(&mut out).unwrap();
        assert_eq!(n, 0);
        assert!(out.is_empty());
    }

    fn read_to_vec(ring: &mut RingBuffer) -> Vec<u8> {
        let mut out = Vec::new();
        let size = ring.read_to(&mut out).unwrap();
        out.truncate(size);
        out
    }

    // Test: Partially drain wrapped data before a writer reports WouldBlock,
    //       then retry and reuse the emptied destination at full capacity.
    // Expected: Accepted bytes are not replayed, unread bytes survive the error,
    //       and subsequent writes contain no stale data.
    #[test]
    fn partial_write_error_preserves_unread_bytes() {
        struct LimitedWriter {
            output: Vec<u8>,
        }

        impl Write for LimitedWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if !self.output.is_empty() {
                    return Err(std::io::ErrorKind::WouldBlock.into());
                }
                let count = bytes.len().min(3);
                self.output.extend_from_slice(&bytes[..count]);
                Ok(count)
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut ring = RingBuffer::new(8);
        write_bytes(&mut ring, b"abcd");
        assert_eq!(read_to_vec(&mut ring), b"abcd");
        write_bytes(&mut ring, b"efghij");
        let mut writer = LimitedWriter { output: Vec::new() };
        assert_eq!(
            ring.read_to(&mut writer).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(writer.output, b"efg");
        assert_eq!(ring.len(), 3);
        assert_eq!(ring.available(), 5);
        assert_eq!(read_to_vec(&mut ring), b"hij");
        assert!(ring.is_empty());
        assert_eq!(ring.available(), 8);

        write_bytes(&mut ring, b"\0\xffnew123");
        assert_eq!(read_to_vec(&mut ring), b"\0\xffnew123");
        assert!(ring.is_empty());
        assert_eq!(ring.available(), 8);
    }
}
