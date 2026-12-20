// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Utilities for implementing device emulators.

#![forbid(unsafe_code)]

/// Performs a device register read as a series of 32-bit reads.
pub fn read_as_u32_chunks<F, Num>(offset: Num, data: &mut [u8], mut read_u32: F)
where
    F: FnMut(Num) -> u32,
    Num: Into<u64> + TryFrom<u64>,
    <Num as TryFrom<u64>>::Error: std::fmt::Debug,
{
    let offset = offset.into();
    let mut next_offset = offset;
    let remaining_data = if offset & 3 != 0 {
        let val = read_u32((offset & !3).try_into().unwrap());
        let val = val.to_ne_bytes();
        let u32_offset = (offset & 3) as usize;
        let byte_count = std::cmp::min(4 - u32_offset, data.len());
        data[..byte_count].copy_from_slice(&val[u32_offset..(byte_count + u32_offset)]);
        next_offset += u64::try_from(byte_count).unwrap();
        let (_, rem) = data.split_at_mut(byte_count);
        rem
    } else {
        data
    };

    for next_chunk in remaining_data.chunks_exact_mut(4) {
        let val = read_u32(next_offset.try_into().unwrap());
        next_offset += 4;
        next_chunk.copy_from_slice(&val.to_ne_bytes());
    }
    let extra_bytes = remaining_data.chunks_exact_mut(4).into_remainder();
    if !extra_bytes.is_empty() {
        let val = read_u32(next_offset.try_into().unwrap());
        let val = val.to_ne_bytes();
        extra_bytes.copy_from_slice(&val[..extra_bytes.len()]);
    }
}

/// The request type for [`write_as_u32_chunks`].
pub enum ReadWriteRequestType {
    /// A read request.
    Read,
    /// A write request with the given value.
    Write(u32),
}

/// Performs a device register write as a series of 32-bit reads and writes.
///
/// NOTE: We read u32 and then write back when we chunk.  Because of this, the borrow checker
///       requires a single mutable closure that implements both read/write semantics.
pub fn write_as_u32_chunks<F, Num>(offset: Num, data: &[u8], mut read_write_u32: F)
where
    F: FnMut(Num, ReadWriteRequestType) -> Option<u32>,
    Num: Into<u64> + TryFrom<u64>,
    <Num as TryFrom<u64>>::Error: std::fmt::Debug,
{
    let offset = offset.into();
    let mut next_offset = offset;
    let remaining_data = if next_offset & 3 != 0 {
        let val = read_write_u32(
            (next_offset & !3).try_into().unwrap(),
            ReadWriteRequestType::Read,
        )
        .expect("Read for ReadWriteFn didn't return u32");
        let mut val = val.to_ne_bytes();
        let u32_offset = (next_offset & 3) as usize;
        let byte_count = std::cmp::min(4 - u32_offset, data.len());
        val[u32_offset..(byte_count + u32_offset)].copy_from_slice(&data[..byte_count]);
        next_offset += u64::try_from(byte_count).unwrap();
        read_write_u32(
            (offset & !3).try_into().unwrap(),
            ReadWriteRequestType::Write(u32::from_ne_bytes(val)),
        );
        let (_, rem) = data.split_at(byte_count);
        rem
    } else {
        data
    };
    for next_chunk in remaining_data.chunks_exact(4) {
        let val = u32::from_ne_bytes(
            next_chunk
                .try_into()
                .expect("4 byte chunk should convert to u32"),
        );
        read_write_u32(
            next_offset.try_into().unwrap(),
            ReadWriteRequestType::Write(val),
        );
        next_offset += 4;
    }
    let extra_bytes = remaining_data.chunks_exact(4).remainder();
    if !extra_bytes.is_empty() {
        let val = read_write_u32(next_offset.try_into().unwrap(), ReadWriteRequestType::Read)
            .expect("Read for ReadWriteFn didn't return u32");
        let mut val = val.to_ne_bytes();
        for (i, &extra_data) in extra_bytes.iter().enumerate() {
            val[i] = extra_data;
        }
        let val = u32::from_ne_bytes(val);
        read_write_u32(
            next_offset.try_into().unwrap(),
            ReadWriteRequestType::Write(val),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    const GUARD_BYTE: u8 = 0xcc;
    const REGISTER_BANK_LEN: usize = 32;
    const WIDE_ADDR_0: u64 = 0x1_0000_0000;
    const WIDE_ADDR_1: u64 = 0x1_0000_0004;
    const WIDE_ADDR_2: u64 = 0x1_0000_0008;
    const WIDE_UNALIGNED_OFFSET: u64 = 0x1_0000_0001;
    const LAST_U16_WORD_ADDR: u16 = 0xfffc;

    const WORD_0: u32 = 0x4433_2211;
    const WORD_1: u32 = 0x8877_6655;
    const WORD_2: u32 = 0xccbb_aa99;
    const IGNORED_WRITE_RET: u32 = 0xffff_ffff;

    const WIDE_WRITE_BYTES: [u8; 8] = [0xde, 0xad, 0xbe, 0xef, 0x12, 0x34, 0x56, 0x78];
    const FOUR_BYTE_PAYLOAD: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];
    const FIVE_BYTE_PAYLOAD: [u8; 5] = [0xde, 0xad, 0xbe, 0xef, 0x12];

    const EXPECTED_WORD_0_BYTES: [u8; 4] = if cfg!(target_endian = "little") {
        [0x11, 0x22, 0x33, 0x44]
    } else {
        [0x44, 0x33, 0x22, 0x11]
    };
    const EXPECTED_FOUR_BYTE_WORD: u32 = if cfg!(target_endian = "little") {
        0xefbe_adde
    } else {
        0xdead_beef
    };
    const EXPECTED_WIDE_READ: [u8; 10] = if cfg!(target_endian = "little") {
        [0xcc, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xcc]
    } else {
        [0xcc, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55, 0xcc, 0xcc]
    };
    const EXPECTED_WIDE_WRITES: [u32; 3] = if cfg!(target_endian = "little") {
        [0xbead_de11, 0x5634_12ef, 0xccbb_aa78]
    } else {
        [0x44de_adbe, 0xef12_3456, 0x78bb_aa99]
    };

    fn apply_bank_op(
        registers: &mut [u8],
        address: u32,
        request: ReadWriteRequestType,
        operations: &mut Vec<(u32, bool)>,
    ) -> Option<u32> {
        let start = address as usize;
        match request {
            ReadWriteRequestType::Read => {
                operations.push((address, false));
                Some(u32::from_ne_bytes(
                    registers[start..start + 4].try_into().unwrap(),
                ))
            }
            ReadWriteRequestType::Write(value) => {
                operations.push((address, true));
                registers[start..start + 4].copy_from_slice(&value.to_ne_bytes());
                None
            }
        }
    }

    fn expected_write_ops(start: usize, length: usize, bank_len: usize) -> Vec<(u32, bool)> {
        let mut expected = Vec::new();
        for address in (0..bank_len as u32).step_by(4) {
            let word_start = address as usize;
            if word_start < start + length && word_start + 4 > start {
                if word_start < start || word_start + 4 > start + length {
                    expected.push((address, false));
                }
                expected.push((address, true));
            }
        }
        expected
    }

    fn record_op<T: Copy>(
        operations: &mut Vec<(T, Option<u32>)>,
        address: T,
        request: &ReadWriteRequestType,
    ) {
        match *request {
            ReadWriteRequestType::Read => operations.push((address, None)),
            ReadWriteRequestType::Write(value) => operations.push((address, Some(value))),
        }
    }

    // Test: Read byte ranges spanning each initial lane and partial/full
    //       trailing words.
    // Expected: Output matches the selected native-endian bytes, each
    //           intersecting aligned register is read once, and guards hold.
    #[test]
    fn reads_select_exact_lanes_and_visit_only_intersecting_registers() {
        let registers: [u8; REGISTER_BANK_LEN] =
            std::array::from_fn(|index| (index as u8).wrapping_mul(7));
        for offset in 0u16..8 {
            for length in 1..=13 {
                let mut output = [GUARD_BYTE; 15];
                let mut reads = Vec::new();
                read_as_u32_chunks(offset, &mut output[1..1 + length], |address| {
                    reads.push(address);
                    let start = usize::from(address);
                    u32::from_ne_bytes(registers[start..start + 4].try_into().unwrap())
                });
                let start = usize::from(offset);
                assert_eq!(&output[1..1 + length], &registers[start..start + length]);
                assert_eq!(output[0], GUARD_BYTE);
                assert!(output[1 + length..].iter().all(|byte| *byte == GUARD_BYTE));
                let expected: Vec<_> = (0..REGISTER_BANK_LEN as u16)
                    .step_by(4)
                    .filter(|&a| usize::from(a) < start + length && usize::from(a) + 4 > start)
                    .collect();
                assert_eq!(reads, expected);
            }
        }
        read_as_u32_chunks(4u16, &mut [], |_| {
            panic!("aligned empty read accessed a register")
        });
    }

    // Test: Write all byte lanes and lengths spanning multiple registers.
    // Expected: Only requested bytes change, partial words read-then-write,
    //           and complete words are written without an initial read.
    #[test]
    fn writes_preserve_neighbor_bytes_and_avoid_reads_for_full_words() {
        for offset in 0u32..8 {
            for length in 1..=13 {
                let mut registers: [u8; REGISTER_BANK_LEN] =
                    std::array::from_fn(|index| index as u8);
                let mut expected = registers;
                let payload: Vec<u8> = (0..length).map(|index| 0xf0 - index as u8).collect();
                let start = offset as usize;
                expected[start..start + length].copy_from_slice(&payload);
                let mut operations = Vec::new();
                write_as_u32_chunks(offset, &payload, |address, request| {
                    apply_bank_op(&mut registers, address, request, &mut operations)
                });
                assert_eq!(registers, expected);
                assert_eq!(
                    operations,
                    expected_write_ops(start, length, REGISTER_BANK_LEN)
                );
            }
        }
        write_as_u32_chunks(4u32, &[], |_, _| {
            panic!("aligned empty write accessed a register")
        });
    }

    // Test: Read native register values above the 32-bit address range.
    // Expected: Partial and full words yield literal native-endian bytes,
    //           visit the three wide addresses in order, and preserve guards.
    #[test]
    fn reads_native_words_without_truncating_wide_addresses() {
        let mut output = [GUARD_BYTE; 10];
        let mut reads = Vec::new();
        read_as_u32_chunks(WIDE_UNALIGNED_OFFSET, &mut output[1..9], |address| {
            reads.push(address);
            match address {
                WIDE_ADDR_0 => WORD_0,
                WIDE_ADDR_1 => WORD_1,
                WIDE_ADDR_2 => WORD_2,
                _ => panic!("unexpected register address {address:#x}"),
            }
        });
        assert_eq!(output, EXPECTED_WIDE_READ);
        assert_eq!(reads, [WIDE_ADDR_0, WIDE_ADDR_1, WIDE_ADDR_2]);
    }

    // Test: Write literal bytes across partial and full wide-address words.
    // Expected: Native numeric writes preserve both neighbor lanes, read only
    //           partial words, and ignore values returned by writes.
    #[test]
    fn writes_native_words_without_truncating_wide_addresses() {
        let mut ops = Vec::new();
        write_as_u32_chunks(WIDE_UNALIGNED_OFFSET, &WIDE_WRITE_BYTES, |addr, req| {
            record_op(&mut ops, addr, &req);
            match req {
                ReadWriteRequestType::Read => Some(match addr {
                    WIDE_ADDR_0 => WORD_0,
                    WIDE_ADDR_2 => WORD_2,
                    _ => panic!("unexpected read address {addr:#x}"),
                }),
                ReadWriteRequestType::Write(_) => Some(IGNORED_WRITE_RET),
            }
        });
        assert_eq!(
            ops,
            [
                (WIDE_ADDR_0, None),
                (WIDE_ADDR_0, Some(EXPECTED_WIDE_WRITES[0])),
                (WIDE_ADDR_1, Some(EXPECTED_WIDE_WRITES[1])),
                (WIDE_ADDR_2, None),
                (WIDE_ADDR_2, Some(EXPECTED_WIDE_WRITES[2])),
            ]
        );
    }

    // Test: Read the last u16-addressable word, then one byte beyond it.
    // Expected: The exact word succeeds; the longer request rejects address
    //           wrap before another callback, leaving the extra byte intact.
    #[test]
    fn reads_reject_address_wrap_after_the_last_narrow_word() {
        let mut output = [0; 4];
        read_as_u32_chunks(LAST_U16_WORD_ADDR, &mut output, |address| {
            assert_eq!(address, LAST_U16_WORD_ADDR);
            WORD_0
        });
        assert_eq!(output, EXPECTED_WORD_0_BYTES);

        let mut output = [GUARD_BYTE; 5];
        let mut reads = Vec::new();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            read_as_u32_chunks(LAST_U16_WORD_ADDR, &mut output, |address| {
                reads.push(address);
                WORD_0
            });
        }));
        assert!(result.is_err());
        assert_eq!(reads, [LAST_U16_WORD_ADDR]);
        assert_eq!(&output[..4], &EXPECTED_WORD_0_BYTES);
        assert_eq!(output[4], GUARD_BYTE);
    }

    // Test: Write the last u16-addressable word, then extend beyond its range.
    // Expected: The exact word succeeds without reads; the longer request
    //           preserves its accepted write and rejects a wrapped address.
    #[test]
    fn writes_reject_address_wrap_after_the_last_narrow_word() {
        let mut writes = Vec::new();
        write_as_u32_chunks(LAST_U16_WORD_ADDR, &FOUR_BYTE_PAYLOAD, |addr, req| {
            match req {
                ReadWriteRequestType::Read => panic!("full word must not be read"),
                ReadWriteRequestType::Write(value) => writes.push((addr, value)),
            }
            None
        });
        assert_eq!(writes, [(LAST_U16_WORD_ADDR, EXPECTED_FOUR_BYTE_WORD)]);

        let mut ops = Vec::new();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            write_as_u32_chunks(LAST_U16_WORD_ADDR, &FIVE_BYTE_PAYLOAD, |addr, req| {
                record_op(&mut ops, addr, &req);
                None
            });
        }));
        assert!(result.is_err());
        assert_eq!(ops, [(LAST_U16_WORD_ADDR, Some(EXPECTED_FOUR_BYTE_WORD))]);
    }

    // Test: A callback omits the required value for an initial partial write.
    // Expected: The adapter reports its read precondition failure before
    //           issuing any write, rather than inventing neighbor bytes.
    #[test]
    #[should_panic(expected = "Read for ReadWriteFn didn't return u32")]
    fn partial_write_requires_the_initial_read_value() {
        write_as_u32_chunks(5u16, &FOUR_BYTE_PAYLOAD[..2], |address, request| {
            assert_eq!(address, 4);
            match request {
                ReadWriteRequestType::Read => None,
                ReadWriteRequestType::Write(_) => panic!("write preceded a required read"),
            }
        });
    }

    // Test: A callback omits the trailing read after accepting a full write.
    // Expected: The full write remains accepted, then the adapter panics
    //           without issuing a trailing write with invented neighbor bytes.
    #[test]
    fn partial_write_requires_the_trailing_read_value() {
        let mut ops = Vec::new();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            write_as_u32_chunks(4u16, &FIVE_BYTE_PAYLOAD, |addr, req| {
                record_op(&mut ops, addr, &req);
                None
            });
        }));
        assert!(result.is_err());
        assert_eq!(ops, [(4, Some(EXPECTED_FOUR_BYTE_WORD)), (8, None)]);
    }
}
