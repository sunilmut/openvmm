// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Data structure for tracking receive buffer state.

use thiserror::Error;

/// State of networking receive buffers.
pub struct RxBuffers {
    /// Chains together rx receive buffers that are used as part of the same
    /// VMBus request. `state[i]` specifies the index of the next receive buffer
    /// in the request, or `END` if `i` is the last buffer. The beginning of
    /// each chain has `state[id] & START_MASK == START_MASK`. `INVALID`
    /// indicates the buffer is not in use.
    state: Vec<u32>,
}

const START_MASK: u32 = 0x80000000;
const INVALID: u32 = !START_MASK;
const END: u32 = !1 & !START_MASK;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AllocateError {
    #[error("suballocation chain is empty")]
    Empty,
    #[error("suballocation id {0} is out of range")]
    OutOfRange(u32),
    #[error("suballocation id {0} is already in use")]
    InUse(u32),
}

impl RxBuffers {
    pub fn new(count: u32) -> Self {
        assert!(count <= END);
        Self {
            state: (0..count).map(|_| INVALID).collect(),
        }
    }

    pub fn is_free(&self, id: u32) -> bool {
        self.state.get(id as usize) == Some(&INVALID)
    }

    pub fn allocate<I: Iterator<Item = u32> + Clone>(
        &mut self,
        ids: impl IntoIterator<Item = u32, IntoIter = I>,
    ) -> Result<(), AllocateError> {
        let ids = ids.into_iter();
        let Some(first) = ids.clone().next() else {
            return Err(AllocateError::Empty);
        };
        let next_ids = ids.clone().skip(1).chain(std::iter::once(END));
        for (n, (id, next_id)) in ids.clone().zip(next_ids).enumerate() {
            let err = match self.state.get_mut(id as usize) {
                Some(entry) if *entry == INVALID => {
                    *entry = next_id;
                    continue;
                }
                Some(_) => AllocateError::InUse(id),
                None => AllocateError::OutOfRange(id),
            };
            for id in ids.take(n) {
                self.state[id as usize] = INVALID;
            }
            return Err(err);
        }
        self.state[first as usize] |= START_MASK;
        Ok(())
    }

    pub fn free(&mut self, id: u32) -> Option<FreeIterator<'_>> {
        let next = self.state.get(id as usize)?;
        if next & START_MASK == 0 {
            return None;
        }
        Some(FreeIterator {
            id,
            state: &mut self.state,
        })
    }

    pub fn allocated(&self) -> RxIterator<'_> {
        RxIterator {
            id: 0,
            chained_rx_id: &self.state,
        }
    }
}

pub struct RxIterator<'a> {
    id: usize,
    chained_rx_id: &'a Vec<u32>,
}

impl<'a> Iterator for RxIterator<'a> {
    type Item = ReadIterator<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.id < self.chained_rx_id.len() {
            let id = self.id;
            self.id += 1;
            if self.chained_rx_id[id] & START_MASK != 0 {
                return Some(ReadIterator {
                    id: id as u32,
                    state: self.chained_rx_id,
                });
            }
        }
        None
    }
}

pub struct ReadIterator<'a> {
    id: u32,
    state: &'a Vec<u32>,
}

impl Iterator for ReadIterator<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<Self::Item> {
        let id = self.id;
        if id == END {
            return None;
        }
        self.id = self.state[id as usize] & !START_MASK;
        Some(id)
    }
}

pub struct FreeIterator<'a> {
    id: u32,
    state: &'a mut Vec<u32>,
}

impl Iterator for FreeIterator<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<Self::Item> {
        let id = self.id;
        if id == END {
            return None;
        }
        self.id = self.state[id as usize] & !START_MASK;
        self.state[id as usize] = INVALID;
        Some(id)
    }
}

impl Drop for FreeIterator<'_> {
    fn drop(&mut self) {
        while self.next().is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use super::AllocateError;
    use super::RxBuffers;
    use test_with_tracing::test;

    // Test: Allocate chains, reject an overlap and free only chain heads.
    // Expected: Failed allocation rolls back and existing chains stay intact.
    #[test]
    fn test_rx_bufs() {
        let mut bufs = RxBuffers::new(20);
        bufs.allocate([0, 1, 2]).unwrap();
        bufs.allocate([6, 9, 5]).unwrap();
        bufs.allocate([3, 10, 15, 0, 4]).unwrap_err();
        bufs.allocate([3, 10, 12]).unwrap();
        assert!(!bufs.is_free(1));
        assert!(!bufs.is_free(3));
        assert!(bufs.is_free(4));
        assert!(bufs.free(9).is_none());
        assert!(bufs.free(12).is_none());
        assert!(bufs.free(6).unwrap().eq([6, 9, 5]));
        assert!(
            bufs.allocated()
                .map(Vec::from_iter)
                .eq([[0, 1, 2], [3, 10, 12]])
        );
    }

    // Test: Reject an overlap at each position while two peer chains are live.
    // Expected: Every tentative buffer is reusable and both peers are preserved.
    #[test]
    fn allocation_rollback_preserves_peers_at_each_overlap_position() {
        for position in 0..3 {
            let mut bufs = RxBuffers::new(12);
            bufs.allocate([1, 7]).unwrap();
            bufs.allocate([9, 4]).unwrap();
            let mut attempt = [0, 2, 3];
            attempt[position] = 7;
            assert!(bufs.allocate(attempt).is_err());
            assert_eq!(
                bufs.allocated().map(Vec::from_iter).collect::<Vec<_>>(),
                [vec![1, 7], vec![9, 4]]
            );
            bufs.allocate([0, 2, 3]).unwrap();
            assert!(bufs.free(7).is_none());
            assert!(bufs.free(u32::MAX).is_none());
            assert_eq!(bufs.free(0).unwrap().collect::<Vec<_>>(), [0, 2, 3]);
            assert_eq!(bufs.free(1).unwrap().collect::<Vec<_>>(), [1, 7]);
            assert_eq!(bufs.free(9).unwrap().collect::<Vec<_>>(), [9, 4]);
        }
    }

    // Test: Drop a partially consumed free iterator while a peer chain is live.
    // Expected: The entire released chain can be reused without freeing its peer.
    #[test]
    fn partial_free_iterator_drop_releases_only_its_chain() {
        let mut bufs = RxBuffers::new(10);
        bufs.allocate([5, 2, 8]).unwrap();
        bufs.allocate([1, 7]).unwrap();
        {
            let mut freeing = bufs.free(5).unwrap();
            assert_eq!(freeing.next(), Some(5));
        }
        bufs.allocate([8, 5, 2]).unwrap();
        assert_eq!(
            bufs.allocated().map(Vec::from_iter).collect::<Vec<_>>(),
            [vec![1, 7], vec![8, 5, 2]]
        );
        assert_eq!(bufs.free(8).unwrap().collect::<Vec<_>>(), [8, 5, 2]);
        assert_eq!(bufs.free(1).unwrap().collect::<Vec<_>>(), [1, 7]);
        assert!(bufs.allocated().next().is_none());
    }

    // Test: Allocate out-of-range single receive-buffer IDs.
    // Expected: Allocation returns OutOfRange and preserves existing chains.
    #[test]
    fn allocate_rejects_out_of_range_ids() {
        let mut bufs = RxBuffers::new(8);
        bufs.allocate([1, 5]).unwrap();
        for bad_id in [8, super::END, super::INVALID, u32::MAX] {
            assert_eq!(
                bufs.allocate([bad_id]),
                Err(AllocateError::OutOfRange(bad_id))
            );
            assert!(!bufs.is_free(bad_id));
        }
        assert_eq!(
            bufs.allocated().map(Vec::from_iter).collect::<Vec<_>>(),
            [vec![1, 5]]
        );
    }

    // Test: Allocate chains containing an out-of-range ID after valid entries.
    // Expected: Failed allocation rolls back prior writes and preserves peers.
    #[test]
    fn allocate_mid_chain_out_of_range_rolls_back_and_preserves_peers() {
        let mut bufs = RxBuffers::new(8);
        bufs.allocate([1, 5]).unwrap();
        bufs.allocate([6, 4]).unwrap();
        assert_eq!(
            bufs.allocate([0, 2, 8, 3]),
            Err(AllocateError::OutOfRange(8))
        );
        assert_eq!(
            bufs.allocate([0, 2, u32::MAX]),
            Err(AllocateError::OutOfRange(u32::MAX))
        );
        assert!(bufs.is_free(0));
        assert!(bufs.is_free(2));
        assert!(bufs.is_free(3));
        assert_eq!(
            bufs.allocated().map(Vec::from_iter).collect::<Vec<_>>(),
            [vec![1, 5], vec![6, 4]]
        );
        bufs.allocate([0, 2, 3]).unwrap();
        assert_eq!(
            bufs.allocated().map(Vec::from_iter).collect::<Vec<_>>(),
            [vec![0, 2, 3], vec![1, 5], vec![6, 4]]
        );
    }

    // Test: Allocate an empty receive-buffer chain.
    // Expected: Allocation returns Empty and leaves existing chains intact.
    #[test]
    fn allocate_rejects_empty_chain() {
        let mut bufs = RxBuffers::new(8);
        bufs.allocate([1, 5]).unwrap();
        assert_eq!(bufs.allocate(std::iter::empty()), Err(AllocateError::Empty));
        assert_eq!(
            bufs.allocated().map(Vec::from_iter).collect::<Vec<_>>(),
            [vec![1, 5]]
        );
    }
}
