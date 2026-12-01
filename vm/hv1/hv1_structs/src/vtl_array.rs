// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Container data structures indexable by [`Vtl`].

use bitvec::array::BitArray;
use core::ops::Deref;
use core::ops::DerefMut;
use core::ops::Index;
use core::ops::IndexMut;
use hvdef::Vtl;
use inspect::Inspect;
use inspect::InspectMut;

// TODO: Enforce N <= 3 on the type when stable
/// An array indexable by [`Vtl`].
#[derive(Debug, Clone)]
pub struct VtlArray<T, const N: usize> {
    data: [T; N],
}

impl<T, const N: usize> VtlArray<T, N> {
    /// Creates an array of type T, where each element is `value`.
    pub const fn new(value: T) -> Self
    where
        T: Copy,
    {
        assert!(N > 0 && N <= 3);
        Self { data: [value; N] }
    }

    /// Creates an array of type T, where each element is
    /// the returned value from `f` using that element’s index.
    pub fn from_fn<F>(mut f: F) -> Self
    where
        F: FnMut(Vtl) -> T,
    {
        assert!(N > 0 && N <= 3);
        Self {
            data: core::array::from_fn(|i| f(Vtl::try_from(i as u8).unwrap())),
        }
    }

    /// Maps over the vtl array using the raw underlying array.
    pub fn map<U, F>(self, f: F) -> VtlArray<U, N>
    where
        F: FnMut(T) -> U,
    {
        VtlArray {
            data: self.data.map(f),
        }
    }

    /// Borrows each element and returns an array of references with the same
    /// size as self.
    pub const fn each_ref(&self) -> VtlArray<&T, N> {
        VtlArray {
            data: self.data.each_ref(),
        }
    }

    /// Borrows each element mutably and returns an array of mutable references
    /// with the same size as self.
    pub const fn each_mut(&mut self) -> VtlArray<&mut T, N> {
        VtlArray {
            data: self.data.each_mut(),
        }
    }

    /// Returns the raw underlying array.
    pub fn into_inner(self) -> [T; N] {
        self.data
    }
}

impl<T> From<[T; 1]> for VtlArray<T, 1> {
    fn from(a: [T; 1]) -> Self {
        Self { data: a }
    }
}

impl<T> From<[T; 2]> for VtlArray<T, 2> {
    fn from(a: [T; 2]) -> Self {
        Self { data: a }
    }
}

impl<T> From<[T; 3]> for VtlArray<T, 3> {
    fn from(a: [T; 3]) -> Self {
        Self { data: a }
    }
}

// TODO: Remove this when deriving Default for arrays is stable
impl<T, const N: usize> Default for VtlArray<T, N>
where
    T: Default,
{
    fn default() -> Self {
        Self::from_fn(|_| T::default())
    }
}

impl<T, const N: usize> Inspect for VtlArray<T, N>
where
    T: Inspect,
{
    fn inspect(&self, req: inspect::Request<'_>) {
        inspect::iter_by_index(&self.data).inspect(req)
    }
}

impl<T, const N: usize> InspectMut for VtlArray<T, N>
where
    T: InspectMut,
{
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        let mut resp = req.respond();
        for (i, data) in self.data.iter_mut().enumerate() {
            resp.field_mut(&i.to_string(), data);
        }
    }
}

impl<T, V: Into<Vtl>, const N: usize> Index<V> for VtlArray<T, N> {
    type Output = T;

    fn index(&self, index: V) -> &Self::Output {
        &self.data[index.into() as usize]
    }
}

impl<T, V: Into<Vtl>, const N: usize> IndexMut<V> for VtlArray<T, N> {
    fn index_mut(&mut self, index: V) -> &mut Self::Output {
        &mut self.data[index.into() as usize]
    }
}

impl<T, const N: usize> Deref for VtlArray<T, N> {
    type Target = [T; N];

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl<T, const N: usize> DerefMut for VtlArray<T, N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.data
    }
}

/// A set of [`Vtl`]s.
#[derive(Copy, Clone)]
pub struct VtlSet {
    bits: BitArray<u16>,
}

impl VtlSet {
    /// Creates a new empty set.
    pub fn new() -> Self {
        Self {
            bits: BitArray::new(0),
        }
    }

    /// Adds a [`Vtl`] to the set.
    pub fn set(&mut self, vtl: Vtl) {
        self.bits.set(vtl as usize, true);
    }

    /// Removes a [`Vtl`] from the set.
    pub fn clear(&mut self, vtl: Vtl) {
        self.bits.set(vtl as usize, false);
    }

    /// Returns true if any [`Vtl`] in the set is higher than `vtl`.
    pub fn is_higher_vtl_set_than(&self, vtl: Vtl) -> bool {
        self.highest_set() > Some(vtl)
    }

    /// Returns the highest set [`Vtl`] in the set, if any.
    pub fn highest_set(&self) -> Option<Vtl> {
        Some(Vtl::try_from(self.bits.last_one()? as u8).unwrap())
    }

    /// Returns true if the given [`Vtl`] is set.
    pub fn is_set<V: Into<Vtl>>(&self, vtl: V) -> bool {
        self.bits[vtl.into() as usize]
    }

    /// Returns true if the given [`Vtl`] is not set.
    pub fn is_clear<V: Into<Vtl>>(&self, vtl: V) -> bool {
        !self.is_set(vtl)
    }

    /// Returns an iterator over the set [`Vtl`]s, in order from highest to lowest.
    pub fn iter_highest_first(&self) -> impl Iterator<Item = Vtl> + '_ {
        self.bits
            .iter_ones()
            .rev()
            .map(|i| Vtl::try_from(i as u8).unwrap())
    }

    /// Sets the given [`Vtl`] in the set and returns self.
    pub fn with_vtl(mut self, vtl: Vtl) -> Self {
        self.set(vtl);
        self
    }
}

impl Inspect for VtlSet {
    fn inspect(&self, req: inspect::Request<'_>) {
        inspect::iter_by_index(self.bits.iter().map(|v| *v)).inspect(req)
    }
}

impl From<u16> for VtlSet {
    fn from(bits: u16) -> Self {
        VtlSet {
            bits: BitArray::new(bits),
        }
    }
}

impl From<VtlSet> for u16 {
    fn from(set: VtlSet) -> Self {
        set.bits.into_inner()
    }
}

#[cfg(test)]
mod tests {
    use super::VtlArray;
    use super::VtlSet;
    use hvdef::Vtl;
    use test_with_tracing::test;

    #[test]
    fn highest_vtl_matches_reverse_iteration() {
        for bits in 0..8 {
            let set = VtlSet::from(bits);
            assert_eq!(set.highest_set(), set.iter_highest_first().next());
        }
    }

    #[test]
    fn test_vtlset() {
        let mut set = VtlSet::new();
        assert_eq!(set.highest_set(), None);
        set.set(Vtl::Vtl0);
        assert_eq!(set.highest_set(), Some(Vtl::Vtl0));
        set.set(Vtl::Vtl2);
        assert_eq!(set.highest_set(), Some(Vtl::Vtl2));

        {
            let mut iter = set.iter_highest_first();
            assert_eq!(iter.next(), Some(Vtl::Vtl2));
            assert_eq!(iter.next(), Some(Vtl::Vtl0));
            assert_eq!(iter.next(), None);
        }

        assert!(!set.is_higher_vtl_set_than(Vtl::Vtl2));
        assert!(set.is_higher_vtl_set_than(Vtl::Vtl1));
        assert!(set.is_higher_vtl_set_than(Vtl::Vtl0));

        set.clear(Vtl::Vtl2);
        assert!(!set.is_higher_vtl_set_than(Vtl::Vtl0));
    }

    // Test: Mutate separate VTL slots through indexing, array borrowing, and per-element references, then map their values.
    // Expected: Slot identity and order survive every operation, with no mutation leaking into another VTL.
    #[test]
    fn vtl_array_preserves_slot_identity_through_borrows_and_mapping() {
        let mut values = VtlArray::<u32, 3>::new(9);
        values[Vtl::Vtl1] = 17;
        *values.get_mut(2).unwrap() = 21;
        let borrowed: &[u32; 3] = &values;
        assert_eq!(borrowed, &[9, 17, 21]);
        assert_eq!(
            values.each_ref().map(|value| *value).into_inner(),
            [9, 17, 21]
        );
        let mut references = values.each_mut();
        *references[Vtl::Vtl0] = 30;
        *references[Vtl::Vtl2] = 42;
        assert_eq!(values[Vtl::Vtl1], 17);
        assert_eq!(values.map(|value| value + 1).into_inner(), [31, 18, 43]);

        let mut visited = Vec::new();
        let values = VtlArray::<String, 3>::from_fn(|vtl| {
            visited.push(vtl);
            format!("slot{}", vtl as u8)
        });
        assert_eq!(visited, [Vtl::Vtl0, Vtl::Vtl1, Vtl::Vtl2]);
        assert_eq!(values.into_inner(), ["slot0", "slot1", "slot2"]);
        assert_eq!(VtlArray::from([11]).into_inner(), [11]);
        assert_eq!(VtlArray::from([11, 22]).into_inner(), [11, 22]);
        assert_eq!(VtlArray::from([11, 22, 33]).into_inner(), [11, 22, 33]);
        let mut defaults = VtlArray::<String, 2>::default();
        defaults[Vtl::Vtl0].push_str("first");
        assert_eq!(defaults.into_inner(), ["first", ""]);
    }

    // Test: Construct shorter arrays and consume non-Copy values through mapping.
    // Expected: Closures see exactly the available VTLs; clones own separate slots.
    #[test]
    fn vtl_array_short_shapes_and_owned_mapping() {
        let mut visited = Vec::new();
        let one = VtlArray::<_, 1>::from_fn(|vtl| {
            visited.push(vtl);
            String::from("first")
        });
        assert_eq!(visited, [Vtl::Vtl0]);
        assert_eq!(one.into_inner(), ["first"]);
        visited.clear();
        let mut two = VtlArray::<_, 2>::from_fn(|vtl| {
            visited.push(vtl);
            match vtl {
                Vtl::Vtl0 => String::from("lower"),
                Vtl::Vtl1 => String::from("upper"),
                Vtl::Vtl2 => panic!("a two-slot array has no VTL2"),
            }
        });
        assert_eq!(visited, [Vtl::Vtl0, Vtl::Vtl1]);
        let original = two.clone();
        two[Vtl::Vtl1].push('!');
        assert_eq!(original.into_inner(), ["lower", "upper"]);
        let mut mapped = Vec::new();
        let lengths = two.map(|value| {
            mapped.push(value.clone());
            value.len()
        });
        assert_eq!(mapped, ["lower", "upper!"]);
        assert_eq!(lengths.into_inner(), [5, 6]);
    }

    // Test: Inspect each array slot and update one through the public interface.
    // Expected: Numeric paths retain VTL identity; bad values/paths change no slot.
    #[test]
    fn vtl_array_inspection_and_updates_preserve_other_slots() {
        use std::future::Future;
        use std::task::Context;
        use std::task::Poll;
        use std::task::Waker;

        let mut values = VtlArray::from([11u32, 22, 33]);
        let inspect::Node::Dir(entries) = inspect::inspect("", &values).results() else {
            panic!("expected an array directory");
        };
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            ["0", "1", "2"]
        );
        assert_eq!(
            entries
                .into_iter()
                .map(|entry| entry.node)
                .collect::<Vec<_>>(),
            [11u64, 22, 33].map(|value| inspect::Node::Value(inspect::Value::new(value)))
        );

        let mut cx = Context::from_waker(Waker::noop());
        let mut update = std::pin::pin!(inspect::update("1", "99", &mut values));
        assert_eq!(
            update.as_mut().poll(&mut cx),
            Poll::Ready(Ok(inspect::Value::new(99u64)))
        );
        assert_eq!(values.clone().into_inner(), [11, 99, 33]);
        assert_eq!(
            inspect::inspect("1", &mut values).results(),
            inspect::Node::Value(inspect::Value::new(99u64))
        );
        let mut update = std::pin::pin!(inspect::update("1", "invalid", &mut values));
        assert!(matches!(
            update.as_mut().poll(&mut cx),
            Poll::Ready(Err(inspect::Error::Update(_)))
        ));
        let mut update = std::pin::pin!(inspect::update("3", "44", &mut values));
        assert_eq!(
            update.as_mut().poll(&mut cx),
            Poll::Ready(Err(inspect::Error::NotFound))
        );
        assert_eq!(values.into_inner(), [11, 99, 33]);
    }

    // Test: Inspect a sparse VTL set, including the full raw storage width.
    // Expected: All sixteen named bits are visible; raw reserved bits survive.
    #[test]
    fn vtl_set_inspection_preserves_raw_width() {
        let set = VtlSet::from(0x8005);
        let inspect::Node::Dir(entries) = inspect::inspect("", &set).results() else {
            panic!("expected a bit directory");
        };
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            [
                "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14",
                "15"
            ]
        );
        assert_eq!(
            entries
                .into_iter()
                .map(|entry| entry.node)
                .collect::<Vec<_>>(),
            [
                true, false, true, false, false, false, false, false, false, false, false, false,
                false, false, false, true
            ]
            .map(|value| inspect::Node::Value(inspect::Value::new(value)))
        );
        assert_eq!(u16::from(set), 0x8005);
    }

    // Test: Reject array construction outside the documented one-to-three slots.
    // Expected: Both constructors and Default panic before accepting invalid shapes.
    #[test]
    fn vtl_array_invalid_shapes_are_rejected() {
        fn reject<const N: usize>() {
            assert!(std::panic::catch_unwind(|| VtlArray::<u8, N>::new(0)).is_err());
            assert!(std::panic::catch_unwind(VtlArray::<u8, N>::default).is_err());
            let called = std::cell::Cell::new(false);
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    VtlArray::<u8, N>::from_fn(|_| {
                        called.set(true);
                        0
                    })
                }))
                .is_err()
            );
            assert!(!called.get());
        }
        reject::<0>();
        reject::<4>();
    }

    // Test: Enumerate every valid three-VTL membership mask and clear each VTL independently.
    // Expected: Membership, highest-first order, higher-VTL queries, raw masks, and idempotent updates match the explicit state table.
    #[test]
    fn vtl_membership_matches_all_eight_states() {
        let states: [(u16, &[Vtl]); 8] = [
            (0, &[]),
            (1, &[Vtl::Vtl0]),
            (2, &[Vtl::Vtl1]),
            (3, &[Vtl::Vtl1, Vtl::Vtl0]),
            (4, &[Vtl::Vtl2]),
            (5, &[Vtl::Vtl2, Vtl::Vtl0]),
            (6, &[Vtl::Vtl2, Vtl::Vtl1]),
            (7, &[Vtl::Vtl2, Vtl::Vtl1, Vtl::Vtl0]),
        ];
        for (bits, expected) in states {
            let set = VtlSet::from(bits);
            assert_eq!(u16::from(set), bits);
            assert_eq!(set.iter_highest_first().collect::<Vec<_>>(), expected);
            assert_eq!(set.highest_set(), expected.first().copied());
            for vtl in [Vtl::Vtl0, Vtl::Vtl1, Vtl::Vtl2] {
                assert_eq!(set.is_set(vtl), expected.contains(&vtl));
                assert_eq!(set.is_clear(vtl), !expected.contains(&vtl));
                assert_eq!(
                    set.is_higher_vtl_set_than(vtl),
                    expected.iter().any(|&member| member > vtl)
                );
                let mut changed = set.with_vtl(vtl).with_vtl(vtl);
                assert_eq!(u16::from(changed), bits | (1 << vtl as u8));
                changed.clear(vtl);
                changed.clear(vtl);
                assert_eq!(u16::from(changed), bits & !(1 << vtl as u8));
            }
        }
    }
}
