// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Wire compatibility, ownership, and codec validation unit tests.

use super::*;
use crate::SerializedMessage;
use crate::encoding::BytesField;
use crate::encoding::Fixed32Field;
use crate::encoding::Fixed64Field;
use crate::encoding::ResourceField;
use crate::encoding::SignedVarintField;
use crate::encoding::VarintField;
use crate::merge;
use alloc::boxed::Box;
use core::num::*;
use test_with_tracing::test;

fn assert_source_err<T: core::fmt::Debug>(result: crate::Result<T>, expected: &str) {
    let err = result.unwrap_err();
    assert_eq!(err.source().unwrap().to_string(), expected);
}

// Test: Decode map entries with omitted, unknown, and duplicate keys.
// Expected: Missing fields default, unknowns skip, and last key wins.
#[test]
fn map_entries_follow_protobuf_merge_rules() {
    let bytes = [
        0x0a, 0, // Empty entry: default key and value.
        0x0a, 2, 0x08, 7, // Key only.
        0x0a, 4, 0x10, 9, 0x18, 1, // Value and an unknown field.
        0x0a, 4, 0x08, 7, 0x10, 11, // Replace key 7.
    ];
    let (map,): (BTreeMap<u32, u32>,) = decode(&bytes).unwrap();
    assert_eq!(map, BTreeMap::from([(0, 9), (7, 11)]));
    let nested = (vec![map.clone(), BTreeMap::new()],);
    assert_eq!(
        decode::<(Vec<BTreeMap<u32, u32>>,)>(&encode(nested.clone())).unwrap(),
        nested
    );
    assert_source_err(
        decode::<(BTreeMap<u32, u32>,)>(&[0x0a, 1, 0x08]),
        "eof parsing a varint",
    );
}

// Test: Deserialize nonzero scalar fields and lists across integer widths.
// Expected: Nonzero values round-trip; missing and zero inputs fail.
#[test]
fn nonzero_numbers_reject_zero_in_fields_and_lists() {
    macro_rules! check {
        ($($nz:ty => $prim:ty),* $(,)?) => {$({
            let one = <$nz>::new(1).unwrap();
            assert_eq!(decode::<($nz,)>(&encode((one,))).unwrap().0, one);
            assert_eq!(
                decode::<(Vec<$nz>,)>(&encode((vec![one, one],))).unwrap().0,
                [one, one]
            );
            assert_source_err(decode::<($nz,)>(&[]), "value must be non-zero");
            assert_source_err(
                decode::<($nz,)>(&encode((Some(0 as $prim),))),
                "value must be non-zero",
            );
            assert_source_err(
                decode::<(Vec<$nz>,)>(&encode((vec![1 as $prim, 0],))),
                "value must be non-zero",
            );
        })*};
    }
    check!(
        NonZeroU8 => u8, NonZeroU16 => u16, NonZeroU32 => u32,
        NonZeroU64 => u64, NonZeroUsize => usize,
        NonZeroI8 => i8, NonZeroI16 => i16, NonZeroI32 => i32,
        NonZeroI64 => i64, NonZeroIsize => isize,
    );
}

// Test: Merge boxed messages and serialize nested boxed collections.
// Expected: Boxes match unboxed wire bytes and retain absent fields.
#[test]
fn boxed_messages_merge_without_losing_existing_fields() {
    let boxed = Box::new((7u32, String::from("retained")));
    let wire = encode(boxed.clone());
    assert_eq!(wire, encode((7u32, "retained")));
    let decoded: Box<(u32, String)> = decode(&wire).unwrap();
    assert_eq!(
        *merge(decoded, &encode((11u32, ""))).unwrap(),
        (11, String::from("retained"))
    );
    let nested = (vec![Box::new(vec![1u32, 2]), Box::new(Vec::new())],);
    assert_eq!(
        decode::<(Vec<Box<Vec<u32>>>,)>(&encode(nested.clone())).unwrap(),
        nested
    );
    let (empty,): (Box<String>,) = decode(&[]).unwrap();
    assert!(empty.is_empty());
}

// Test: Transfer resource fields and reject missing or overflowing values.
// Expected: Valid resources round-trip; missing and narrow failures report.
#[test]
fn resource_fields_validate_presence_and_conversion() {
    #[derive(Protobuf, Debug, PartialEq, Eq)]
    #[mesh(resource = "u32")]
    struct Resource(#[mesh(encoding = "ResourceField<u32>")] u32);
    #[derive(Protobuf, Debug)]
    #[mesh(resource = "u32")]
    struct Narrow(#[mesh(encoding = "ResourceField<u8>")] u8);

    let wire = SerializedMessage::<u32>::from_message((vec![Resource(7), Resource(9)],));
    assert_eq!(
        wire.into_message::<(Vec<Resource>,)>().unwrap().0,
        [Resource(7), Resource(9)]
    );
    assert_source_err(
        SerializedMessage::<u32>::default().into_message::<Resource>(),
        "missing resource",
    );
    let err = SerializedMessage::<u32>::from_message(Resource(256))
        .into_message::<Narrow>()
        .unwrap_err();
    assert!(
        err.source()
            .unwrap()
            .to_string()
            .contains("out of range integral type conversion"),
        "unexpected error: {err:?}"
    );
}

#[derive(Debug, Protobuf)]
struct BorrowedCow<'a>(
    #[mesh(encoding = "BorrowedCowField")] Cow<'a, str>,
    #[mesh(encoding = "BorrowedCowField")] Cow<'a, [u8]>,
);

#[derive(Debug, Protobuf)]
struct OwnedCow<'a>(
    #[mesh(encoding = "OwningCowField")] Cow<'a, str>,
    #[mesh(encoding = "OwningCowField")] Cow<'a, [u8]>,
);

// Test: Decode absent Cow fields and encode borrowed and owned variants.
// Expected: Defaults are empty, wire bytes match, and bad UTF-8 fails.
#[test]
fn cow_fields_preserve_content_across_ownership_modes() {
    let empty: BorrowedCow<'_> = decode(&[]).unwrap();
    assert!(empty.0.is_empty() && empty.1.is_empty());
    let empty: OwnedCow<'_> = decode(&[]).unwrap();
    assert!(empty.0.is_empty() && empty.1.is_empty());
    let expected = encode(("ab", vec![0u8, 0xff]));
    assert_eq!(
        encode(BorrowedCow(Cow::Borrowed("ab"), Cow::Borrowed(&[0, 0xff]))),
        expected
    );
    assert_eq!(
        encode(OwnedCow(Cow::Owned("ab".into()), Cow::Owned(vec![0, 0xff]))),
        expected
    );
    let bad_utf8 = [0x0a, 1, 0xff];
    assert_source_err(decode::<BorrowedCow<'_>>(&bad_utf8), "invalid UTF-8 string");
    assert_source_err(decode::<OwnedCow<'_>>(&bad_utf8), "invalid UTF-8 string");
}

// Test: Decode empty nested messages and merge into an existing Option.
// Expected: New values default; empty updates retain existing fields.
#[test]
fn nested_empty_messages_default_without_erasing_merged_values() {
    type Nested = (Option<(String, u32)>,);
    assert_eq!(
        decode::<Nested>(&[0x0a, 0]).unwrap(),
        (Some((String::new(), 0)),)
    );
    assert_eq!(
        merge((Some((String::from("retained"), 17u32)),), &[0x0a, 0]).unwrap(),
        (Some((String::from("retained"), 17)),)
    );
    assert_source_err(
        decode::<(Option<(String, NonZeroU32)>,)>(&[0x0a, 0]),
        "value must be non-zero",
    );
}

#[derive(Protobuf, Debug, PartialEq, Eq)]
struct ExplicitNumbers(
    #[mesh(encoding = "VarintField")] Wrapping<u64>,
    #[mesh(encoding = "SignedVarintField")] Wrapping<i64>,
    #[mesh(encoding = "SignedVarintField")] char,
    #[mesh(encoding = "SignedVarintField")] bool,
    #[mesh(encoding = "Fixed32Field")] i32,
    #[mesh(encoding = "Fixed64Field")] i64,
);

// Test: Round-trip explicit numeric codecs at boundary and default values.
// Expected: Full-width boundaries and defaults preserve exact values.
#[test]
fn explicit_numeric_codecs_preserve_boundary_and_default_values() {
    let expected = ExplicitNumbers(
        Wrapping(u64::MAX),
        Wrapping(i64::MIN),
        '\u{10ffff}',
        true,
        i32::MIN,
        i64::MIN,
    );
    let wire = encode(ExplicitNumbers(
        Wrapping(u64::MAX),
        Wrapping(i64::MIN),
        '\u{10ffff}',
        true,
        i32::MIN,
        i64::MIN,
    ));
    assert_eq!(decode::<ExplicitNumbers>(&wire).unwrap(), expected);
    assert_eq!(
        decode::<ExplicitNumbers>(&[]).unwrap(),
        ExplicitNumbers(Wrapping(0), Wrapping(0), '\0', false, 0, 0)
    );
}

// Test: Decode signed-varint Unicode scalars and nonzero booleans.
// Expected: Invalid code points fail with InvalidUtf32; nonzero is true.
#[test]
fn explicit_signed_varint_validates_scalars_and_booleans() {
    for invalid in [-1i64, 0xd800, 0xdfff, 0x110000] {
        assert_source_err(
            decode::<ExplicitNumbers>(&encode((0u64, 0i64, invalid))),
            "invalid UTF-32 character",
        );
    }
    let decoded: ExplicitNumbers = decode(&encode((0u64, 0i64, 0i64, -7i64))).unwrap();
    assert!(decoded.3);
}

// Test: Decode a borrowed byte slice from valid, absent, and bad wire data.
// Expected: Bytes survive without copying; wrong wire types fail cleanly.
#[test]
fn borrowed_byte_fields_follow_wire_type_and_default_rules() {
    #[derive(Protobuf, Debug, PartialEq, Eq)]
    struct Bytes<'a>(#[mesh(encoding = "BytesField")] &'a [u8]);
    let value = Bytes(&[0, 0x7f, 0xff]);
    let encoded = encode(value);
    assert_eq!(encoded, [0x0a, 3, 0, 0x7f, 0xff]);
    assert_eq!(
        decode::<Bytes<'_>>(&encoded).unwrap(),
        Bytes(&[0, 0x7f, 0xff])
    );
    assert_eq!(decode::<Bytes<'_>>(&[]).unwrap(), Bytes(&[]));
    assert_source_err(decode::<Bytes<'_>>(&[0x08, 1]), "expected a byte array");
}

#[derive(Debug)]
struct TrackedResource(Arc<core::sync::atomic::AtomicUsize>);

impl Drop for TrackedResource {
    fn drop(&mut self) {
        self.0.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    }
}

#[derive(Protobuf)]
#[mesh(resource = "TrackedResource")]
struct TrackedWire(
    #[mesh(encoding = "ResourceField<TrackedResource>")] TrackedResource,
    Option<u32>,
);

#[derive(Debug, Protobuf)]
#[mesh(resource = "TrackedResource")]
struct TrackedRequired(
    #[mesh(encoding = "ResourceField<TrackedResource>")] TrackedResource,
    NonZeroU32,
);

// Test: Fail decoding after transferring a resource before completion.
// Expected: Each failure path drops the transferred resource exactly once.
#[test]
fn partially_decoded_messages_release_resources() {
    use core::sync::atomic::AtomicUsize;
    use core::sync::atomic::Ordering;

    for required in [None, Some(0)] {
        let drops = Arc::new(AtomicUsize::new(0));
        let wire = SerializedMessage::<TrackedResource>::from_message(TrackedWire(
            TrackedResource(drops.clone()),
            required,
        ));
        let err = wire.into_message::<TrackedRequired>().unwrap_err();
        assert_eq!(err.source().unwrap().to_string(), "value must be non-zero");
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }
}

// Test: Default a derived message into empty and pre-populated storage.
// Expected: Field defaults match empty message decoding in both cases.
#[test]
fn field_defaults_match_empty_message_decoding() {
    #[derive(Protobuf, Debug, PartialEq, Eq)]
    struct Value(String, u32, Box<u32>);
    type Encoding = <Value as crate::DefaultEncoding>::Encoding;

    crate::inplace_none!(value: Value);
    <Encoding as FieldDecode<'_, Value, NoResources>>::default_field(&mut value).unwrap();
    assert_eq!(value.take().unwrap(), decode::<Value>(&[]).unwrap());
    value.set(Value("old".into(), 17, Box::new(23)));
    <Encoding as FieldDecode<'_, Value, NoResources>>::default_field(&mut value).unwrap();
    assert_eq!(
        value.take().unwrap(),
        Value(String::new(), 0, Box::default())
    );
}

// Test: Fail default construction on empty and pre-owned inplace storage.
// Expected: Storage clears on failure and existing ownership is released.
#[test]
fn failed_field_defaults_clean_up_initialized_fields() {
    #[derive(Protobuf)]
    struct Required(String, NonZeroU32, Arc<String>);
    type Encoding = <Required as crate::DefaultEncoding>::Encoding;

    crate::inplace_none!(value: Required);
    let err = <Encoding as FieldDecode<'_, Required, NoResources>>::default_field(&mut value)
        .unwrap_err();
    assert_eq!(err.source().unwrap().to_string(), "value must be non-zero");
    assert!(value.is_none());
    let tail = Arc::new(String::from("owned"));
    value.set(Required(
        "old".into(),
        NonZeroU32::new(1).unwrap(),
        tail.clone(),
    ));
    let err = <Encoding as FieldDecode<'_, Required, NoResources>>::default_field(&mut value)
        .unwrap_err();
    assert_eq!(err.source().unwrap().to_string(), "value must be non-zero");
    drop(value);
    assert_eq!(Arc::strong_count(&tail), 1);
}

// Test: Decode known fields with wire types that mismatch their schema.
// Expected: Each failure reports the specific expected wire-type error.
#[test]
fn mismatched_wire_types_report_the_expected_payload_kind() {
    let bytes = [0x0a, 0];
    let varint = [0x08, 1];
    for (error, expected) in [
        (decode::<(u32,)>(&bytes).unwrap_err(), "expected a varint"),
        (decode::<(f32,)>(&varint).unwrap_err(), "expected a fixed32"),
        (decode::<(f64,)>(&varint).unwrap_err(), "expected a fixed64"),
        (
            decode::<(String,)>(&varint).unwrap_err(),
            "expected a byte array",
        ),
        (
            decode::<((u32,),)>(&varint).unwrap_err(),
            "expected a message",
        ),
    ] {
        assert_eq!(error.source().unwrap().to_string(), expected);
        assert!(!error.to_string().is_empty());
    }
}

// Test: Merge an Arc field with a live alias and round-trip Arc lists.
// Expected: Updates preserve the live alias and empty Arc elements survive.
#[test]
fn shared_fields_merge_without_changing_live_aliases() {
    let original = Arc::new(String::from("old"));
    let updated = merge((original.clone(),), &encode(("new",))).unwrap();
    assert_eq!(updated.0.as_str(), "new");
    assert_eq!(original.as_str(), "old");
    let (empty,): (Arc<String>,) = decode(&[]).unwrap();
    assert!(empty.is_empty());
    let nested = (vec![Arc::new(vec![1u32, 2]), Arc::new(Vec::new())],);
    assert_eq!(
        decode::<(Vec<Arc<Vec<u32>>>,)>(&encode(nested.clone())).unwrap(),
        nested
    );
}
