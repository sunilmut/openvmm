// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for UEFI secure-boot signature list parsing and serialization.

use super::OWNER;
use super::OWNER_BYTES;
use crate::ParsedNvramEntry;
use crate::parse_nvram_entry;
use crate::signature_list::*;
use std::borrow::Cow;
use uefi_specs::uefi::nvram::signature_list::EFI_CERT_SHA256_GUID;
use uefi_specs::uefi::nvram::signature_list::EFI_CERT_X509_GUID;
use uefi_specs::uefi::nvram::signature_list::EFI_SIGNATURE_DATA;
use zerocopy::IntoBytes;

// Frame reference signature-list bytes independently of the serializer.
fn wire(kind: guid::Guid, signature_size: u32, payload: &[u8]) -> Vec<u8> {
    let mut bytes = kind.as_bytes().to_vec();
    bytes.extend(u32::try_from(28 + payload.len()).unwrap().to_le_bytes());
    bytes.extend(0u32.to_le_bytes());
    bytes.extend(signature_size.to_le_bytes());
    bytes.extend(payload);
    bytes
}

fn sample_mixed_sig_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    SignatureList::Sha256(vec![
        SignatureData::new_sha256(OWNER, Cow::Owned([1; 32])),
        SignatureData::new_sha256(OWNER, Cow::Owned([2; 32])),
    ])
    .extend_as_spec_signature_list(&mut bytes);
    SignatureList::X509(SignatureData::new_x509(
        OWNER,
        Cow::Borrowed(b"certificate blob"),
    ))
    .extend_as_spec_signature_list(&mut bytes);
    bytes
}

fn build_append_fixture() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let digest = std::array::from_fn::<_, 32, _>(|i| i as u8);
    let new_digest = std::array::from_fn::<_, 32, _>(|i| 255 - i as u8);
    let cert = b"\x30\x03\x00\xff\x80";
    let existing_digest = [OWNER_BYTES.as_slice(), &digest].concat();
    let existing_cert = [OWNER_BYTES.as_slice(), cert].concat();
    let mut existing = wire(EFI_CERT_SHA256_GUID, 48, &existing_digest);
    existing.extend(wire(EFI_CERT_X509_GUID, 21, &existing_cert));

    let new_payload = [OWNER_BYTES.as_slice(), &new_digest].concat();
    let peer_digest = [&[0u8; 16][..], &digest].concat();
    let incoming_payload = [existing_digest, new_payload.clone(), peer_digest.clone()].concat();
    let peer_cert = [&[0u8; 16][..], cert].concat();
    let mut incoming = wire(EFI_CERT_SHA256_GUID, 48, &incoming_payload);
    incoming.extend(wire(EFI_CERT_X509_GUID, 21, &existing_cert));
    incoming.extend(wire(EFI_CERT_X509_GUID, 21, &peer_cert));

    let mut expected = existing.clone();
    expected.extend(wire(
        EFI_CERT_SHA256_GUID,
        48,
        &[new_payload, peer_digest].concat(),
    ));
    expected.extend(wire(EFI_CERT_X509_GUID, 21, &peer_cert));
    (existing, incoming, expected)
}

// Test: Parse every recognized secure-boot variable from a digest list.
// Expected: Each name dispatches to SHA-256 with exact owner and digest.
#[test]
fn secure_boot_names_preserve_signature_owner_and_digest() {
    let payload = [OWNER.as_bytes(), &[0x5a; 32]].concat();
    let bytes = wire(EFI_CERT_SHA256_GUID, 48, &payload);
    let expected = [SignatureList::Sha256(vec![SignatureData::new_sha256(
        OWNER,
        Cow::Borrowed(&[0x5a; 32]),
    )])];
    for name in ["KEK", "db", "dbx", "PK", "dbDefault", "MokList", "MokListX"] {
        let ParsedNvramEntry::SignatureList(lists) = parse_nvram_entry(name, &bytes).unwrap()
        else {
            panic!("expected signature variable {name}");
        };
        assert_eq!(lists, expected);
    }
}

// Test: Collect duplicate digests/certs with equal and distinct owners.
// Expected: Exact duplicates collapse while distinct owners/payloads remain.
#[test]
fn signature_set_deduplicates_by_owner_and_payload() {
    let other = guid::guid!("10213243-5465-7687-98a9-bacbdcedfe0f");
    let mut bytes = Vec::new();
    for owner in [OWNER, OWNER, other] {
        SignatureList::Sha256(vec![SignatureData::new_sha256(owner, Cow::Owned([1; 32]))])
            .extend_as_spec_signature_list(&mut bytes);
        SignatureList::X509(SignatureData::new_x509(owner, Cow::Borrowed(b"cert blob")))
            .extend_as_spec_signature_list(&mut bytes);
    }
    let set = ParseSignatureLists::new(&bytes)
        .collect_signature_set()
        .unwrap();
    assert_eq!(set.len(), 4);
    for owner in [OWNER, other] {
        let hdr = EFI_SIGNATURE_DATA {
            signature_owner: owner,
        };
        assert!(set.contains(&(hdr, Cow::Borrowed(&[1; 32][..]))));
        assert!(set.contains(&(hdr, Cow::Borrowed(&b"cert blob"[..]))));
    }
}

// Test: Filter signature payloads selectively, then reject all signatures.
// Expected: Only matching digests stay; rejected certs/empty lists vanish.
#[test]
fn payload_filter_removes_empty_signature_lists() {
    let bytes = sample_mixed_sig_bytes();
    let lists = ParseSignatureLists::new(&bytes)
        .collect_signature_lists(|_, data| match data {
            SignatureDataPayload::Sha256(digest) => *digest == [2; 32],
            SignatureDataPayload::X509(cert) => {
                assert_eq!(cert, b"certificate blob");
                false
            }
        })
        .unwrap();
    let expected = [SignatureList::Sha256(vec![SignatureData::new_sha256(
        OWNER,
        Cow::Owned([2; 32]),
    )])];
    assert_eq!(lists, expected);
    assert!(
        ParseSignatureLists::new(&bytes)
            .collect_signature_lists(|_, _| false)
            .unwrap()
            .is_empty()
    );
}

// Test: Parse truncated signature-list framing and unsupported type GUIDs.
// Expected: InvalidHeader, TruncatedData, and UnsupportedSignatureType fire.
#[test]
fn malformed_signature_framing_has_typed_errors() {
    let bytes = wire(EFI_CERT_SHA256_GUID, 48, &[0; 48]);
    for length in 1..28 {
        assert!(matches!(
            ParseSignatureLists::new(&bytes[..length]).collect_signature_lists(|_, _| true),
            Err(ParseError::InvalidHeader)
        ));
    }
    assert!(matches!(
        ParseSignatureLists::new(&bytes[..bytes.len() - 1]).collect_signature_lists(|_, _| true),
        Err(ParseError::TruncatedData)
    ));
    let bytes = wire(guid::Guid::ZERO, 48, &[]);
    assert!(matches!(
        ParseSignatureLists::new(&bytes).collect_signature_lists(|_, _| true),
        Err(ParseError::UnsupportedSignatureType(guid::Guid::ZERO))
    ));
}

// Test: Parse digest/cert lists with bad entry sizes or short owner headers.
// Expected: SHA-256 and X509 errors identify each invalid payload boundary.
#[test]
fn malformed_signature_entries_have_typed_errors() {
    let bytes = wire(EFI_CERT_SHA256_GUID, 47, &[0; 48]);
    assert!(matches!(
        ParseSignatureLists::new(&bytes).collect_signature_lists(|_, _| true),
        Err(ParseError::Sha256InvalidSigSize(47))
    ));
    let bytes = wire(EFI_CERT_SHA256_GUID, 48, &[0; 47]);
    assert!(matches!(
        ParseSignatureLists::new(&bytes).collect_signature_lists(|_, _| true),
        Err(ParseError::Sha256TruncatedData)
    ));
    let bytes = wire(EFI_CERT_X509_GUID, 17, &[0; 16]);
    assert!(matches!(
        ParseSignatureLists::new(&bytes).collect_signature_lists(|_, _| true),
        Err(ParseError::X509InvalidSigSize(17, 16))
    ));
    let bytes = wire(EFI_CERT_X509_GUID, 15, &[0; 15]);
    assert!(matches!(
        ParseSignatureLists::new(&bytes).collect_signature_lists(|_, _| true),
        Err(ParseError::X509InvalidHeader)
    ));
}

// IGNORED: The list parser subtracts the header size without checking the
//       declared list size first; a zero-sized list panics on underflow.
//
// Test: Declare a signature list smaller than its mandatory 28-byte header.
// Expected: Every undersized list returns an error instead of panicking.
#[test]
#[ignore = "product bug: undersized signature lists underflow during header subtraction"]
fn undersized_signature_list_is_rejected_without_panicking() {
    for size in 0..28u32 {
        let mut bytes = wire(EFI_CERT_SHA256_GUID, 48, &[]);
        bytes[16..20].copy_from_slice(&size.to_le_bytes());
        assert!(
            ParseSignatureLists::new(&bytes)
                .collect_signature_lists(|_, _| true)
                .is_err()
        );
    }
}

// IGNORED: The collector unwraps the first certificate unconditionally; an
//       empty X509 list panics instead of returning a parse error.
//
// Test: Collect an X509 list with no owner or certificate entry.
// Expected: The malformed list returns an error instead of panicking.
#[test]
#[ignore = "product bug: empty X509 lists unwrap a nonexistent first certificate"]
fn empty_x509_list_is_rejected_without_panicking() {
    let bytes = wire(EFI_CERT_X509_GUID, 0, &[]);
    assert!(
        ParseSignatureLists::new(&bytes)
            .collect_signature_lists(|_, _| true)
            .is_err()
    );
}

fn assert_tail_parse_error(bytes: &[u8], kind: &str) {
    let check = |err: ParseError| match kind {
        "header" => matches!(err, ParseError::InvalidHeader),
        "truncated" => matches!(err, ParseError::TruncatedData),
        "sha256" => matches!(err, ParseError::Sha256TruncatedData),
        _ => unreachable!(),
    };
    for keep in [false, true] {
        let err = ParseSignatureLists::new(bytes)
            .collect_signature_lists(|_, _| keep)
            .unwrap_err();
        assert!(check(err));
    }
    let set_err = ParseSignatureLists::new(bytes)
        .collect_signature_set()
        .unwrap_err();
    assert!(check(set_err));
    let Err(crate::ParseError::SignatureList(err)) = parse_nvram_entry("dbx", bytes) else {
        panic!("expected SignatureList error");
    };
    assert!(check(err));
}

// Test: Append a short header, truncated list, or partial digest after valid
//       signatures.
// Expected: Both collectors and dbx dispatch return the exact tail ParseError,
//       even when a filter drops every valid entry.
#[test]
fn malformed_tail_cannot_be_hidden_by_valid_signatures_or_filters() {
    let payload = [OWNER.as_bytes(), &[0x5a; 32]].concat();
    let prefix = wire(EFI_CERT_SHA256_GUID, 48, &payload);
    assert!(
        ParseSignatureLists::new(&prefix)
            .collect_signature_set()
            .is_ok()
    );
    let cases = [
        (vec![0xaa], "header"),
        (prefix[..prefix.len() - 1].to_vec(), "truncated"),
        (wire(EFI_CERT_SHA256_GUID, 48, &payload[..47]), "sha256"),
    ];
    for (tail, kind) in cases {
        let bytes = [prefix.as_slice(), &tail].concat();
        assert_tail_parse_error(&bytes, kind);
    }
}

// Test: Append owned and borrowed signature lists to a preexisting byte buffer.
// Expected: Prefix bytes survive and emitted framing matches independent wire
//       bytes, including mixed owners, X509 cert, and an empty digest list.
#[test]
fn serialization_matches_independent_wire_bytes_without_overwriting_prefix() {
    let digest = std::array::from_fn::<_, 32, _>(|i| i as u8);
    let reversed = std::array::from_fn::<_, 32, _>(|i| 255 - i as u8);
    let cert = b"\x30\x07\x00\xff\x12\x34\x80";
    let lists = [
        SignatureList::Sha256(vec![
            SignatureData::new_sha256(OWNER, Cow::Borrowed(&digest)),
            SignatureData::new_sha256(guid::Guid::ZERO, Cow::Owned(reversed)),
        ]),
        SignatureList::X509(SignatureData::new_x509(OWNER, Cow::Owned(cert.to_vec()))),
        SignatureList::Sha256(vec![]),
    ];
    let prefix = [0xde, 0xad, 0, 0xff];
    let mut actual = prefix.to_vec();
    for list in lists {
        list.extend_as_spec_signature_list(&mut actual);
    }
    let sha_payload = [OWNER_BYTES.as_slice(), &digest, &[0; 16], &reversed].concat();
    let cert_payload = [OWNER_BYTES.as_slice(), cert].concat();
    let expected = [
        prefix.as_slice(),
        &wire(EFI_CERT_SHA256_GUID, 48, &sha_payload),
        &wire(EFI_CERT_X509_GUID, 23, &cert_payload),
        &wire(EFI_CERT_SHA256_GUID, 48, &[]),
    ]
    .concat();
    assert_eq!(actual, expected);
}

// Test: Apply firmware append deduplication across existing and incoming lists.
// Expected: Exact owner/payload duplicates drop while same-owner new data and
//       peer-owner payloads survive in order without mutating inputs.
#[test]
fn append_filter_preserves_peer_owners_and_new_payloads() {
    let (existing, incoming, expected) = build_append_fixture();
    let (existing_before, incoming_before) = (existing.clone(), incoming.clone());
    let signatures = ParseSignatureLists::new(&existing)
        .collect_signature_set()
        .unwrap();
    let lists = ParseSignatureLists::new(&incoming)
        .collect_signature_lists(|header, payload| {
            let data: &[u8] = match payload {
                SignatureDataPayload::Sha256(data) => data,
                SignatureDataPayload::X509(data) => data,
            };
            !signatures.contains(&(header, Cow::Borrowed(data)))
        })
        .unwrap();
    let mut actual = existing.clone();
    for list in lists {
        list.extend_as_spec_signature_list(&mut actual);
    }
    assert_eq!(actual, expected);
    assert_eq!((existing, incoming), (existing_before, incoming_before));
}
