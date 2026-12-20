// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::igvm_attest::akv;
use crate::igvm_attest::cps;
use crate::igvm_attest::get::runtime_claims::*;
use crate::igvm_attest::get::*;
use crate::vmgs::*;
use serde_json::json;
use test_with_tracing::test;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

const TEST_VM_UNIQUE_ID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const TEST_RSA_EXPONENT: [u8; 3] = [1, 0, 1];
const ATTEST_REQ_TOTAL_LEN: u32 = 1251;
const ATTEST_REQ_DATA_LEN: u32 = 35;
const ATTEST_REQ_CLAIMS_LEN: u32 = 11;
const ATTEST_HEADER_LEN: usize = 32;
const ATTEST_REPORT_END: usize = ATTEST_HEADER_LEN + SNP_VM_REPORT_SIZE;
const ATTEST_DATA_END: usize = ATTEST_REPORT_END + 20;
const ATTEST_EXT_END: usize = ATTEST_DATA_END + 4;

const HW_KP_LEGACY_LEN: usize = 104;
const HW_KP_V3_LEN: usize = 128;
const HW_KP_TCB_VERSION: u64 = 0x0807_0605_0403_0201;
const KEY_PROTECTOR_LEN: usize = 2060;
const KP_SLOT_BUF_LEN: usize = 512;

const RESP_HEADER_LEN: usize = 32;
const RESP_COMMON_LEN: usize = 8;
const RESP_DATA_SIZE: u32 = 35;
const RESP_ERROR_CODE: u32 = 0x8000_0005;
const RESP_HTTP_STATUS: u32 = 503;
const FUTURE_RESP_VERSION: u32 = 0xdead_beef;
const SAMPLE_SIGNAL_WIRE: [u8; 4] = [0x25, 0, 0, 0x80];
const SAMPLE_TAIL: [u8; 3] = [0xde, 0xad, 0xbe];

const CAPABILITY_FLAG_CASES: &[([u8; 4], [bool; 5])] = &[
    ([0, 0, 0, 0], [false, false, false, false, false]),
    ([1, 0, 0, 0], [true, false, false, false, false]),
    ([2, 0, 0, 0], [false, true, false, false, false]),
    ([4, 0, 0, 0], [false, false, true, false, false]),
    ([8, 0, 0, 0], [false, false, false, true, false]),
    ([16, 0, 0, 0], [false, false, false, false, true]),
];

const SIGNAL_FLAG_CASES: &[(u32, [bool; 5])] = &[
    (0, [false, false, false, false, false]),
    (1, [true, false, false, false, false]),
    (2, [false, true, false, false, false]),
    (4, [false, false, true, false, false]),
    (8, [false, false, false, true, false]),
    (16, [false, false, false, false, false]),
    (32, [false, false, false, false, true]),
    (0x8000_0000, [false, false, false, false, false]),
];

fn vm_configuration() -> AttestationVmConfig {
    AttestationVmConfig {
        current_time: Some(1234),
        root_cert_thumbprint: "test-root".into(),
        console_enabled: true,
        interactive_console_enabled: false,
        ipmi_enabled: true,
        secure_boot: true,
        tpm_enabled: true,
        tpm_version: AttestationTpmVersion::V185,
        tpm_persisted: true,
        filtered_vpci_devices_allowed: false,
        vm_unique_id: TEST_VM_UNIQUE_ID.into(),
        vmgs_provisioner: None,
        hardware_sealing_policy: HardwareSealingPolicy::Hash,
    }
}

fn sample_cps_metadata() -> serde_json::Value {
    json!({"DiskEncryptionSettings": {"encryption_info": {
        "aes_info": {"ciphertext": "+/8="},
        "key_reference": {
            "kid": "https://example.invalid/keys/disk/1",
            "metadata": [17, null, {"enabled": true}]
        }
    }}})
}

fn sample_renewal_claims_json() -> serde_json::Value {
    json!({
        "keys": [],
        "vm-configuration": {
            "root-cert-thumbprint": "root",
            "console-enabled": false,
            "interactive-console-enabled": true,
            "ipmi-enabled": false,
            "secure-boot": false,
            "tpm-enabled": true,
            "tpm-version": "185",
            "tpm-persisted": false,
            "filtered-vpci-devices-allowed": true,
            "vmUniqueId": "vm-id",
            "vmgs-provisioner": {
                "id": TEST_VM_UNIQUE_ID,
                "signer": "did:x509:root:subject"
            },
            "hardware-sealing-policy": "signer"
        },
        "akcert": {
            "issuer": "issuer", "subject": "subject",
            "not_before": "260101000000Z", "not_after": "270101000000Z",
            "authority": "A1B2"
        }
    })
}

fn bitmap_flags(bitmap: IgvmCapabilityBitMap) -> [bool; 5] {
    [
        bitmap.error_code(),
        bitmap.retry(),
        bitmap.skip_hw_unsealing(),
        bitmap.use_rsa_aes_key_wrap_384(),
        bitmap.corim_endorsement(),
    ]
}

fn sample_v2_response_packet() -> [u8; RESP_HEADER_LEN + SAMPLE_TAIL.len()] {
    [
        35, 0, 0, 0, 2, 0, 0, 0, 5, 0, 0, 0x80, 0xf7, 1, 0, 0, 0x25, 0, 0, 0x80, 0x11, 0x22, 0x33,
        0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xde, 0xad, 0xbe,
    ]
}

fn assert_response_header_fields<T: FromBytes + IntoBytes + zerocopy::Immutable>(
    wire: &[u8],
    extract: impl FnOnce(&T) -> (u32, IgvmAttestResponseVersion, &IgvmErrorInfo),
) {
    let (header, tail) = T::read_from_prefix(wire).unwrap();
    let (data_size, version, err) = extract(&header);
    assert_eq!(tail, SAMPLE_TAIL);
    assert_eq!(data_size, RESP_DATA_SIZE);
    assert_eq!(version, IgvmAttestResponseVersion::VERSION_2);
    assert_eq!(err.error_code, RESP_ERROR_CODE);
    assert_eq!(err.http_status_code, RESP_HTTP_STATUS);
    assert_eq!(err.igvm_signal.as_bytes(), SAMPLE_SIGNAL_WIRE);
    assert_eq!(err.reserved, [0x4433_2211, 0x8877_6655, 0xccbb_aa99]);
    assert_eq!(header.as_bytes(), &wire[..RESP_HEADER_LEN]);
    assert!(T::read_from_prefix(&wire[..RESP_HEADER_LEN - 1]).is_err());
}

fn build_extended_tdx_request(claims: &[u8], report_fill: u8, caps: u32) -> Vec<u8> {
    let mut report = [0; SNP_VM_REPORT_SIZE];
    report[..TDX_VM_REPORT_SIZE].fill(report_fill);
    let req = IgvmAttestRequestBase {
        header: IgvmAttestRequestHeader::new(
            ATTEST_REQ_TOTAL_LEN,
            IgvmAttestRequestType::KEY_RELEASE_REQUEST,
            0,
        ),
        attestation_report: report,
        request_data: IgvmAttestRequestData::new(
            IgvmAttestRequestVersion::VERSION_2,
            ATTEST_REQ_DATA_LEN,
            IgvmAttestReportType::TDX_VM_REPORT,
            IgvmAttestHashType::SHA_256,
            ATTEST_REQ_CLAIMS_LEN,
        ),
    };
    let ext = IgvmAttestRequestDataExt::new(IgvmCapabilityBitMap::from(caps));
    [req.as_bytes(), ext.as_bytes(), claims].concat()
}

fn sample_legacy_hw_kp_wire(version: u8) -> [u8; HW_KP_LEGACY_LEN] {
    let mut golden = [0; HW_KP_LEGACY_LEN];
    golden[..24].copy_from_slice(&[
        version, 0, 0, 0, 104, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0, 0, 0, 0, 0, 0, 0,
    ]);
    golden[24..40].fill(0x12);
    golden[40..72].fill(0x34);
    golden[72..HW_KP_LEGACY_LEN].fill(0x56);
    golden
}

fn build_key_protector(
    dek_fills: [u8; 2],
    gsp_specs: [(u32, u8); 2],
    active_kp: u32,
) -> KeyProtector {
    KeyProtector {
        dek: dek_fills.map(|fill| DekKp {
            dek_buffer: [fill; KP_SLOT_BUF_LEN],
        }),
        gsp: gsp_specs.map(|(len, fill)| GspKp {
            gsp_length: len,
            gsp_buffer: [fill; KP_SLOT_BUF_LEN],
        }),
        active_kp,
    }
}

fn sample_key_protector_wire() -> [u8; KEY_PROTECTOR_LEN] {
    let mut golden = [0; KEY_PROTECTOR_LEN];
    golden[..KP_SLOT_BUF_LEN].fill(0x11);
    golden[KP_SLOT_BUF_LEN..2 * KP_SLOT_BUF_LEN].fill(0x22);
    golden[1028..1540].fill(0x33);
    golden[1540..1544].copy_from_slice(&(KP_SLOT_BUF_LEN as u32).to_le_bytes());
    golden[1544..2056].fill(0x44);
    golden[2056..KEY_PROTECTOR_LEN].copy_from_slice(&1u32.to_le_bytes());
    golden
}

// Test: Produce key-release claims with binary RSA parameters and VM policy.
// Expected: Output matches key role, unpadded URL-safe parameters, and legacy
//       policy names without certificate-renewal or empty user-data claims.
#[test]
fn key_release_claims_have_independent_json_contract() {
    let claims = RuntimeClaims::key_release_request_runtime_claims(
        &TEST_RSA_EXPONENT,
        &[0xfb, 0xff, 0x80, 0, 1],
        &vm_configuration(),
    );
    let expected = json!({
        "keys": [{"kid": "HCLTransferKey", "key_ops": ["encrypt"],
                  "kty": "RSA", "e": "AQAB", "n": "-_-AAAE"}],
        "vm-configuration": {
            "current-time": 1234, "root-cert-thumbprint": "test-root",
            "console-enabled": true, "interactive-console-enabled": false,
            "ipmi-enabled": true, "secure-boot": true, "tpm-enabled": true,
            "tpm-version": "185", "tpm-persisted": true,
            "filtered-vpci-devices-allowed": false,
            "vmUniqueId": TEST_VM_UNIQUE_ID,
            "hardware-sealing-policy": "hash"
        }
    });
    assert_eq!(serde_json::to_value(claims).unwrap(), expected);
}

// Test: Produce certificate claims with distinct AK/EK keys and guest input.
// Expected: Signing/encryption roles stay distinct, guest input uses hex, and
//       omitted time/renewal metadata stays absent across JSON round-trip.
#[test]
fn certificate_claims_keep_ak_ek_roles_and_binary_user_data_distinct() {
    let mut config = vm_configuration();
    config.current_time = None;
    config.tpm_version = AttestationTpmVersion::V138;
    let claims = RuntimeClaims::ak_cert_runtime_claims(
        &TEST_RSA_EXPONENT,
        &[0xfb, 0xff],
        &[3],
        &[0xff, 0xfb],
        &config,
        &[0, 0x7f, 0x80, 0xff],
    );
    let encoded = serde_json::to_value(&claims).unwrap();
    assert_eq!(
        encoded["keys"],
        json!([
            {"kid": "HCLAkPub", "key_ops": ["sign"], "kty": "RSA", "e": "AQAB", "n": "-_8"},
            {"kid": "HCLEkPub", "key_ops": ["encrypt"], "kty": "RSA", "e": "Aw", "n": "__s"}
        ])
    );
    assert_eq!(encoded["user-data"], "007f80ff");
    assert_eq!(encoded["vm-configuration"]["tpm-version"], "1.38");
    assert!(encoded["vm-configuration"].get("current-time").is_none());
    assert!(encoded.get("akcert").is_none());
    let decoded: RuntimeClaims = serde_json::from_value(encoded).unwrap();
    assert_eq!(decoded.keys[0].n, [0xfb, 0xff]);
    assert_eq!(decoded.keys[1].n, [0xff, 0xfb]);
    assert_eq!(decoded.user_data, "007f80ff");
}

// Test: Serialize a V2 TDX key-release request with extension and claims.
// Expected: C wire layout preserves header, report, request-data, and
//       capability offsets including total and variable-data lengths.
#[test]
fn extended_attestation_request_matches_host_wire_layout() {
    let claims = br#"{"keys":[]}"#;
    let wire = build_extended_tdx_request(claims, 0xa5, 0x1f);
    assert_eq!(wire.len(), ATTEST_REQ_TOTAL_LEN as usize);
    let mut hdr = [0u8; ATTEST_HEADER_LEN];
    hdr[..16].copy_from_slice(&[
        0x48, 0x43, 0x4c, 0x41, 2, 0, 0, 0, 0xe3, 4, 0, 0, 1, 0, 0, 0,
    ]);
    assert_eq!(&wire[..ATTEST_HEADER_LEN], &hdr);
    assert_eq!(&wire[ATTEST_HEADER_LEN..1056], &[0xa5; TDX_VM_REPORT_SIZE]);
    assert_eq!(&wire[1056..ATTEST_REPORT_END], &[0; 160]);
    assert_eq!(
        &wire[ATTEST_REPORT_END..ATTEST_DATA_END],
        &[35, 0, 0, 0, 2, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0, 11, 0, 0, 0]
    );
    assert_eq!(&wire[ATTEST_DATA_END..ATTEST_EXT_END], &[0x1f, 0, 0, 0]);
    assert_eq!(&wire[ATTEST_EXT_END..], claims);
}

// Test: Persist a TDX V3 protector carrying both complete SVN arrays.
// Expected: On-disk layout retains TEE tag and all 32 SVN bytes, zeroes
//       reserved header bytes, and keeps IV/ciphertext/HMAC offsets fixed.
#[test]
fn tdx_hardware_protector_preserves_both_svn_arrays_in_vmgs_layout() {
    let svn = std::array::from_fn(|index| u8::try_from(index + 1).unwrap());
    let protector = HardwareKeyProtectorV3 {
        header: HardwareKeyProtectorHeaderV3::new(
            HW_KP_V3_LEN as u32,
            HW_KEY_PROTECTOR_TEE_TYPE_TDX,
            svn,
            1,
        ),
        iv: [0x42; 16],
        ciphertext: [0x83; 32],
        hmac: [0xc4; 32],
    };
    let wire = protector.as_bytes();
    assert_eq!(wire.len(), HW_KP_V3_LEN);
    assert_eq!(&wire[..12], &[3, 0, 0, 0, 128, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&wire[12..28], &svn[..16]);
    assert_eq!(&wire[28..44], &svn[16..]);
    assert_eq!(&wire[44..48], &[1, 0, 0, 0]);
    assert_eq!(&wire[48..64], &[0x42; 16]);
    assert_eq!(&wire[64..96], &[0x83; 32]);
    assert_eq!(&wire[96..HW_KP_V3_LEN], &[0xc4; 32]);
}

// Test: Decode AKV nested release body and direct ciphertext blob JSON.
// Expected: Both URL-safe base64 layers retain binary bytes, extra fields are
//       ignored, and re-serialization preserves the exact contract.
#[test]
fn akv_key_release_body_and_blob_preserve_url_safe_payloads() {
    let body: akv::AkvKeyReleaseJwtBody = serde_json::from_value(json!({
        "ignored": true,
        "response": {"key": {"key": {
            "key_hsm": "eyJjaXBoZXJ0ZXh0IjoiLV84QSJ9",
            "kty": "oct"
        }}}
    }))
    .unwrap();
    assert_eq!(body.response.key.key.key_hsm, br#"{"ciphertext":"-_8A"}"#);
    let blob: akv::AkvKeyReleaseKeyBlob =
        serde_json::from_slice(&body.response.key.key.key_hsm).unwrap();
    assert_eq!(blob.ciphertext, [0xfb, 0xff, 0]);
    assert_eq!(
        serde_json::to_value(&blob).unwrap(),
        json!({"ciphertext": "-_8A"})
    );
    assert_eq!(
        serde_json::to_value(&body).unwrap(),
        json!({"response": {"key": {"key": {
            "key_hsm": "eyJjaXBoZXJ0ZXh0IjoiLV84QSJ9"
        }}}})
    );
}

// Test: Parse unsigned and signed AKV JWT headers and invalid header JSON.
// Expected: Unsigned/signed headers preserve alg and x5c; missing alg or
//       null x5c arrays are rejected.
#[test]
fn akv_key_release_jwt_headers_roundtrip_and_reject_invalid() {
    let unsigned: akv::AkvKeyReleaseJwtHeader =
        serde_json::from_str(r#"{"alg":"none","typ":"JWT"}"#).unwrap();
    assert_eq!(unsigned.alg, "none");
    assert!(unsigned.x5c.is_empty());
    let signed: akv::AkvKeyReleaseJwtHeader =
        serde_json::from_str(r#"{"alg":"RS256","x5c":["cert-A","cert-B"]}"#).unwrap();
    assert_eq!(
        serde_json::to_value(signed).unwrap(),
        json!({"alg": "RS256", "x5c": ["cert-A", "cert-B"]})
    );
    for invalid in [json!({"x5c": []}), json!({"alg": "RS256", "x5c": null})] {
        assert!(serde_json::from_value::<akv::AkvKeyReleaseJwtHeader>(invalid).is_err());
    }
}

// Test: Deserialize AKV key-release body and blob with malformed JSON inputs.
// Expected: Missing nesting, wrong base64 alphabet, padding, and wrong types
//       are all rejected.
#[test]
fn akv_key_release_rejects_malformed_body_and_blob_json() {
    for invalid in [
        json!({}),
        json!({"response": {"key": {"key_hsm": ""}}}),
        json!({"response": {"key": {"key": {"key_hsm": null}}}}),
        json!({"response": {"key": {"key": {"key_hsm": "+/8A"}}}}),
    ] {
        assert!(serde_json::from_value::<akv::AkvKeyReleaseJwtBody>(invalid).is_err());
    }
    for invalid in [
        json!({}),
        json!({"ciphertext": 7}),
        json!({"ciphertext": "+/8A"}),
        json!({"ciphertext": "-_8="}),
        json!({"ciphertext": "!"}),
    ] {
        assert!(serde_json::from_value::<akv::AkvKeyReleaseKeyBlob>(invalid).is_err());
    }
}

// Test: Decode CPS VM metadata with standard-base64 key and key reference.
// Expected: Padded standard base64 decodes to raw bytes, extra service fields
//       are ignored, and opaque key-reference JSON round-trips unchanged.
#[test]
fn cps_vm_metadata_decodes_standard_base64_and_key_reference() {
    let expected = sample_cps_metadata();
    let mut input = expected.clone();
    input["unrelated-service-field"] = json!(true);
    let decoded: cps::VmmdBlob = serde_json::from_value(input).unwrap();
    let info = &decoded.disk_encryption_settings.encryption_info;
    assert_eq!(info.aes_info.ciphertext, [0xfb, 0xff]);
    assert_eq!(
        info.key_reference,
        expected["DiskEncryptionSettings"]["encryption_info"]["key_reference"]
    );
    assert_eq!(serde_json::to_value(decoded).unwrap(), expected);
}

// Test: Supply invalid base64 alphabets, casing, or missing fields to CPS.
// Expected: URL-safe/unpadded ciphertext, wrong envelope casing, and missing
//       required nested sections all fail deserialization.
#[test]
fn cps_vm_metadata_rejects_malformed_envelope_and_alphabet() {
    let expected = sample_cps_metadata();
    for ciphertext in [json!("-_8="), json!("+/8"), json!("!"), json!(null)] {
        let mut invalid = expected.clone();
        invalid["DiskEncryptionSettings"]["encryption_info"]["aes_info"]["ciphertext"] = ciphertext;
        assert!(serde_json::from_value::<cps::VmmdBlob>(invalid).is_err());
    }
    for invalid in [
        json!({}),
        json!({"diskEncryptionSettings": expected["DiskEncryptionSettings"]}),
        json!({"DiskEncryptionSettings": {"encryption_info": {
            "aes_info": {"ciphertext": "+/8="}
        }}}),
        json!({"DiskEncryptionSettings": {"encryption_info": {
            "key_reference": {}, "ase_info": {"ciphertext": "+/8="}
        }}}),
    ] {
        assert!(serde_json::from_value::<cps::VmmdBlob>(invalid).is_err());
    }
}

// Test: Round-trip renewal claims across all hardware sealing policies.
// Expected: VMGS provenance GUID, akcert metadata, legacy flag names, and
//       omitted optional fields round-trip identically for every policy.
#[test]
fn renewal_claims_roundtrip_all_sealing_policies_and_provenance() {
    let base = sample_renewal_claims_json();
    let expected_akcert = AkCertMetadata {
        issuer: "issuer".into(),
        subject: "subject".into(),
        not_before: "260101000000Z".into(),
        not_after: "270101000000Z".into(),
        authority: "A1B2".into(),
    };
    for policy in ["none", "hash", "signer"] {
        let mut golden = base.clone();
        golden["vm-configuration"]["hardware-sealing-policy"] = json!(policy);
        let decoded: RuntimeClaims = serde_json::from_value(golden.clone()).unwrap();
        assert!(decoded.user_data.is_empty());
        assert!(decoded.vm_configuration.current_time.is_none());
        let provisioner = decoded.vm_configuration.vmgs_provisioner.as_ref().unwrap();
        assert_eq!(provisioner.id, TEST_VM_UNIQUE_ID.parse().unwrap());
        assert_eq!(decoded.akcert.as_ref().unwrap(), &expected_akcert);
        assert_eq!(serde_json::to_value(decoded).unwrap(), golden);
    }
}

// Test: Deserialize renewal claims with invalid policy, TPM version, or GUID.
// Expected: Unknown sealing policies, dotted V185 spelling, and malformed
//       provisioner GUIDs are all rejected.
#[test]
fn renewal_claims_reject_unknown_policy_tpm_and_guid() {
    let base = sample_renewal_claims_json();
    for (field, value) in [
        ("hardware-sealing-policy", "future"),
        ("tpm-version", "1.85"),
    ] {
        let mut invalid = base.clone();
        invalid["vm-configuration"][field] = json!(value);
        assert!(serde_json::from_value::<RuntimeClaims>(invalid).is_err());
    }
    let mut invalid = base;
    invalid["vm-configuration"]["vmgs-provisioner"]["id"] = json!("invalid-guid");
    assert!(serde_json::from_value::<RuntimeClaims>(invalid).is_err());
}

// Test: Set each advertised capability separately and read reserved bits.
// Expected: No feature aliases another; updates preserve future upper bits.
#[test]
fn request_capabilities_keep_independent_wire_bits() {
    for &(wire, flags) in CAPABILITY_FLAG_CASES {
        let bitmap = IgvmCapabilityBitMap::new()
            .with_error_code(flags[0])
            .with_retry(flags[1])
            .with_skip_hw_unsealing(flags[2])
            .with_use_rsa_aes_key_wrap_384(flags[3])
            .with_corim_endorsement(flags[4]);
        assert_eq!(bitmap.as_bytes(), wire);
        let decoded = IgvmCapabilityBitMap::read_from_bytes(&wire).unwrap();
        assert_eq!(bitmap_flags(decoded), flags);
    }
    let future = IgvmCapabilityBitMap::read_from_bytes(&[0xe0, 0xff, 0xff, 0xff]).unwrap();
    assert_eq!(bitmap_flags(future), [false; 5]);
    let updated = future.with_retry(true).with_corim_endorsement(true);
    assert_eq!(updated.as_bytes(), &[0xf2, 0xff, 0xff, 0xff]);
}

// Test: Read all three V2 response headers and common header with a tail.
// Expected: Error, status, reserved fields, and prefix sizes match the host
//       layout, truncated prefixes fail, and future versions decode intact.
#[test]
fn response_headers_preserve_v2_layout_and_future_versions() {
    let mut wire = sample_v2_response_packet();
    assert_response_header_fields::<IgvmAttestKeyReleaseResponseHeader>(&wire, |h| {
        (h.data_size, h.version, &h.error_info)
    });
    assert_response_header_fields::<IgvmAttestWrappedKeyResponseHeader>(&wire, |h| {
        (h.data_size, h.version, &h.error_info)
    });
    assert_response_header_fields::<IgvmAttestAkCertResponseHeader>(&wire, |h| {
        (h.data_size, h.version, &h.error_info)
    });
    let (common, tail) = IgvmAttestCommonResponseHeader::read_from_prefix(&wire).unwrap();
    assert_eq!(common.data_size, RESP_DATA_SIZE);
    assert_eq!(common.version, IgvmAttestResponseVersion::VERSION_2);
    assert_eq!(tail, &wire[RESP_COMMON_LEN..]);
    assert!(
        IgvmAttestCommonResponseHeader::read_from_prefix(&wire[..RESP_COMMON_LEN - 1]).is_err()
    );
    wire[4..8].copy_from_slice(&FUTURE_RESP_VERSION.to_le_bytes());
    let (future, _) = IgvmAttestKeyReleaseResponseHeader::read_from_prefix(&wire).unwrap();
    assert_eq!(future.version.0, FUTURE_RESP_VERSION);
}

// Test: Decode each single-bit IgvmSignal value including reserved bits.
// Expected: Defined signal flags map to independent bits while reserved bit 4
//       and high bit 31 leave all known flags clear.
#[test]
fn response_signal_bits_stay_independent_of_reserved_bits() {
    for &(raw, flags) in SIGNAL_FLAG_CASES {
        let signal = IgvmSignal::from(raw);
        assert_eq!(
            [
                signal.retry(),
                signal.skip_hw_unsealing(),
                signal.rsa_aes_key_wrap_384_used(),
                signal.corim_endorsement_requested(),
                signal.no_renew_cert(),
            ],
            flags
        );
    }
}

// Test: Read and construct both legacy hardware protector versions.
// Expected: The 104-byte record retains the full TCB, zeroed reserved header,
//       separate IV/ciphertext/HMAC offsets and rejects truncated records.
#[test]
fn legacy_hardware_protectors_keep_persisted_layout() {
    for version in [1u8, 2] {
        let golden = sample_legacy_hw_kp_wire(version);
        let decoded = HardwareKeyProtector::read_from_bytes(&golden).unwrap();
        assert_eq!(decoded.header.version, u32::from(version));
        assert_eq!(decoded.header.length, HW_KP_LEGACY_LEN as u32);
        assert_eq!(decoded.header.tcb_version, HW_KP_TCB_VERSION);
        assert_eq!(decoded.header.mix_measurement, 1);
        assert_eq!(decoded.header._reserved, [0; 7]);
        assert_eq!(decoded.iv, [0x12; 16]);
        assert_eq!(decoded.ciphertext, [0x34; 32]);
        assert_eq!(decoded.hmac, [0x56; 32]);
        let outgoing = HardwareKeyProtector {
            header: HardwareKeyProtectorHeader::new(
                u32::from(version),
                HW_KP_LEGACY_LEN as u32,
                HW_KP_TCB_VERSION,
                1,
            ),
            iv: [0x12; 16],
            ciphertext: [0x34; 32],
            hmac: [0x56; 32],
        };
        assert_eq!(outgoing.as_bytes(), golden);
        assert!(HardwareKeyProtector::read_from_bytes(&golden[..HW_KP_LEGACY_LEN - 1]).is_err());
        assert!(HardwareKeyProtectorV3::read_from_bytes(&golden).is_err());
    }
}

// Test: Read two-slot VMGS protector at empty/full GSP length boundaries.
// Expected: DEK and GSP slots stay distinct, lengths precede 512-byte buffers,
//       and active_kp follows both slots in the persisted 2060-byte record.
#[test]
fn key_protector_slots_keep_independent_buffers_and_lengths() {
    let golden = sample_key_protector_wire();
    let decoded = KeyProtector::read_from_bytes(&golden).unwrap();
    assert_eq!(decoded.dek[0].dek_buffer, [0x11; KP_SLOT_BUF_LEN]);
    assert_eq!(decoded.dek[1].dek_buffer, [0x22; KP_SLOT_BUF_LEN]);
    assert_eq!(decoded.gsp[0].gsp_length, 0);
    assert_eq!(decoded.gsp[0].gsp_buffer, [0x33; KP_SLOT_BUF_LEN]);
    assert_eq!(decoded.gsp[1].gsp_length, KP_SLOT_BUF_LEN as u32);
    assert_eq!(decoded.gsp[1].gsp_buffer, [0x44; KP_SLOT_BUF_LEN]);
    assert_eq!(decoded.active_kp, 1);
    let outgoing =
        build_key_protector([0x11, 0x22], [(0, 0x33), (KP_SLOT_BUF_LEN as u32, 0x44)], 1);
    assert_eq!(outgoing.as_bytes(), golden);
    assert!(KeyProtector::read_from_bytes(&golden[..KEY_PROTECTOR_LEN - 1]).is_err());
}
