// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::igvm_attest::get::runtime_claims::*;
use crate::igvm_attest::get::*;
use crate::igvm_attest::{akv, cps};
use crate::vmgs::*;
use serde_json::json;
use test_with_tracing::test;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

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
        vm_unique_id: "00112233-4455-6677-8899-aabbccddeeff".into(),
        vmgs_provisioner: None,
        hardware_sealing_policy: HardwareSealingPolicy::Hash,
    }
}

// Test: Produce key-release claims containing binary RSA parameters and VM policy.
// Expected: The host receives the exact key role, unpadded URL-safe parameters and
//       legacy policy names, without certificate-renewal or empty user-data claims.
#[test]
fn key_release_claims_have_independent_json_contract() {
    let claims = RuntimeClaims::key_release_request_runtime_claims(
        &[1, 0, 1],
        &[0xfb, 0xff, 0x80, 0, 1],
        &vm_configuration(),
    );
    assert_eq!(
        serde_json::to_value(claims).unwrap(),
        json!({
            "keys": [{
                "kid": "HCLTransferKey",
                "key_ops": ["encrypt"],
                "kty": "RSA",
                "e": "AQAB",
                "n": "-_-AAAE"
            }],
            "vm-configuration": {
                "current-time": 1234,
                "root-cert-thumbprint": "test-root",
                "console-enabled": true,
                "interactive-console-enabled": false,
                "ipmi-enabled": true,
                "secure-boot": true,
                "tpm-enabled": true,
                "tpm-version": "185",
                "tpm-persisted": true,
                "filtered-vpci-devices-allowed": false,
                "vmUniqueId": "00112233-4455-6677-8899-aabbccddeeff",
                "hardware-sealing-policy": "hash"
            }
        })
    );
}

// Test: Produce certificate claims with distinct AK/EK keys and binary guest input.
// Expected: Signing/encryption identities cannot be swapped, guest input uses hex
//       rather than text/base64, and absent renewal metadata stays absent.
#[test]
fn certificate_claims_keep_ak_ek_roles_and_binary_user_data_distinct() {
    let mut config = vm_configuration();
    config.current_time = None;
    config.tpm_version = AttestationTpmVersion::V138;
    let claims = RuntimeClaims::ak_cert_runtime_claims(
        &[1, 0, 1],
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
            {"kid": "HCLAkPub", "key_ops": ["sign"], "kty": "RSA",
             "e": "AQAB", "n": "-_8"},
            {"kid": "HCLEkPub", "key_ops": ["encrypt"], "kty": "RSA",
             "e": "Aw", "n": "__s"}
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

// Test: Serialize a version-two TDX key-release request with an extension and claims.
// Expected: The C wire layout keeps header, report, request-data and capability
//       offsets stable, including the separate total and variable-data lengths.
#[test]
fn extended_attestation_request_matches_host_wire_layout() {
    let claims = br#"{"keys":[]}"#;
    let mut attestation_report = [0; SNP_VM_REPORT_SIZE];
    attestation_report[..TDX_VM_REPORT_SIZE].fill(0xa5);
    let request = IgvmAttestRequestBase {
        header: IgvmAttestRequestHeader::new(1251, IgvmAttestRequestType::KEY_RELEASE_REQUEST, 0),
        attestation_report,
        request_data: IgvmAttestRequestData::new(
            IgvmAttestRequestVersion::VERSION_2,
            35,
            IgvmAttestReportType::TDX_VM_REPORT,
            IgvmAttestHashType::SHA_256,
            11,
        ),
    };
    let extension = IgvmAttestRequestDataExt::new(
        IgvmCapabilityBitMap::new()
            .with_error_code(true)
            .with_retry(true)
            .with_skip_hw_unsealing(true)
            .with_use_rsa_aes_key_wrap_384(true)
            .with_corim_endorsement(true),
    );
    let mut wire = request.as_bytes().to_vec();
    wire.extend_from_slice(extension.as_bytes());
    wire.extend_from_slice(claims);
    assert_eq!(wire.len(), 1251);
    assert_eq!(
        &wire[..32],
        &[
            0x48, 0x43, 0x4c, 0x41, 2, 0, 0, 0, 0xe3, 4, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0,
        ]
    );
    assert_eq!(&wire[32..1056], &[0xa5; 1024]);
    assert_eq!(&wire[1056..1216], &[0; 160]);
    assert_eq!(
        &wire[1216..1236],
        &[35, 0, 0, 0, 2, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0, 11, 0, 0, 0]
    );
    assert_eq!(&wire[1236..1240], &[0x1f, 0, 0, 0]);
    assert_eq!(&wire[1240..], claims);
}

// Test: Persist a TDX version-three protector carrying both complete SVN arrays.
// Expected: The on-disk layout keeps the TEE tag and all 32 SVN bytes, zeroes
//       reserved header bytes, and places IV/ciphertext/HMAC at fixed offsets.
#[test]
fn tdx_hardware_protector_preserves_both_svn_arrays_in_vmgs_layout() {
    let svn = std::array::from_fn(|index| u8::try_from(index + 1).unwrap());
    let protector = HardwareKeyProtectorV3 {
        header: HardwareKeyProtectorHeaderV3::new(128, HW_KEY_PROTECTOR_TEE_TYPE_TDX, svn, 1),
        iv: [0x42; 16],
        ciphertext: [0x83; 32],
        hmac: [0xc4; 32],
    };
    let wire = protector.as_bytes();
    assert_eq!(wire.len(), 128);
    assert_eq!(&wire[..12], &[3, 0, 0, 0, 128, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(
        &wire[12..28],
        &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
    );
    assert_eq!(
        &wire[28..44],
        &[
            17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
        ]
    );
    assert_eq!(&wire[44..48], &[1, 0, 0, 0]);
    assert_eq!(&wire[48..64], &[0x42; 16]);
    assert_eq!(&wire[64..96], &[0x83; 32]);
    assert_eq!(&wire[96..128], &[0xc4; 32]);
}

// Test: Decode AKV's nested release body and its older direct ciphertext format.
// Expected: Both URL-safe layers retain binary bytes, subset fields are ignored,
//       and malformed nesting, alphabets, padding and field types are rejected.
#[test]
fn akv_key_release_json_preserves_nested_url_safe_payloads() {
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
    for invalid in [
        json!({}),
        json!({"response": {"key": {"key_hsm": ""}}}),
        json!({"response": {"key": {"key": {"key_hsm": null}}}}),
        json!({"response": {"key": {"key": {"key_hsm": "+/8A"}}}}),
    ] {
        assert!(
            serde_json::from_value::<akv::AkvKeyReleaseJwtBody>(invalid.clone()).is_err(),
            "{invalid}"
        );
    }
    for invalid in [
        json!({}),
        json!({"ciphertext": 7}),
        json!({"ciphertext": "+/8A"}),
        json!({"ciphertext": "-_8="}),
        json!({"ciphertext": "!"}),
    ] {
        assert!(
            serde_json::from_value::<akv::AkvKeyReleaseKeyBlob>(invalid.clone()).is_err(),
            "{invalid}"
        );
    }
    for invalid in [json!({"x5c": []}), json!({"alg": "RS256", "x5c": null})] {
        assert!(serde_json::from_value::<akv::AkvKeyReleaseJwtHeader>(invalid).is_err());
    }
}

// Test: Decode CPS VM metadata with a standard-base64 key and opaque key reference.
// Expected: The case-sensitive envelope and padded non-URL alphabet stay stable,
//       key-reference JSON is unchanged, and missing or malformed keys fail.
#[test]
fn cps_vm_metadata_keeps_standard_base64_and_key_reference_contracts() {
    let expected = json!({"DiskEncryptionSettings": {"encryption_info": {
        "aes_info": {"ciphertext": "+/8="},
        "key_reference": {"kid": "https://example.invalid/keys/disk/1",
                          "metadata": [17, null, {"enabled": true}]}
    }}});
    let mut input = expected.clone();
    input["unrelated-service-field"] = json!(true);
    let decoded: cps::VmmdBlob = serde_json::from_value(input).unwrap();
    assert_eq!(
        decoded
            .disk_encryption_settings
            .encryption_info
            .aes_info
            .ciphertext,
        [0xfb, 0xff]
    );
    assert_eq!(
        decoded
            .disk_encryption_settings
            .encryption_info
            .key_reference,
        expected["DiskEncryptionSettings"]["encryption_info"]["key_reference"]
    );
    assert_eq!(serde_json::to_value(decoded).unwrap(), expected);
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

// Test: Read renewal claims with VMGS provenance and each hardware sealing policy.
// Expected: Metadata and GUID spellings survive, legacy flag names stay distinct,
//       omitted optional claims stay omitted, and unknown policy/TPM/GUIDs fail.
#[test]
fn renewal_claims_preserve_metadata_provenance_and_policy_spellings() {
    let expected = json!({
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
                "id": "00112233-4455-6677-8899-aabbccddeeff",
                "signer": "did:x509:root:subject"
            },
            "hardware-sealing-policy": "signer"
        },
        "akcert": {
            "issuer": "issuer", "subject": "subject",
            "not_before": "260101000000Z", "not_after": "270101000000Z",
            "authority": "A1B2"
        }
    });
    for policy in ["none", "hash", "signer"] {
        let mut golden = expected.clone();
        golden["vm-configuration"]["hardware-sealing-policy"] = json!(policy);
        let decoded: RuntimeClaims = serde_json::from_value(golden.clone()).unwrap();
        assert!(decoded.user_data.is_empty());
        assert!(decoded.vm_configuration.current_time.is_none());
        assert_eq!(
            decoded
                .vm_configuration
                .vmgs_provisioner
                .as_ref()
                .unwrap()
                .id,
            "00112233-4455-6677-8899-aabbccddeeff".parse().unwrap()
        );
        assert_eq!(
            decoded.akcert.as_ref().unwrap(),
            &AkCertMetadata {
                issuer: "issuer".into(),
                subject: "subject".into(),
                not_before: "260101000000Z".into(),
                not_after: "270101000000Z".into(),
                authority: "A1B2".into(),
            }
        );
        assert_eq!(serde_json::to_value(decoded).unwrap(), golden);
    }
    for (field, value) in [
        ("hardware-sealing-policy", "future"),
        ("tpm-version", "1.85"),
    ] {
        let mut invalid = expected.clone();
        invalid["vm-configuration"][field] = json!(value);
        assert!(serde_json::from_value::<RuntimeClaims>(invalid).is_err());
    }
    let mut invalid = expected;
    invalid["vm-configuration"]["vmgs-provisioner"]["id"] = json!("invalid-guid");
    assert!(serde_json::from_value::<RuntimeClaims>(invalid).is_err());
}

// Test: Set each advertised capability separately and read reserved wire bits.
// Expected: No feature aliases another, and updating flags preserves future bits.
#[test]
fn request_capabilities_keep_independent_wire_bits() {
    for (wire, flags) in [
        ([0, 0, 0, 0], [false, false, false, false, false]),
        ([1, 0, 0, 0], [true, false, false, false, false]),
        ([2, 0, 0, 0], [false, true, false, false, false]),
        ([4, 0, 0, 0], [false, false, true, false, false]),
        ([8, 0, 0, 0], [false, false, false, true, false]),
        ([16, 0, 0, 0], [false, false, false, false, true]),
    ] {
        let bitmap = IgvmCapabilityBitMap::new()
            .with_error_code(flags[0])
            .with_retry(flags[1])
            .with_skip_hw_unsealing(flags[2])
            .with_use_rsa_aes_key_wrap_384(flags[3])
            .with_corim_endorsement(flags[4]);
        assert_eq!(bitmap.as_bytes(), wire);
        let decoded = IgvmCapabilityBitMap::read_from_bytes(&wire).unwrap();
        assert_eq!(
            [
                decoded.error_code(),
                decoded.retry(),
                decoded.skip_hw_unsealing(),
                decoded.use_rsa_aes_key_wrap_384(),
                decoded.corim_endorsement()
            ],
            flags
        );
    }
    let future = IgvmCapabilityBitMap::read_from_bytes(&[0xe0, 0xff, 0xff, 0xff]).unwrap();
    assert!(!future.error_code() && !future.retry() && !future.skip_hw_unsealing());
    assert!(!future.use_rsa_aes_key_wrap_384() && !future.corim_endorsement());
    let updated = future.with_retry(true).with_corim_endorsement(true);
    assert_eq!(updated.as_bytes(), &[0xf2, 0xff, 0xff, 0xff]);
}

// Test: Read all three V2 response headers from a literal host packet with a tail.
// Expected: Error/status/reserved fields and prefix sizes agree, future versions
//       remain representable, and renewal/retry flags do not use reserved bit 4.
#[test]
fn response_headers_keep_host_layout_and_independent_signal_bits() {
    let mut wire = [
        35, 0, 0, 0, 2, 0, 0, 0, 5, 0, 0, 0x80, 0xf7, 1, 0, 0, 0x25, 0, 0, 0x80, 0x11, 0x22, 0x33,
        0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xde, 0xad, 0xbe,
    ];
    macro_rules! check_header {
        ($ty:ty) => {{
            let (header, tail) = <$ty>::read_from_prefix(&wire).unwrap();
            assert_eq!(tail, &[0xde, 0xad, 0xbe]);
            assert_eq!(header.data_size, 35);
            assert_eq!(header.version, IgvmAttestResponseVersion::VERSION_2);
            assert_eq!(header.error_info.error_code, 0x80000005);
            assert_eq!(header.error_info.http_status_code, 503);
            assert_eq!(
                header.error_info.igvm_signal.as_bytes(),
                &[0x25, 0, 0, 0x80]
            );
            assert_eq!(
                header.error_info.reserved,
                [0x44332211, 0x88776655, 0xccbbaa99]
            );
            assert_eq!(header.as_bytes(), &wire[..32]);
            assert!(<$ty>::read_from_prefix(&wire[..31]).is_err());
        }};
    }
    check_header!(IgvmAttestKeyReleaseResponseHeader);
    check_header!(IgvmAttestWrappedKeyResponseHeader);
    check_header!(IgvmAttestAkCertResponseHeader);
    let (common, tail) = IgvmAttestCommonResponseHeader::read_from_prefix(&wire).unwrap();
    assert_eq!(common.data_size, 35);
    assert_eq!(common.version, IgvmAttestResponseVersion::VERSION_2);
    assert_eq!(tail, &wire[8..]);
    assert!(IgvmAttestCommonResponseHeader::read_from_prefix(&wire[..7]).is_err());
    wire[4..8].copy_from_slice(&[0xef, 0xbe, 0xad, 0xde]);
    let (future, _) = IgvmAttestKeyReleaseResponseHeader::read_from_prefix(&wire).unwrap();
    assert_eq!(future.version.0, 0xdeadbeef);
    for (raw, flags) in [
        (0, [false, false, false, false, false]),
        (1, [true, false, false, false, false]),
        (2, [false, true, false, false, false]),
        (4, [false, false, true, false, false]),
        (8, [false, false, false, true, false]),
        (16, [false, false, false, false, false]),
        (32, [false, false, false, false, true]),
        (0x80000000, [false, false, false, false, false]),
    ] {
        let signal = IgvmSignal::from(raw);
        assert_eq!(
            [
                signal.retry(),
                signal.skip_hw_unsealing(),
                signal.rsa_aes_key_wrap_384_used(),
                signal.corim_endorsement_requested(),
                signal.no_renew_cert()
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
    for version in [1, 2] {
        let mut golden = [0; 104];
        golden[..24].copy_from_slice(&[
            version, 0, 0, 0, 104, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0, 0, 0, 0, 0, 0, 0,
        ]);
        golden[24..40].fill(0x12);
        golden[40..72].fill(0x34);
        golden[72..104].fill(0x56);
        let decoded = HardwareKeyProtector::read_from_bytes(&golden).unwrap();
        assert_eq!(decoded.header.version, u32::from(version));
        assert_eq!(decoded.header.length, 104);
        assert_eq!(decoded.header.tcb_version, 0x0807060504030201);
        assert_eq!(decoded.header.mix_measurement, 1);
        assert_eq!(decoded.header._reserved, [0; 7]);
        assert_eq!(decoded.iv, [0x12; 16]);
        assert_eq!(decoded.ciphertext, [0x34; 32]);
        assert_eq!(decoded.hmac, [0x56; 32]);
        let outgoing = HardwareKeyProtector {
            header: HardwareKeyProtectorHeader::new(u32::from(version), 104, 0x0807060504030201, 1),
            iv: [0x12; 16],
            ciphertext: [0x34; 32],
            hmac: [0x56; 32],
        };
        assert_eq!(outgoing.as_bytes(), golden);
        assert!(HardwareKeyProtector::read_from_bytes(&golden[..103]).is_err());
        assert!(HardwareKeyProtectorV3::read_from_bytes(&golden).is_err());
    }
}

// Test: Read the two-slot VMGS protector at empty/full GSP length boundaries.
// Expected: DEK and GSP slots cannot swap, lengths precede their 512-byte buffers,
//       and the active index follows both slots in the persisted 2060-byte record.
#[test]
fn key_protector_slots_keep_independent_buffers_and_lengths() {
    let mut golden = [0; 2060];
    golden[..512].fill(0x11);
    golden[512..1024].fill(0x22);
    golden[1028..1540].fill(0x33);
    golden[1540..1544].copy_from_slice(&[0, 2, 0, 0]);
    golden[1544..2056].fill(0x44);
    golden[2056..2060].copy_from_slice(&[1, 0, 0, 0]);
    let decoded = KeyProtector::read_from_bytes(&golden).unwrap();
    assert_eq!(decoded.dek[0].dek_buffer, [0x11; 512]);
    assert_eq!(decoded.dek[1].dek_buffer, [0x22; 512]);
    assert_eq!(decoded.gsp[0].gsp_length, 0);
    assert_eq!(decoded.gsp[0].gsp_buffer, [0x33; 512]);
    assert_eq!(decoded.gsp[1].gsp_length, 512);
    assert_eq!(decoded.gsp[1].gsp_buffer, [0x44; 512]);
    assert_eq!(decoded.active_kp, 1);
    let outgoing = KeyProtector {
        dek: [
            DekKp {
                dek_buffer: [0x11; 512],
            },
            DekKp {
                dek_buffer: [0x22; 512],
            },
        ],
        gsp: [
            GspKp {
                gsp_length: 0,
                gsp_buffer: [0x33; 512],
            },
            GspKp {
                gsp_length: 512,
                gsp_buffer: [0x44; 512],
            },
        ],
        active_kp: 1,
    };
    assert_eq!(outgoing.as_bytes(), golden);
    assert!(KeyProtector::read_from_bytes(&golden[..2059]).is_err());
}
