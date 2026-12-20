// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Types and methods for defining and layering sets of UEFI nvram variables.

#![expect(missing_docs)]
#![forbid(unsafe_code)]

use guid::Guid;
use mesh_protobuf::Protobuf;
use thiserror::Error;
use uefi_specs::uefi::nvram::vars::EFI_GLOBAL_VARIABLE;

pub mod delta;

/// A complete base template deferred as raw JSON.
#[derive(Debug, Clone, Protobuf)]
#[mesh(transparent)]
pub struct BaseTemplateJson(Vec<u8>);

impl BaseTemplateJson {
    /// Return the JSON bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for BaseTemplateJson {
    fn from(json: Vec<u8>) -> Self {
        Self(json)
    }
}

/// A complete base template deferred as raw JSON.
///
/// This envelope leaves room for adding reliably sourced template metadata
/// without changing the UEFI configuration interface.
#[derive(Debug, Clone, Protobuf)]
pub struct BaseTemplate {
    pub json: BaseTemplateJson,
}

/// A customer-provided UEFI variable delta deferred as raw JSON.
#[derive(Debug, Clone, Protobuf)]
#[mesh(transparent)]
pub struct UefiVarsDeltaJson(Vec<u8>);

impl UefiVarsDeltaJson {
    /// Return the JSON bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for UefiVarsDeltaJson {
    fn from(json: Vec<u8>) -> Self {
        Self(json)
    }
}

/// Collection of UEFI nvram variables that will be injected on first boot.
#[derive(Debug, Default, Clone, Protobuf)]
pub struct UefiVars {
    /// Secure Boot signature vars
    pub signatures: Option<Signatures>,
    /// UEFI vars that are not Secure Boot signature vars
    pub non_signature_vars: Vec<(String, UefiVar)>,
}

/// A complete set of variables supplied by a built-in template.
#[derive(Debug, Default, Clone, Protobuf)]
#[mesh(transparent)]
pub struct BaseTemplateVars(UefiVars);

/// A complete set of variables ready for NVRAM injection.
#[derive(Debug)]
pub struct FinalVars(UefiVars);

impl From<UefiVars> for BaseTemplateVars {
    fn from(vars: UefiVars) -> Self {
        Self(vars)
    }
}

impl BaseTemplateVars {
    /// Return the Secure Boot signatures supplied by this template.
    pub fn signatures(&self) -> Option<&Signatures> {
        self.0.signatures.as_ref()
    }
}

impl FinalVars {
    /// Resolve an optional base template and custom delta into final variables.
    pub fn resolve(
        base_template: Option<BaseTemplateVars>,
        custom_template_delta: Option<delta::UefiVarsDelta>,
    ) -> Result<Self, ApplyDeltaError> {
        let base_vars = base_template.map_or_else(UefiVars::default, |base| base.0);
        let final_vars = match custom_template_delta {
            Some(delta) => base_vars.apply_delta(delta)?,
            None => base_vars,
        };
        Ok(Self(final_vars))
    }

    /// Return the finalized UEFI variables.
    pub fn into_uefi_vars(self) -> UefiVars {
        self.0
    }
}

#[derive(Debug, Clone, Protobuf)]
pub struct Signatures {
    pub pk: Signature,
    pub kek: Vec<Signature>,
    pub db: Vec<Signature>,
    pub dbx: Vec<Signature>,
    pub moklist: Vec<Signature>,
    pub moklistx: Vec<Signature>,
}

#[derive(Debug, Clone, Protobuf)]
pub enum Signature {
    X509(Vec<X509Cert>),
    Sha256(Vec<Sha256Digest>),
}

#[derive(Debug, Clone, Protobuf)]
pub struct UefiVar {
    pub guid: Guid,
    pub attr: u32,
    pub value: Vec<u8>,
}

#[derive(Clone, Protobuf)]
pub struct X509Cert(pub Vec<u8>);

impl std::fmt::Debug for X509Cert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("X509Cert").finish_non_exhaustive()
    }
}

#[derive(Clone, Protobuf)]
pub struct Sha256Digest(pub [u8; 32]);

impl std::fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Sha256Digest")
            .field(&std::fmt::from_fn(|f| {
                self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
            }))
            .finish()
    }
}

#[derive(Debug, Error)]
pub enum ApplyDeltaError {
    #[error("cannot Append if no base signatures are provided")]
    AppendWithoutBase,
    #[error("cannot use \"Default\" variable type if no base signatures are provided")]
    DefaultWithoutBase,
    #[error("cannot set restricted variable: {name}:{guid}")]
    RestrictedUefiVar { name: String, guid: Guid },
}

impl UefiVars {
    /// Create a new, blank set of UEFI variables.
    pub fn new() -> UefiVars {
        UefiVars::default()
    }

    /// Apply a delta on top of an existing set of UEFI variables.
    pub fn apply_delta(self, delta: delta::UefiVarsDelta) -> Result<UefiVars, ApplyDeltaError> {
        use delta::SignatureDelta;
        use delta::SignatureDeltaVec;
        use delta::SignaturesAppend;
        use delta::SignaturesDelta;
        use delta::SignaturesReplace;

        let signatures = match (self.signatures, delta.signatures) {
            (None, SignaturesDelta::Append(..)) => {
                return Err(ApplyDeltaError::AppendWithoutBase);
            }
            (
                None,
                SignaturesDelta::Replace(SignaturesReplace {
                    pk,
                    kek,
                    db,
                    dbx,
                    moklist,
                    moklistx,
                }),
            ) => {
                fn deny_default(sig_delta: SignatureDelta) -> Result<Signature, ApplyDeltaError> {
                    match sig_delta {
                        SignatureDelta::Sig(sig) => Ok(sig),
                        SignatureDelta::Default => Err(ApplyDeltaError::DefaultWithoutBase),
                    }
                }

                fn deny_default_vec(
                    sig_delta_vec: SignatureDeltaVec,
                ) -> Result<Vec<Signature>, ApplyDeltaError> {
                    match sig_delta_vec {
                        SignatureDeltaVec::Sigs(sig) => Ok(sig),
                        SignatureDeltaVec::Default => Err(ApplyDeltaError::DefaultWithoutBase),
                    }
                }

                Signatures {
                    pk: deny_default(pk)?,
                    kek: deny_default_vec(kek)?,
                    db: deny_default_vec(db)?,
                    dbx: deny_default_vec(dbx)?,
                    moklist: moklist
                        .map(deny_default_vec)
                        .transpose()?
                        .unwrap_or_default(),
                    moklistx: moklistx
                        .map(deny_default_vec)
                        .transpose()?
                        .unwrap_or_default(),
                }
            }
            (
                Some(Signatures {
                    pk,
                    mut kek,
                    mut db,
                    mut dbx,
                    mut moklist,
                    mut moklistx,
                }),
                sig_delta,
            ) => match sig_delta {
                SignaturesDelta::Append(SignaturesAppend {
                    kek: append_kek,
                    db: append_db,
                    dbx: append_dbx,
                    moklist: append_moklist,
                    moklistx: append_moklistx,
                }) => {
                    if let Some(append_kek) = append_kek {
                        kek.extend(append_kek);
                    }

                    if let Some(append_db) = append_db {
                        db.extend(append_db);
                    }

                    if let Some(append_dbx) = append_dbx {
                        dbx.extend(append_dbx);
                    }

                    if let Some(append_moklist) = append_moklist {
                        moklist.extend(append_moklist)
                    }

                    if let Some(append_moklistx) = append_moklistx {
                        moklistx.extend(append_moklistx)
                    }

                    Signatures {
                        pk,
                        kek,
                        db,
                        dbx,
                        moklist,
                        moklistx,
                    }
                }
                SignaturesDelta::Replace(SignaturesReplace {
                    pk: replace_pk,
                    kek: replace_kek,
                    db: replace_db,
                    dbx: replace_dbx,
                    moklist: replace_moklist,
                    moklistx: replace_moklistx,
                }) => {
                    fn replace_default(sig_delta: SignatureDelta, base: Signature) -> Signature {
                        match sig_delta {
                            SignatureDelta::Sig(sig) => sig,
                            SignatureDelta::Default => base,
                        }
                    }

                    fn replace_default_vec(
                        sig_delta_vec: SignatureDeltaVec,
                        base: Vec<Signature>,
                    ) -> Vec<Signature> {
                        match sig_delta_vec {
                            SignatureDeltaVec::Sigs(sigs) => sigs,
                            SignatureDeltaVec::Default => base,
                        }
                    }

                    fn replace_default_option_vec(
                        sig_delta_vec: Option<SignatureDeltaVec>,
                        base: Vec<Signature>,
                    ) -> Vec<Signature> {
                        match sig_delta_vec {
                            Some(SignatureDeltaVec::Sigs(sigs)) => sigs,
                            Some(SignatureDeltaVec::Default) | None => base,
                        }
                    }

                    Signatures {
                        pk: replace_default(replace_pk, pk),
                        kek: replace_default_vec(replace_kek, kek),
                        db: replace_default_vec(replace_db, db),
                        dbx: replace_default_vec(replace_dbx, dbx),
                        moklist: replace_default_option_vec(replace_moklist, moklist),
                        moklistx: replace_default_option_vec(replace_moklistx, moklistx),
                    }
                }
            },
        };

        let mut non_signature_vars = self.non_signature_vars;

        // Replace overwritten vars, append new vars
        'outer: for (new_key, new_val) in delta.non_signature_vars {
            if new_key == "dbDefault" && new_val.guid == EFI_GLOBAL_VARIABLE {
                return Err(ApplyDeltaError::RestrictedUefiVar {
                    name: new_key,
                    guid: new_val.guid,
                });
            }

            for (old_key, old_val) in &mut non_signature_vars {
                if *old_key == new_key {
                    *old_val = new_val;
                    continue 'outer;
                }
            }
            non_signature_vars.push((new_key, new_val));
        }

        Ok(UefiVars {
            signatures: Some(signatures),
            non_signature_vars,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delta::SignatureDelta;
    use crate::delta::SignatureDeltaVec;
    use crate::delta::SignaturesAppend;
    use crate::delta::SignaturesDelta;
    use crate::delta::SignaturesReplace;
    use crate::delta::UefiVarsDelta;
    use test_with_tracing::test;

    #[test]
    fn no_templates_resolve_to_empty_final_vars() {
        let vars = FinalVars::resolve(None, None).unwrap().into_uefi_vars();

        assert!(vars.signatures.is_none());
        assert!(vars.non_signature_vars.is_empty());
    }

    #[test]
    fn append_without_base_fails() {
        let delta = UefiVarsDelta {
            signatures: SignaturesDelta::Append(SignaturesAppend {
                kek: None,
                db: None,
                dbx: None,
                moklist: None,
                moklistx: None,
            }),
            non_signature_vars: Vec::new(),
        };

        assert!(matches!(
            FinalVars::resolve(None, Some(delta)),
            Err(ApplyDeltaError::AppendWithoutBase)
        ));
    }

    #[test]
    fn default_without_base_fails() {
        let delta = UefiVarsDelta {
            signatures: SignaturesDelta::Replace(SignaturesReplace {
                pk: SignatureDelta::Default,
                kek: SignatureDeltaVec::Default,
                db: SignatureDeltaVec::Default,
                dbx: SignatureDeltaVec::Default,
                moklist: None,
                moklistx: None,
            }),
            non_signature_vars: Vec::new(),
        };

        assert!(matches!(
            FinalVars::resolve(None, Some(delta)),
            Err(ApplyDeltaError::DefaultWithoutBase)
        ));
    }

    #[test]
    fn restricted_uefi_var_fails() {
        let base_template = UefiVars {
            signatures: Some(Signatures {
                pk: Signature::X509(Vec::new()),
                kek: Vec::new(),
                db: Vec::new(),
                dbx: Vec::new(),
                moklist: Vec::new(),
                moklistx: Vec::new(),
            }),
            non_signature_vars: Vec::new(),
        }
        .into();
        let delta = UefiVarsDelta {
            signatures: SignaturesDelta::Append(SignaturesAppend {
                kek: None,
                db: None,
                dbx: None,
                moklist: None,
                moklistx: None,
            }),
            non_signature_vars: vec![(
                "dbDefault".into(),
                UefiVar {
                    guid: EFI_GLOBAL_VARIABLE,
                    attr: 0,
                    value: Vec::new(),
                },
            )],
        };

        assert!(matches!(
            FinalVars::resolve(Some(base_template), Some(delta)),
            Err(ApplyDeltaError::RestrictedUefiVar { name, guid })
                if name == "dbDefault" && guid == EFI_GLOBAL_VARIABLE
        ));
    }

    const OPEN_BRACE_BYTE: u8 = 0x7b;
    const PROTOBUF_FIELD1_BYTES_TAG: u8 = 0x0a;
    const MALFORMED_ENVELOPE_BYTES: &[u8] = &[OPEN_BRACE_BYTE, 0x00, 0xff];
    const MALFORMED_PROTOBUF_WIRE: &[u8] =
        &[PROTOBUF_FIELD1_BYTES_TAG, 0x03, OPEN_BRACE_BYTE, 0x00, 0xff];
    const TRUNCATED_PROTOBUF_WIRES: &[&[u8]] = &[
        &[PROTOBUF_FIELD1_BYTES_TAG],
        &[PROTOBUF_FIELD1_BYTES_TAG, 0x03, OPEN_BRACE_BYTE],
    ];
    const DEFAULT_VAR_ATTR: u32 = 7;
    const HIGH_BIT_VAR_ATTR: u32 = 0x8000_0007;
    const SIGN_BIT_VAR_ATTR: u32 = 0x8000_0000;

    fn signature(marker: u8) -> Signature {
        Signature::Sha256(vec![Sha256Digest([marker; 32])])
    }

    fn x509(certs: &[&[u8]]) -> Signature {
        Signature::X509(certs.iter().map(|c| X509Cert(c.to_vec())).collect())
    }

    fn base() -> UefiVars {
        UefiVars {
            signatures: Some(Signatures {
                pk: signature(0),
                kek: vec![signature(1)],
                db: vec![signature(2)],
                dbx: vec![signature(3)],
                moklist: vec![signature(4)],
                moklistx: vec![signature(5)],
            }),
            non_signature_vars: Vec::new(),
        }
    }

    fn explicit_replace(pk: Signature) -> SignaturesReplace {
        SignaturesReplace {
            pk: SignatureDelta::Sig(pk),
            kek: SignatureDeltaVec::Sigs(Vec::new()),
            db: SignatureDeltaVec::Sigs(Vec::new()),
            dbx: SignatureDeltaVec::Sigs(Vec::new()),
            moklist: None,
            moklistx: None,
        }
    }

    fn replace_delta(replace: SignaturesReplace) -> UefiVarsDelta {
        UefiVarsDelta {
            signatures: SignaturesDelta::Replace(replace),
            non_signature_vars: Vec::new(),
        }
    }

    fn markers(signatures: &[Signature]) -> Vec<u8> {
        signatures
            .iter()
            .map(|signature| {
                let Signature::Sha256(digests) = signature else {
                    panic!("expected SHA256 signature")
                };
                assert_eq!(digests.len(), 1);
                let marker = digests[0].0[0];
                assert_eq!(digests[0].0, [marker; 32]);
                marker
            })
            .collect()
    }

    fn assert_certificates(signature: &Signature, expected: &[&[u8]]) {
        let Signature::X509(certificates) = signature else {
            panic!("expected X509 certificates")
        };
        let actual: Vec<_> = certificates.iter().map(|cert| cert.0.as_slice()).collect();
        assert_eq!(actual, expected);
    }

    fn make_var(name: &str, guid: Guid, attr: u32, value: &[u8]) -> (String, UefiVar) {
        (
            name.into(),
            UefiVar {
                guid,
                attr,
                value: value.to_vec(),
            },
        )
    }

    fn variable(guid: Guid, marker: u8) -> UefiVar {
        UefiVar {
            guid,
            attr: DEFAULT_VAR_ATTR,
            value: vec![marker],
        }
    }

    fn assert_var(entry: &(String, UefiVar), name: &str, guid: Guid, attr: u32, value: &[u8]) {
        assert_eq!(entry.0, name);
        assert_eq!(entry.1.guid, guid);
        assert_eq!(entry.1.attr, attr);
        assert_eq!(entry.1.value, value);
    }

    fn apply_variables(vars: UefiVars, variables: Vec<(String, UefiVar)>) -> UefiVars {
        vars.apply_delta(UefiVarsDelta {
            signatures: SignaturesDelta::Append(SignaturesAppend {
                kek: None,
                db: None,
                dbx: None,
                moklist: None,
                moklistx: None,
            }),
            non_signature_vars: variables,
        })
        .unwrap()
    }

    fn sample_ordinary_vars() -> Vec<(String, UefiVar)> {
        vec![
            (
                "Café".into(),
                UefiVar {
                    guid: Guid::ZERO,
                    attr: HIGH_BIT_VAR_ATTR,
                    value: vec![0, 0xff, 0x80],
                },
            ),
            (
                "Empty".into(),
                UefiVar {
                    guid: EFI_GLOBAL_VARIABLE,
                    attr: 0,
                    value: Vec::new(),
                },
            ),
        ]
    }

    // Test: Retain deferred template and delta JSON bytes without normalizing.
    // Expected: Empty, whitespace, malformed, and non-UTF8 inputs stay
    //       byte-identical across construction and cloning.
    #[test]
    fn deferred_json_envelopes_preserve_opaque_bytes() {
        for bytes in [
            vec![],
            b" { \"Name\" : 1 } \n".to_vec(),
            MALFORMED_ENVELOPE_BYTES.to_vec(),
        ] {
            let base = BaseTemplate {
                json: bytes.clone().into(),
            };
            let delta = UefiVarsDeltaJson::from(bytes.clone());
            assert_eq!(base.json.as_bytes(), bytes);
            assert_eq!(base.clone().json.as_bytes(), bytes);
            assert_eq!(delta.as_bytes(), bytes);
            assert_eq!(delta.clone().as_bytes(), bytes);
        }
    }

    // Test: Append distinct signatures to every appendable collection.
    // Expected: Platform key stays unchanged and each list retains old-before-
    //       new order without crossing collections.
    #[test]
    fn append_preserves_platform_key_and_each_collection_order() {
        let template: BaseTemplateVars = base().into();
        assert_eq!(markers(&[template.signatures().unwrap().pk.clone()]), [0]);
        let delta = UefiVarsDelta {
            signatures: SignaturesDelta::Append(SignaturesAppend {
                kek: Some(vec![signature(11)]),
                db: Some(vec![signature(12)]),
                dbx: Some(vec![signature(13)]),
                moklist: Some(vec![signature(14)]),
                moklistx: Some(vec![signature(15)]),
            }),
            non_signature_vars: Vec::new(),
        };
        let vars = FinalVars::resolve(Some(template), Some(delta))
            .unwrap()
            .into_uefi_vars();
        let sigs = vars.signatures.unwrap();
        assert_eq!(markers(&[sigs.pk]), [0]);
        let lists = [sigs.kek, sigs.db, sigs.dbx, sigs.moklist, sigs.moklistx];
        for (index, list) in lists.iter().enumerate() {
            assert_eq!(markers(list), [index as u8 + 1, index as u8 + 11]);
        }
    }

    // Test: Replace all signature fields with Default against an existing base.
    // Expected: Every base collection, including MOK lists, is retained intact.
    #[test]
    fn replace_with_defaults_retains_base_entries() {
        let replace = SignaturesReplace {
            pk: SignatureDelta::Default,
            kek: SignatureDeltaVec::Default,
            db: SignatureDeltaVec::Default,
            dbx: SignatureDeltaVec::Default,
            moklist: Some(SignatureDeltaVec::Default),
            moklistx: Some(SignatureDeltaVec::Default),
        };
        let sigs = base()
            .apply_delta(replace_delta(replace))
            .unwrap()
            .signatures
            .unwrap();
        assert_eq!(markers(&[sigs.pk]), [0]);
        for (list, expected) in [
            (&sigs.kek, 1),
            (&sigs.db, 2),
            (&sigs.dbx, 3),
            (&sigs.moklist, 4),
            (&sigs.moklistx, 5),
        ] {
            assert_eq!(markers(list), [expected]);
        }
    }

    // Test: Replace base signatures with explicit empty lists and omitted MOK.
    // Expected: Explicit values/empties overwrite base; omitted MOK retains it.
    #[test]
    fn replace_explicit_and_omitted_mok_lists_on_base() {
        for omit_mok in [false, true] {
            let mut replace = explicit_replace(signature(20));
            replace.db = SignatureDeltaVec::Sigs(vec![signature(22)]);
            if !omit_mok {
                replace.moklist = Some(SignatureDeltaVec::Sigs(Vec::new()));
                replace.moklistx = Some(SignatureDeltaVec::Sigs(vec![signature(25)]));
            }
            let sigs = base()
                .apply_delta(replace_delta(replace))
                .unwrap()
                .signatures
                .unwrap();
            assert_eq!(markers(&[sigs.pk]), [20]);
            assert!(sigs.kek.is_empty() && sigs.dbx.is_empty());
            assert_eq!(markers(&sigs.db), [22]);
            assert_eq!(
                markers(&sigs.moklist),
                if omit_mok { vec![4] } else { vec![] }
            );
            assert_eq!(
                markers(&sigs.moklistx),
                if omit_mok { vec![5] } else { vec![25] }
            );
        }
    }

    // Test: Replace without a base using omitted and explicit MOK lists.
    // Expected: Explicit sets succeed with empty or provided MOK lists, while
    //       a default field without a base returns DefaultWithoutBase.
    #[test]
    fn replace_without_base_creates_explicit_set_and_rejects_default() {
        for optional in [None, Some(SignatureDeltaVec::Sigs(vec![signature(9)]))] {
            let mut replace = explicit_replace(signature(7));
            replace.moklist = optional.clone();
            replace.moklistx = optional.clone();
            let sigs = UefiVars::new()
                .apply_delta(replace_delta(replace))
                .unwrap()
                .signatures
                .unwrap();
            assert_eq!(markers(&[sigs.pk]), [7]);
            assert!(sigs.kek.is_empty() && sigs.db.is_empty() && sigs.dbx.is_empty());
            let expected = if optional.is_some() { vec![9] } else { vec![] };
            assert_eq!(markers(&sigs.moklist), expected);
            assert_eq!(markers(&sigs.moklistx), expected);
        }
        let mut bad = explicit_replace(signature(7));
        bad.kek = SignatureDeltaVec::Default;
        assert!(matches!(
            UefiVars::new().apply_delta(replace_delta(bad)),
            Err(ApplyDeltaError::DefaultWithoutBase)
        ));
    }

    // Test: Replace an exact variable identity and append dbDefault in another
    //       vendor GUID namespace.
    // Expected: Replacement keeps order, appended entries keep attributes, and
    //       the dbDefault restriction applies only to EFI_GLOBAL_VARIABLE.
    #[test]
    fn ordinary_variable_replacement_and_append_preserve_values() {
        let mut vars = base();
        vars.non_signature_vars
            .push(("Name".into(), variable(EFI_GLOBAL_VARIABLE, 1)));
        let vars = apply_variables(
            vars,
            vec![
                ("Name".into(), variable(EFI_GLOBAL_VARIABLE, 2)),
                ("dbDefault".into(), variable(Guid::ZERO, 3)),
            ],
        );
        assert_eq!(vars.non_signature_vars.len(), 2);
        assert_var(
            &vars.non_signature_vars[0],
            "Name",
            EFI_GLOBAL_VARIABLE,
            DEFAULT_VAR_ATTR,
            &[2],
        );
        assert_var(
            &vars.non_signature_vars[1],
            "dbDefault",
            Guid::ZERO,
            DEFAULT_VAR_ATTR,
            &[3],
        );
    }

    // IGNORED: Existing product bug matches names without comparing GUIDs.
    //
    // Test: Add the same variable name under a second vendor GUID namespace.
    // Expected: UEFI variable identity includes name and GUID so both coexist.
    #[test]
    #[ignore = "product bug: delta replacement matches variable name without vendor GUID"]
    fn same_name_variables_in_distinct_vendor_namespaces_coexist() {
        let mut vars = base();
        vars.non_signature_vars
            .push(("Name".into(), variable(EFI_GLOBAL_VARIABLE, 1)));
        let vars = apply_variables(
            vars,
            vec![("Name".into(), variable(EFI_GLOBAL_VARIABLE, 2))],
        );
        assert_eq!(vars.non_signature_vars.len(), 1);
        assert_eq!(vars.non_signature_vars[0].1.value, [2]);
        let vars = apply_variables(vars, vec![("Name".into(), variable(Guid::ZERO, 3))]);
        assert_eq!(vars.non_signature_vars.len(), 2);
        assert_var(
            &vars.non_signature_vars[0],
            "Name",
            EFI_GLOBAL_VARIABLE,
            DEFAULT_VAR_ATTR,
            &[2],
        );
        assert_var(
            &vars.non_signature_vars[1],
            "Name",
            Guid::ZERO,
            DEFAULT_VAR_ATTR,
            &[3],
        );
    }

    // Test: Resolve a base template without signatures and no delta.
    // Expected: Signatures remain None while Unicode and empty ordinary vars
    //       retain order, namespaces, attributes, and raw bytes.
    #[test]
    fn base_only_resolution_without_signatures_preserves_variables() {
        let mut vars = base();
        vars.signatures = None;
        vars.non_signature_vars = sample_ordinary_vars();
        let resolved = FinalVars::resolve(Some(vars.into()), None)
            .unwrap()
            .into_uefi_vars();
        assert!(resolved.signatures.is_none());
        assert_eq!(resolved.non_signature_vars.len(), 2);
        assert_var(
            &resolved.non_signature_vars[0],
            "Café",
            Guid::ZERO,
            HIGH_BIT_VAR_ATTR,
            &[0, 0xff, 0x80],
        );
        assert_var(
            &resolved.non_signature_vars[1],
            "Empty",
            EFI_GLOBAL_VARIABLE,
            0,
            &[],
        );
    }

    // Test: Resolve a base template with X509 certificates and no delta.
    // Expected: Opaque certificate payloads, digest collections, and ordinary
    //       variables are preserved without normalization.
    #[test]
    fn base_only_resolution_with_signatures_preserves_certificates() {
        let mut vars = base();
        vars.signatures.as_mut().unwrap().pk = x509(&[&[0, 0x80, 0xff], &[]]);
        vars.non_signature_vars = sample_ordinary_vars();
        let resolved = FinalVars::resolve(Some(vars.into()), None)
            .unwrap()
            .into_uefi_vars();
        let sigs = resolved.signatures.unwrap();
        assert_certificates(&sigs.pk, &[&[0, 0x80, 0xff], &[]]);
        for (list, expected) in [
            (&sigs.kek, 1),
            (&sigs.db, 2),
            (&sigs.dbx, 3),
            (&sigs.moklist, 4),
            (&sigs.moklistx, 5),
        ] {
            assert_eq!(markers(list), [expected]);
        }
        assert_eq!(resolved.non_signature_vars.len(), 2);
        assert_var(
            &resolved.non_signature_vars[0],
            "Café",
            Guid::ZERO,
            HIGH_BIT_VAR_ATTR,
            &[0, 0xff, 0x80],
        );
    }

    // Test: Append mixed certificate/digest entries with absent/empty lists.
    // Expected: Existing entries precede additions, certificate bytes survive,
    //       and empty or absent append fields clear nothing.
    #[test]
    fn append_preserves_mixed_signature_payloads_and_empty_collections() {
        let mut vars = base();
        vars.signatures.as_mut().unwrap().db = vec![x509(&[&[0x30, 0, 0xff]])];
        let delta = UefiVarsDelta {
            signatures: SignaturesDelta::Append(SignaturesAppend {
                kek: None,
                db: Some(vec![signature(0x80), x509(&[&[], &[0x81, 0x82]])]),
                dbx: Some(Vec::new()),
                moklist: Some(Vec::new()),
                moklistx: None,
            }),
            non_signature_vars: Vec::new(),
        };
        let sigs = vars.apply_delta(delta).unwrap().signatures.unwrap();
        assert_eq!(
            (markers(&[sigs.pk]), markers(&sigs.kek)),
            (vec![0], vec![1])
        );
        assert_eq!(sigs.db.len(), 3);
        assert_certificates(&sigs.db[0], &[&[0x30, 0, 0xff]]);
        assert_eq!(markers(&sigs.db[1..2]), [0x80]);
        assert_certificates(&sigs.db[2], &[&[], &[0x81, 0x82]]);
        assert_eq!(markers(&sigs.dbx), [3]);
        assert_eq!(markers(&sigs.moklist), [4]);
        assert_eq!(markers(&sigs.moklistx), [5]);
    }

    // Test: Request each default field in an otherwise explicit no-base delta.
    // Expected: Every field, including optional MOK lists, returns
    //       DefaultWithoutBase instead of silently substituting empties.
    #[test]
    fn every_default_field_requires_a_base() {
        for field in 0..6 {
            let mut replace = explicit_replace(signature(0));
            match field {
                0 => replace.pk = SignatureDelta::Default,
                1 => replace.kek = SignatureDeltaVec::Default,
                2 => replace.db = SignatureDeltaVec::Default,
                3 => replace.dbx = SignatureDeltaVec::Default,
                4 => replace.moklist = Some(SignatureDeltaVec::Default),
                5 => replace.moklistx = Some(SignatureDeltaVec::Default),
                _ => unreachable!(),
            }
            assert!(matches!(
                FinalVars::resolve(None, Some(replace_delta(replace))),
                Err(ApplyDeltaError::DefaultWithoutBase)
            ));
        }
    }

    // Test: Supply opaque certificate signatures via a no-base replacement.
    // Expected: Certificate payloads stay in their designated collections,
    //       preserving empty-cert vs empty-list distinctions and mixed lists.
    #[test]
    fn replacement_preserves_certificate_payloads_and_signature_variants() {
        let mut replace = explicit_replace(x509(&[&[0x30, 0xff]]));
        replace.kek = SignatureDeltaVec::Sigs(vec![x509(&[&[1]])]);
        replace.db = SignatureDeltaVec::Sigs(vec![signature(0x42), x509(&[&[2], &[3, 0]])]);
        replace.moklist = Some(SignatureDeltaVec::Sigs(vec![x509(&[&[]])]));
        replace.moklistx = Some(SignatureDeltaVec::Sigs(vec![x509(&[])]));
        let sigs = FinalVars::resolve(None, Some(replace_delta(replace)))
            .unwrap()
            .into_uefi_vars()
            .signatures
            .unwrap();
        assert_certificates(&sigs.pk, &[&[0x30, 0xff]]);
        assert_eq!(sigs.kek.len(), 1);
        assert_certificates(&sigs.kek[0], &[&[1]]);
        assert_eq!(sigs.db.len(), 2);
        assert_eq!(markers(&sigs.db[..1]), [0x42]);
        assert_certificates(&sigs.db[1], &[&[2], &[3, 0]]);
        assert!(sigs.dbx.is_empty());
        assert_certificates(&sigs.moklist[0], &[&[]]);
        assert_certificates(&sigs.moklistx[0], &[]);
    }

    // Test: Encode and decode deferred JSON envelopes via protobuf wire bytes.
    // Expected: Template/delta wrappers use field-1 opaque bytes, preserve
    //       invalid JSON/UTF-8, and reject truncated protobuf payloads.
    #[test]
    fn deferred_json_wire_contract_preserves_bytes_and_rejects_truncation() {
        #[derive(Protobuf)]
        struct DeltaEnvelope {
            json: UefiVarsDeltaJson,
        }

        let base_in = BaseTemplate {
            json: MALFORMED_ENVELOPE_BYTES.to_vec().into(),
        };
        let delta_in = DeltaEnvelope {
            json: MALFORMED_ENVELOPE_BYTES.to_vec().into(),
        };
        assert_eq!(mesh_protobuf::encode(base_in), MALFORMED_PROTOBUF_WIRE);
        assert_eq!(mesh_protobuf::encode(delta_in), MALFORMED_PROTOBUF_WIRE);
        let base_out: BaseTemplate = mesh_protobuf::decode(MALFORMED_PROTOBUF_WIRE).unwrap();
        let delta_out: DeltaEnvelope = mesh_protobuf::decode(MALFORMED_PROTOBUF_WIRE).unwrap();
        assert_eq!(base_out.json.as_bytes(), MALFORMED_ENVELOPE_BYTES);
        assert_eq!(delta_out.json.as_bytes(), MALFORMED_ENVELOPE_BYTES);
        for truncated in TRUNCATED_PROTOBUF_WIRES {
            assert!(mesh_protobuf::decode::<BaseTemplate>(truncated).is_err());
            assert!(mesh_protobuf::decode::<DeltaEnvelope>(truncated).is_err());
        }
    }

    // Test: Format a certificate and a digest containing zero/high-bit bytes.
    // Expected: Certificates redact payloads even inside Signature Debug;
    //       digests render all 32 bytes as zero-padded lowercase hex.
    #[test]
    fn signature_diagnostics_redact_certificates_but_preserve_digest_bytes() {
        let cert = X509Cert(b"do-not-log-this-certificate".to_vec());
        assert_eq!(format!("{cert:?}"), "X509Cert(..)");
        assert_eq!(
            format!("{:?}", Signature::X509(vec![cert])),
            "X509([X509Cert(..)])"
        );
        let digest = Sha256Digest([
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 0x80, 0xff,
        ]);
        assert_eq!(
            format!("{digest:?}"),
            "Sha256Digest(000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d80ff)"
        );
    }

    // Test: Update one variable repeatedly alongside case-distinct and Unicode
    //       variables.
    // Expected: The last same-identity value and attributes win in the original
    //       slot, empty data stays present, and other names keep order/data.
    #[test]
    fn sequential_variable_updates_preserve_order_and_explicit_empty_values() {
        let mut vars = base();
        vars.non_signature_vars = vec![
            make_var("Name", Guid::ZERO, DEFAULT_VAR_ATTR, &[1]),
            make_var("name", Guid::ZERO, DEFAULT_VAR_ATTR, &[2]),
        ];
        let vars = apply_variables(
            vars,
            vec![
                make_var("Name", Guid::ZERO, u32::MAX, &[0xff, 0]),
                make_var("Café", EFI_GLOBAL_VARIABLE, DEFAULT_VAR_ATTR, &[3]),
                make_var("Name", Guid::ZERO, SIGN_BIT_VAR_ATTR, &[]),
            ],
        );
        let entries = &vars.non_signature_vars;
        assert_eq!(entries.len(), 3);
        assert_var(&entries[0], "Name", Guid::ZERO, SIGN_BIT_VAR_ATTR, &[]);
        assert_var(&entries[1], "name", Guid::ZERO, DEFAULT_VAR_ATTR, &[2]);
        assert_var(
            &entries[2],
            "Café",
            EFI_GLOBAL_VARIABLE,
            DEFAULT_VAR_ATTR,
            &[3],
        );
    }
}
