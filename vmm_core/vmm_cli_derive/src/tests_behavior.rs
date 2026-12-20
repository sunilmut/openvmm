// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use syn::parse_quote;
use test_with_tracing::test;

const ERR_STRUCT_ONLY: &str = "KeyValueArgs may only be derived for structs";
const ERR_NAMED_FIELDS: &str = "KeyValueArgs requires named fields";
const ERR_ENUM_ONLY: &str = "KeyValueGroup may only be derived for enums";
const ERR_VARIANT_SHAPE: &str = "KeyValueGroup variants must be a unit or a single-field tuple";
const ERR_UNKNOWN_ATTR: &str = "unknown `kv` attribute";
const ERR_FLAG_PAIR: &str =
    "`flag` requires both `present` and `absent` (for non-bool fields), or neither (for bool)";

fn assert_struct_err(input: DeriveInput, expected: &str) {
    assert_eq!(expand_struct(input).unwrap_err().to_string(), expected);
}

fn assert_group_err(input: DeriveInput, expected: &str) {
    assert_eq!(expand_group(input).unwrap_err().to_string(), expected);
}

// Test: Expand the declarations used by the consumer integration tests.
// Expected: All supported field and group forms emit syntactically valid Rust.
#[test]
fn consumer_fixtures_expand_to_valid_rust() {
    let fixtures = syn::parse_file(include_str!("../tests/fixtures/mod.rs")).unwrap();
    for item in fixtures.items {
        let input: DeriveInput = syn::parse2(quote!(#item)).unwrap();
        let expanded = match &input.data {
            Data::Struct(_) => expand_struct(input),
            Data::Enum(_) => expand_group(input),
            Data::Union(_) => panic!("consumer fixture must be a struct or enum"),
        }
        .unwrap();
        syn::parse2::<syn::File>(expanded).unwrap();
    }
}

// Test: Apply struct derives to enum, union, tuple, and unit declarations.
// Expected: Unsupported shapes report specific compile diagnostics instead of
//       emitting an expansion.
#[test]
fn struct_derive_rejects_unsupported_shapes() {
    for input in [
        parse_quote!(
            enum Args {
                One,
            }
        ),
        parse_quote!(union Args { value: u8 }),
    ] {
        assert_struct_err(input, ERR_STRUCT_ONLY);
    }
    for input in [
        parse_quote!(
            struct Args(u8);
        ),
        parse_quote!(
            struct Args;
        ),
    ] {
        assert_struct_err(input, ERR_NAMED_FIELDS);
    }
}

// Test: Declare two positionals, bad tri-state flags, or half-mapped flags.
// Expected: Each ambiguous field declaration fails with its actionable error.
#[test]
fn ambiguous_field_modes_are_rejected() {
    let cases: [(DeriveInput, &str); 4] = [
        (
            parse_quote! {
                struct Args {
                    #[kv(positional)] first: String,
                    #[kv(positional)] second: String,
                }
            },
            "only one `positional` field is allowed",
        ),
        (
            parse_quote! {
                struct Args { #[kv(flag, present = true, absent = false)] flag: Option<bool> }
            },
            "`present`/`absent` are not allowed on an `Option<bool>` flag",
        ),
        (
            parse_quote! { struct Args { #[kv(flag, present = 8)] flag: u8 } },
            ERR_FLAG_PAIR,
        ),
        (
            parse_quote! { struct Args { #[kv(flag, absent = 3)] flag: u8 } },
            ERR_FLAG_PAIR,
        ),
    ];
    for (input, message) in cases {
        assert_struct_err(input, message);
    }
}

// Test: Use misspelled field or variant options in valid declarations.
// Expected: Both derives reject the unknown kv attribute rather than ignoring.
#[test]
fn unknown_attributes_are_rejected() {
    assert_struct_err(
        parse_quote! { struct Args { #[kv(defualt)] count: u32 } },
        ERR_UNKNOWN_ATTR,
    );
    assert_group_err(
        parse_quote! { enum Backend { #[kv(defualt)] Memory } },
        ERR_UNKNOWN_ATTR,
    );
}

// Test: Apply group derives to non-enums or variants with bad payload shapes.
// Expected: Invalid declarations fail with the matching type/variant error.
#[test]
fn group_derive_rejects_unsupported_shapes() {
    assert_group_err(
        parse_quote!(
            struct Backend {}
        ),
        ERR_ENUM_ONLY,
    );
    for input in [
        parse_quote!(
            enum Backend {
                File { path: String },
            }
        ),
        parse_quote!(
            enum Backend {
                File(String, u8),
            }
        ),
        parse_quote!(
            enum Backend {
                File(),
            }
        ),
    ] {
        assert_group_err(input, ERR_VARIANT_SHAPE);
    }
}

// Test: Mark a payload variant or two unit variants as the group default.
// Expected: Only one unit default is allowed; both violations report errors.
#[test]
fn group_defaults_must_be_unique_unit_variants() {
    assert_group_err(
        parse_quote! { enum Backend { #[kv(default)] File(String) } },
        "`#[kv(default)]` is only allowed on unit variants",
    );
    assert_group_err(
        parse_quote! { enum Backend { #[kv(default)] Memory, #[kv(default)] File } },
        "only one variant may be marked `#[kv(default)]`",
    );
}
