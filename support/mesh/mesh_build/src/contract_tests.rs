// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::MeshServiceGenerator;
use prost_build::ServiceGenerator;
use test_with_tracing::test;

fn method(name: &str, proto_name: &str, input: &str, output: &str) -> prost_build::Method {
    prost_build::Method {
        name: name.into(),
        proto_name: proto_name.into(),
        comments: Default::default(),
        input_type: input.into(),
        output_type: output.into(),
        input_proto_type: ".sample.Input".into(),
        output_proto_type: ".sample.Output".into(),
        options: Default::default(),
        client_streaming: false,
        server_streaming: false,
    }
}

fn service(name: &str, methods: Vec<prost_build::Method>) -> prost_build::Service {
    prost_build::Service {
        name: name.into(),
        proto_name: format!("{name}API"),
        package: "sample.directory".into(),
        comments: Default::default(),
        methods,
        options: Default::default(),
    }
}

fn generate(generator: &mut MeshServiceGenerator, definition: prost_build::Service) -> syn::File {
    let mut output = String::new();
    generator.generate(definition, &mut output);
    syn::parse_file(&output).unwrap()
}

fn rpc_enum(file: &syn::File) -> &syn::ItemEnum {
    let syn::Item::Enum(item) = &file.items[0] else {
        panic!("missing generated request enum");
    };
    item
}

fn request_type(variant: &syn::Variant) -> &syn::Type {
    let syn::Fields::Unnamed(fields) = &variant.fields else {
        panic!("missing request and response fields");
    };
    &fields.unnamed[0].ty
}

fn assert_function(implementation: &syn::ItemImpl, expected: &str) {
    let expected: syn::ImplItemFn = syn::parse_str(expected).unwrap();
    let actual = implementation
        .items
        .iter()
        .find_map(|item| match item {
            syn::ImplItem::Fn(item) if item.sig.ident == expected.sig.ident => Some(item),
            _ => None,
        })
        .unwrap();
    assert_eq!(actual.vis, expected.vis);
    assert_eq!(actual.sig, expected.sig);
    assert_eq!(actual.block, expected.block);
}

// Test: Generate two distinct RPC methods with a substituted request type.
// Expected: Generated AST uses each method's own wire name, request encoder,
//       response sender and success/error decoder, with the ServiceRpc ABI.
#[test]
fn generated_operations_route_each_method_and_its_request() {
    let file = generate(
        &mut MeshServiceGenerator::new().replace_type("wire::ReadRequest", "ReadRequest"),
        service(
            "Directory",
            vec![
                method(
                    "read_entry",
                    "ReadEntryV2",
                    "wire::ReadRequest",
                    "ReadReply",
                ),
                method("write_url", "WriteURL", "WriteRequest", "WriteReply"),
            ],
        ),
    );
    assert_eq!(file.items.len(), 3);
    let syn::Item::Impl(inherent) = &file.items[1] else {
        panic!("missing fail implementation");
    };
    assert!(inherent.trait_.is_none());
    assert_eq!(inherent.items.len(), 1);
    assert_function(
        inherent,
        r#"
        pub fn fail(self, status: ::mesh_rpc::service::Status) {
            match self {
                Directory::ReadEntry(_, response) => response.send(Err(status)),
                Directory::WriteUrl(_, response) => response.send(Err(status)),
            }
        }
        "#,
    );

    let syn::Item::Impl(rpc) = &file.items[2] else {
        panic!("missing ServiceRpc implementation");
    };
    assert_eq!(
        rpc.trait_,
        syn::parse_str::<syn::ItemImpl>("impl ::mesh_rpc::service::ServiceRpc for Directory {}")
            .unwrap()
            .trait_
    );
    assert_eq!(
        *rpc.self_ty,
        syn::parse_str::<syn::Type>("Directory").unwrap()
    );
    assert_eq!(rpc.items.len(), 5);
    assert_function(
        rpc,
        r#"
        fn method(&self) -> &'static str {
            match self {
                Directory::ReadEntry(_, _) => "ReadEntryV2",
                Directory::WriteUrl(_, _) => "WriteURL",
            }
        }
        "#,
    );
    assert_function(
        rpc,
        r#"
        fn encode(
            self,
            writer: ::mesh::payload::protobuf::FieldWriter<'_, '_, ::mesh::resource::Resource>,
        ) -> ::mesh::local_node::Port {
            match self {
                Directory::ReadEntry(req, port) => {
                    <<ReadRequest as ::mesh::payload::DefaultEncoding>::Encoding as ::mesh::payload::FieldEncode<_, _>>::write_field(req, writer);
                    port.into()
                }
                Directory::WriteUrl(req, port) => {
                    <<WriteRequest as ::mesh::payload::DefaultEncoding>::Encoding as ::mesh::payload::FieldEncode<_, _>>::write_field(req, writer);
                    port.into()
                }
            }
        }
        "#,
    );
    assert_function(
        rpc,
        r#"
        fn compute_size(&mut self, sizer: ::mesh::payload::protobuf::FieldSizer<'_>) {
            match self {
                Directory::ReadEntry(req, _) => {
                    <<ReadRequest as ::mesh::payload::DefaultEncoding>::Encoding as ::mesh::payload::FieldEncode::<_, ::mesh::resource::Resource>>::compute_field_size(req, sizer);
                }
                Directory::WriteUrl(req, _) => {
                    <<WriteRequest as ::mesh::payload::DefaultEncoding>::Encoding as ::mesh::payload::FieldEncode::<_, ::mesh::resource::Resource>>::compute_field_size(req, sizer);
                }
            }
        }
        "#,
    );
    assert_function(
        rpc,
        r#"
        fn decode(
            method: &str,
            port: ::mesh::local_node::Port,
            data: &[u8],
        ) -> Result<Self, (::mesh_rpc::service::ServiceRpcError, ::mesh::local_node::Port)> {
            match method {
                "ReadEntryV2" => {
                    match mesh::payload::decode(data) {
                        Ok(req) => Ok(Directory::ReadEntry(req, port.into())),
                        Err(e) => Err((::mesh_rpc::service::ServiceRpcError::InvalidInput(e), port)),
                    }
                }
                "WriteURL" => {
                    match mesh::payload::decode(data) {
                        Ok(req) => Ok(Directory::WriteUrl(req, port.into())),
                        Err(e) => Err((::mesh_rpc::service::ServiceRpcError::InvalidInput(e), port)),
                    }
                }
                _ => Err((::mesh_rpc::service::ServiceRpcError::UnknownMethod, port)),
            }
        }
        "#,
    );
}

// Test: Configure overlapping replacements and structurally equivalent paths.
// Expected: The first exact match wins without recursive substitution; spacing
//       is irrelevant, but generic arguments, qualification and nesting matter.
#[test]
fn replacements_are_structural_first_match_and_non_recursive() {
    let file = generate(
        &mut MeshServiceGenerator::new()
            .replace_type("wire::Request", "First")
            .replace_type("wire::Request", "Second")
            .replace_type("First", "Recursive")
            .replace_type("Vec<wire::Request>", "Bytes"),
        service(
            "Lookup",
            vec![
                method("exact", "Exact", "wire :: Request", "()"),
                method("generic", "Generic", "Vec < wire::Request >", "()"),
                method("different", "Different", "Vec<wire::Other>", "()"),
                method("absolute", "Absolute", "::wire::Request", "()"),
                method("nested", "Nested", "(wire::Request,)", "()"),
            ],
        ),
    );
    let variants = &rpc_enum(&file).variants;
    assert_eq!(variants.len(), 5);
    for (variant, expected) in variants.iter().zip([
        "First",
        "Bytes",
        "Vec<wire::Other>",
        "::wire::Request",
        "(wire::Request,)",
    ]) {
        assert_eq!(
            request_type(variant),
            &syn::parse_str::<syn::Type>(expected).unwrap()
        );
    }
}

// Test: Reuse a configured generator across populated and empty services.
// Expected: Output appends without altering its prefix or earlier service,
//       replacements persist, and method variants do not leak between calls.
#[test]
fn repeated_generation_appends_independent_services() {
    let mut generator = MeshServiceGenerator::new().replace_type("Request", "CustomRequest");
    let mut output = String::from("const PREFIX: u32 = 7;");
    let prefix = output.clone();
    let definitions = [
        service("First", vec![method("fetch", "Fetch", "Request", "Reply")]),
        service("Empty", vec![]),
        service("Last", vec![method("store", "Store", "Request", "Reply")]),
    ];
    let mut previous = prefix.clone();
    for definition in definitions {
        generator.generate(definition, &mut output);
        assert!(output.starts_with(&previous));
        previous = output.clone();
    }
    let file = syn::parse_file(&output).unwrap();
    assert_eq!(file.items.len(), 10);
    assert_eq!(file.items[0], syn::parse_str::<syn::Item>(&prefix).unwrap());
    for (items, (name, variant, wire_name)) in file.items[1..].chunks_exact(3).zip([
        ("First", Some("Fetch"), "sample.directory.FirstAPI"),
        ("Empty", None, "sample.directory.EmptyAPI"),
        ("Last", Some("Store"), "sample.directory.LastAPI"),
    ]) {
        let syn::Item::Enum(rpc) = &items[0] else {
            panic!("missing appended enum");
        };
        assert_eq!(rpc.ident, name);
        assert_eq!(rpc.variants.len(), usize::from(variant.is_some()));
        if let Some(variant) = variant {
            assert_eq!(rpc.variants[0].ident, variant);
            assert_eq!(
                request_type(&rpc.variants[0]),
                &syn::parse_str::<syn::Type>("CustomRequest").unwrap()
            );
        }
        let syn::Item::Impl(implementation) = &items[2] else {
            panic!("missing appended ServiceRpc implementation");
        };
        let syn::ImplItem::Const(identity) = &implementation.items[0] else {
            panic!("missing service identity");
        };
        assert_eq!(identity.ident, "NAME");
        assert_eq!(
            identity.expr,
            syn::parse_str::<syn::Expr>(&format!("{wire_name:?}")).unwrap()
        );
    }
}

// Test: Supply invalid Rust replacement configuration and malformed method types.
// Expected: Configuration panics rather than silently accepting invalid syntax;
//       generation identifies the bad type and leaves existing output intact.
#[test]
fn invalid_rust_types_fail_before_appending_output() {
    for (source, replacement) in [("()", "Valid"), ("Valid", "Vec<")] {
        assert!(
            std::panic::catch_unwind(|| {
                MeshServiceGenerator::new().replace_type(source, replacement)
            })
            .is_err()
        );
    }
    for (input, response, invalid) in [("Vec<", "Reply", "Vec<"), ("Request", "[u8;", "[u8;")] {
        let mut output = String::from("fn existing() {}");
        let before = output.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            MeshServiceGenerator::new().generate(
                service("Invalid", vec![method("call", "Call", input, response)]),
                &mut output,
            );
        }));
        let panic = result.expect_err("malformed type must not produce Rust output");
        let message = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .unwrap();
        assert!(
            message.contains(&format!("failed to parse type {invalid}:")),
            "{message}"
        );
        assert_eq!(output, before);
    }
}
