// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::MeshServiceGenerator;
use prost_build::ServiceGenerator;
use test_with_tracing::test;

const STORAGE_PACKAGE: &str = "sample.storage";
const DIRECTORY_PACKAGE: &str = "sample.directory";
const UNKNOWN_METHOD_ERR_EXPR: &str =
    "Err((::mesh_rpc::service::ServiceRpcError::UnknownMethod, port))";
const INVALID_INPUT_ERR_EXPR: &str =
    "Err((::mesh_rpc::service::ServiceRpcError::InvalidInput(e), port))";

const EXPECTED_FAIL_FN: &str = r#"
pub fn fail(self, status: ::mesh_rpc::service::Status) {
    match self {
        Directory::ReadEntry(_, response) => response.send(Err(status)),
        Directory::WriteUrl(_, response) => response.send(Err(status)),
    }
}
"#;

const EXPECTED_METHOD_FN: &str = r#"
fn method(&self) -> &'static str {
    match self {
        Directory::ReadEntry(_, _) => "ReadEntryV2",
        Directory::WriteUrl(_, _) => "WriteURL",
    }
}
"#;

const EXPECTED_ENCODE_FN: &str = r#"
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
"#;

const EXPECTED_COMPUTE_SIZE_FN: &str = r#"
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
"#;

const EXPECTED_DECODE_FN: &str = r#"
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
"#;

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

fn service(package: &str, name: &str, methods: Vec<prost_build::Method>) -> prost_build::Service {
    prost_build::Service {
        name: name.into(),
        proto_name: format!("{name}API"),
        package: package.into(),
        comments: Default::default(),
        methods,
        options: Default::default(),
    }
}

fn storage_service() -> prost_build::Service {
    service(
        STORAGE_PACKAGE,
        "Storage",
        vec![method(
            "get_http_status",
            "GetHTTPStatus",
            "Request",
            "Response",
        )],
    )
}

fn directory_service() -> prost_build::Service {
    service(
        DIRECTORY_PACKAGE,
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
    )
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

fn assert_variant_types(variant: &syn::Variant, name: &str, request: &str, response: &str) {
    assert_eq!(variant.ident, name);
    let syn::Fields::Unnamed(fields) = &variant.fields else {
        panic!("RPC variant must carry request and response channel");
    };
    assert_eq!(fields.unnamed.len(), 2);
    assert_eq!(
        fields.unnamed[0].ty,
        syn::parse_str::<syn::Type>(request).unwrap()
    );
    let channel = format!(
        "::mesh::OneshotSender<::core::result::Result<{response}, ::mesh_rpc::service::Status>>"
    );
    assert_eq!(
        fields.unnamed[1].ty,
        syn::parse_str::<syn::Type>(&channel).unwrap()
    );
}

fn find_impl_fn<'a>(implementation: &'a syn::ItemImpl, name: &str) -> &'a syn::ImplItemFn {
    implementation
        .items
        .iter()
        .find_map(|item| match item {
            syn::ImplItem::Fn(item) if item.sig.ident == name => Some(item),
            _ => None,
        })
        .unwrap()
}

fn find_impl_const<'a>(implementation: &'a syn::ItemImpl, name: &str) -> &'a syn::Expr {
    implementation
        .items
        .iter()
        .find_map(|item| match item {
            syn::ImplItem::Const(item) if item.ident == name => Some(&item.expr),
            _ => None,
        })
        .unwrap()
}

fn assert_enum_variants(file: &syn::File, expected: &[(&str, &str, &str)]) {
    let rpc = rpc_enum(file);
    assert_eq!(rpc.variants.len(), expected.len());
    for (variant, &(name, req, resp)) in rpc.variants.iter().zip(expected) {
        assert_variant_types(variant, name, req, resp);
    }
}

fn find_decode_match(file: &syn::File) -> &syn::ExprMatch {
    let syn::Item::Impl(implementation) = &file.items[2] else {
        panic!("missing RPC trait implementation");
    };
    let decode = find_impl_fn(implementation, "decode");
    let syn::Stmt::Expr(syn::Expr::Match(methods), _) = &decode.block.stmts[0] else {
        panic!("decoder must select a method before decoding input");
    };
    methods
}

fn assert_service_chunk(
    items: &[syn::Item],
    name: &str,
    variant: Option<(&str, &str, &str)>,
    wire_const: &str,
) {
    let syn::Item::Enum(rpc) = &items[0] else {
        panic!("missing appended enum");
    };
    assert_eq!(rpc.ident, name);
    assert_eq!(rpc.variants.len(), usize::from(variant.is_some()));
    if let Some((v, req, resp)) = variant {
        assert_variant_types(&rpc.variants[0], v, req, resp);
    }
    let syn::Item::Impl(imp) = &items[2] else {
        panic!("missing appended ServiceRpc impl");
    };
    assert_eq!(
        find_impl_const(imp, "NAME"),
        &syn::parse_str::<syn::Expr>(wire_const).unwrap()
    );
}

fn assert_function(implementation: &syn::ItemImpl, expected: &str) {
    let expected: syn::ImplItemFn = syn::parse_str(expected).unwrap();
    let actual = find_impl_fn(implementation, &expected.sig.ident.to_string());
    assert_eq!(actual.vis, expected.vis);
    assert_eq!(actual.sig, expected.sig);
    assert_eq!(actual.block, expected.block);
}

// Test: Generate a service after existing Rust source with distinct Rust and
//       protobuf service and method names.
// Expected: Output stays parseable, preserves the preceding item, and emits
//       the expected RPC enum variant and channel types.
#[test]
fn generated_service_preserves_existing_items_and_enum_types() {
    let mut output = String::from("fn existing() {}");
    MeshServiceGenerator::new().generate(storage_service(), &mut output);
    let file = syn::parse_file(&output).unwrap();
    assert_eq!(file.items.len(), 4);
    let syn::Item::Fn(existing) = &file.items[0] else {
        panic!("existing item was overwritten");
    };
    assert_eq!(existing.sig.ident, "existing");
    let syn::Item::Enum(rpc) = &file.items[1] else {
        panic!("missing RPC enum");
    };
    assert_eq!(rpc.ident, "Storage");
    assert_eq!(rpc.variants.len(), 1);
    assert_variant_types(&rpc.variants[0], "GetHttpStatus", "Request", "Response");
}

// Test: Inspect the generated ServiceRpc NAME constant and method() dispatch
//       when protobuf names differ from Rust identifier casing.
// Expected: NAME uses "<package>.<proto_name>" and method() returns the exact
//       protobuf method wire name.
#[test]
fn generated_service_preserves_wire_name_and_method_identity() {
    let file = generate(&mut MeshServiceGenerator::new(), storage_service());
    let syn::Item::Impl(implementation) = &file.items[2] else {
        panic!("missing RPC trait implementation");
    };
    assert_eq!(
        find_impl_const(implementation, "NAME"),
        &syn::parse_str::<syn::Expr>("\"sample.storage.StorageAPI\"").unwrap()
    );
    let method_fn = find_impl_fn(implementation, "method");
    let syn::Stmt::Expr(syn::Expr::Match(methods), _) = &method_fn.block.stmts[0] else {
        panic!("method identity must dispatch on the RPC variant");
    };
    assert_eq!(methods.arms.len(), 1);
    assert_eq!(
        *methods.arms[0].body,
        syn::parse_str::<syn::Expr>("\"GetHTTPStatus\"").unwrap()
    );
}

// Test: Replace qualified request/response types alongside unrelated qualified
//       types and unit messages.
// Expected: Only exact configured types change; unrelated and unit variants
//       retain their original request and response channel types.
#[test]
fn type_replacements_are_exact_and_preserve_unrelated_messages() {
    let methods = vec![
        method(
            "get_http_status",
            "GetHTTPStatus",
            "message::Request",
            "message::Response",
        ),
        method(
            "unrelated",
            "Unrelated",
            "other::Request",
            "other::Response",
        ),
        method("empty", "Empty", "()", "()"),
    ];
    let mut generator = MeshServiceGenerator::new()
        .replace_type("Unused", "Never")
        .replace_type("message::Request", "Box<[u8]>")
        .replace_type("message::Response", "(u32, bool)");
    let file = generate(&mut generator, service(STORAGE_PACKAGE, "Storage", methods));
    assert_enum_variants(
        &file,
        &[
            ("GetHttpStatus", "Box<[u8]>", "(u32, bool)"),
            ("Unrelated", "other::Request", "other::Response"),
            ("Empty", "()", "()"),
        ],
    );
}

// Test: Generate ServiceRpc::decode for populated and empty services.
// Expected: Unknown methods return UnknownMethod with the caller's port, and
//       malformed method payloads return InvalidInput with the caller's port.
#[test]
fn generated_decoder_preserves_port_on_unknown_and_invalid_input() {
    let unknown_expr = syn::parse_str::<syn::Expr>(UNKNOWN_METHOD_ERR_EXPR).unwrap();
    let invalid_expr = syn::parse_str::<syn::Expr>(INVALID_INPUT_ERR_EXPR).unwrap();
    for empty in [false, true] {
        let mut definition = storage_service();
        if empty {
            definition.methods.clear();
        }
        let file = generate(&mut MeshServiceGenerator::new(), definition);
        let methods = find_decode_match(&file);
        assert_eq!(methods.arms.len(), if empty { 1 } else { 2 });
        let unknown = methods.arms.last().unwrap();
        assert!(matches!(unknown.pat, syn::Pat::Wild(_)));
        assert_eq!(*unknown.body, unknown_expr);
        if !empty {
            let syn::Expr::Block(block) = &*methods.arms[0].body else {
                panic!("missing request decoder");
            };
            let syn::Stmt::Expr(syn::Expr::Match(req), _) = &block.block.stmts[0] else {
                panic!("request decoding must handle success and failure");
            };
            assert_eq!(req.arms.len(), 2);
            assert_eq!(*req.arms[1].body, invalid_expr);
        }
    }
}

// Test: Generate a two-method service and inspect its inherent fail() impl,
//       ServiceRpc trait header, and method() routing.
// Expected: Inherent fail() sends Err(status) per variant and ServiceRpc
//       implements the exact trait path and per-variant method names.
#[test]
fn generated_fail_and_method_routing_match_service_rpc_abi() {
    let mut generator =
        MeshServiceGenerator::new().replace_type("wire::ReadRequest", "ReadRequest");
    let file = generate(&mut generator, directory_service());
    assert_eq!(file.items.len(), 3);
    let syn::Item::Impl(inherent) = &file.items[1] else {
        panic!("missing fail implementation");
    };
    assert!(inherent.trait_.is_none());
    assert_eq!(inherent.items.len(), 1);
    assert_function(inherent, EXPECTED_FAIL_FN);

    let syn::Item::Impl(rpc) = &file.items[2] else {
        panic!("missing ServiceRpc implementation");
    };
    let expected_trait =
        syn::parse_str::<syn::ItemImpl>("impl ::mesh_rpc::service::ServiceRpc for Directory {}")
            .unwrap()
            .trait_;
    assert_eq!(rpc.trait_, expected_trait);
    assert_eq!(
        *rpc.self_ty,
        syn::parse_str::<syn::Type>("Directory").unwrap()
    );
    assert_eq!(rpc.items.len(), 5);
    assert_function(rpc, EXPECTED_METHOD_FN);
}

// Test: Generate a two-method service with a replaced request type and
//       inspect encode(), compute_size(), and decode().
// Expected: Each generated function routes every method variant with its
//       resolved request type and exact ServiceRpc error handling.
#[test]
fn generated_encode_compute_size_and_decode_route_each_method() {
    let mut generator =
        MeshServiceGenerator::new().replace_type("wire::ReadRequest", "ReadRequest");
    let file = generate(&mut generator, directory_service());
    let syn::Item::Impl(rpc) = &file.items[2] else {
        panic!("missing ServiceRpc implementation");
    };
    assert_function(rpc, EXPECTED_ENCODE_FN);
    assert_function(rpc, EXPECTED_COMPUTE_SIZE_FN);
    assert_function(rpc, EXPECTED_DECODE_FN);
}

// Test: Configure overlapping replacements and structurally equivalent paths.
// Expected: The first exact match wins without recursive substitution; spacing
//       is ignored, while generics, qualification, and nesting stay distinct.
#[test]
fn replacements_are_structural_first_match_and_non_recursive() {
    let mut generator = MeshServiceGenerator::new()
        .replace_type("wire::Request", "First")
        .replace_type("wire::Request", "Second")
        .replace_type("First", "Recursive")
        .replace_type("Vec<wire::Request>", "Bytes");
    let methods = vec![
        method("exact", "Exact", "wire :: Request", "()"),
        method("generic", "Generic", "Vec < wire::Request >", "()"),
        method("different", "Different", "Vec<wire::Other>", "()"),
        method("absolute", "Absolute", "::wire::Request", "()"),
        method("nested", "Nested", "(wire::Request,)", "()"),
    ];
    let file = generate(
        &mut generator,
        service(DIRECTORY_PACKAGE, "Lookup", methods),
    );
    assert_enum_variants(
        &file,
        &[
            ("Exact", "First", "()"),
            ("Generic", "Bytes", "()"),
            ("Different", "Vec<wire::Other>", "()"),
            ("Absolute", "::wire::Request", "()"),
            ("Nested", "(wire::Request,)", "()"),
        ],
    );
}

type ServiceChunkSpec<'a> = (&'a str, Option<(&'a str, &'a str, &'a str)>, &'a str);

const APPENDED_SERVICE_SPECS: &[ServiceChunkSpec<'static>] = &[
    (
        "First",
        Some(("Fetch", "CustomRequest", "Reply")),
        "\"sample.directory.FirstAPI\"",
    ),
    ("Empty", None, "\"sample.directory.EmptyAPI\""),
    (
        "Last",
        Some(("Store", "CustomRequest", "Reply")),
        "\"sample.directory.LastAPI\"",
    ),
];

// Test: Reuse a configured generator across populated and empty services.
// Expected: Output appends after the prefix, replacements persist across
//       calls, and method variants do not leak between services.
#[test]
fn repeated_generation_appends_independent_services() {
    let mut generator = MeshServiceGenerator::new().replace_type("Request", "CustomRequest");
    let prefix = "const PREFIX: u32 = 7;";
    let mut output = String::from(prefix);
    let mut previous = output.clone();
    let defs = [
        ("First", Some(("fetch", "Fetch"))),
        ("Empty", None),
        ("Last", Some(("store", "Store"))),
    ];
    for (name, op) in defs {
        let methods = op
            .map(|(m, p)| vec![method(m, p, "Request", "Reply")])
            .unwrap_or_default();
        generator.generate(service(DIRECTORY_PACKAGE, name, methods), &mut output);
        assert!(output.starts_with(&previous));
        previous = output.clone();
    }
    let file = syn::parse_file(&output).unwrap();
    assert_eq!(file.items.len(), 10);
    assert_eq!(file.items[0], syn::parse_str::<syn::Item>(prefix).unwrap());
    for (chunk, &(name, variant, wire)) in
        file.items[1..].chunks_exact(3).zip(APPENDED_SERVICE_SPECS)
    {
        assert_service_chunk(chunk, name, variant, wire);
    }
}

// Test: Pass non-path source or malformed replacement Rust syntax to
//       replace_type.
// Expected: Configuration panics instead of accepting invalid type syntax.
#[test]
fn invalid_replacement_config_panics() {
    for (source, replacement) in [("()", "Valid"), ("Valid", "Vec<")] {
        assert!(
            std::panic::catch_unwind(|| {
                MeshServiceGenerator::new().replace_type(source, replacement)
            })
            .is_err()
        );
    }
}

// Test: Generate a service whose method input or output type is malformed
//       Rust syntax.
// Expected: Generation panics naming the bad type and leaves existing output
//       buffer bytes untouched.
#[test]
fn malformed_method_types_panic_without_appending_output() {
    for (input, response, invalid) in [("Vec<", "Reply", "Vec<"), ("Request", "[u8;", "[u8;")] {
        let mut output = String::from("fn existing() {}");
        let before = output.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let def = service(
                DIRECTORY_PACKAGE,
                "Invalid",
                vec![method("call", "Call", input, response)],
            );
            MeshServiceGenerator::new().generate(def, &mut output);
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
