// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral unit tests for `ResourceResolver` and `Resource` envelopes.

// UNSAFETY: `register_static_resolvers!` expands to a linkme distributed
// slice element, which uses `link_section`.
#![expect(unsafe_code)]

use super::*;
use pal_async::async_test;
use std::future::Future;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::Poll;

enum ValueKind {}
impl ResourceKind for ValueKind {
    const NAME: &'static str = "behavior_value";
}
impl CanResolveTo<String> for ValueKind {
    type Input<'a> = &'a str;
}

enum OtherKind {}
impl ResourceKind for OtherKind {
    const NAME: &'static str = "behavior_other";
}
impl CanResolveTo<u32> for OtherKind {
    type Input<'a> = u32;
}

#[derive(MeshPayload)]
struct Value {
    value: u32,
}
impl ResourceId<ValueKind> for Value {
    const ID: &'static str = "value";
}
impl ResourceId<OtherKind> for Value {
    const ID: &'static str = "value";
}

#[derive(MeshPayload)]
struct AsyncValue {
    value: u32,
}
impl ResourceId<ValueKind> for AsyncValue {
    const ID: &'static str = "async";
}

#[derive(MeshPayload)]
struct InvalidValue {
    value: String,
}
impl ResourceId<ValueKind> for InvalidValue {
    const ID: &'static str = "value";
}

#[derive(MeshPayload)]
struct InvalidAsyncValue {
    value: String,
}
impl ResourceId<ValueKind> for InvalidAsyncValue {
    const ID: &'static str = "async";
}

#[derive(MeshPayload)]
struct StaticValue {
    value: u32,
}
impl ResourceId<ValueKind> for StaticValue {
    const ID: &'static str = "static";
}

#[derive(MeshPayload)]
struct StaticAsyncValue {
    value: u32,
}
impl ResourceId<ValueKind> for StaticAsyncValue {
    const ID: &'static str = "static-async";
}

struct Multiply(u32);
impl ResolveResource<ValueKind, Value> for Multiply {
    type Output = String;
    type Error = io::Error;
    fn resolve(&self, resource: Value, input: &str) -> Result<String, Self::Error> {
        if resource.value == 0 {
            return Err(io::Error::other("zero value rejected"));
        }
        Ok(format!("{input}{}", resource.value * self.0))
    }
}
impl ResolveResource<OtherKind, Value> for Multiply {
    type Output = u32;
    type Error = io::Error;
    fn resolve(&self, resource: Value, input: u32) -> Result<u32, Self::Error> {
        Ok(resource.value * self.0 + input)
    }
}

struct NestedResolver;
#[async_trait]
impl AsyncResolveResource<ValueKind, AsyncValue> for NestedResolver {
    type Output = String;
    type Error = ResolveError;
    async fn resolve(
        &self,
        resolver: &ResourceResolver,
        resource: AsyncValue,
        input: &str,
    ) -> Result<String, Self::Error> {
        let child = Resource::<ValueKind>::new(Value {
            value: resource.value,
        });
        resolver.resolve(child, input).await
    }
}

struct StaticResolver;
impl ResolveResource<ValueKind, StaticValue> for StaticResolver {
    type Output = String;
    type Error = io::Error;
    fn resolve(&self, resource: StaticValue, input: &str) -> Result<String, Self::Error> {
        Ok(format!("{input}{}", resource.value + 100))
    }
}
declare_static_resolver!(StaticResolver, (ValueKind, StaticValue));

struct StaticAsyncResolver;
#[async_trait]
impl AsyncResolveResource<ValueKind, StaticAsyncValue> for StaticAsyncResolver {
    type Output = String;
    type Error = ResolveError;
    async fn resolve(
        &self,
        resolver: &ResourceResolver,
        resource: StaticAsyncValue,
        input: &str,
    ) -> Result<String, Self::Error> {
        let child = Resource::new(StaticValue {
            value: resource.value,
        });
        resolver.resolve(child, input).await
    }
}
declare_static_async_resolver!(StaticAsyncResolver, (ValueKind, StaticAsyncValue));
register_static_resolvers!(StaticResolver, StaticAsyncResolver);

fn resolver() -> ResourceResolver {
    let mut resolver = ResourceResolver::new();
    resolver.add_resolver::<ValueKind, _, _, _>(Multiply(3));
    resolver.add_async_resolver(NestedResolver);
    resolver
}

fn roundtrip_serialized<K: ResourceKind>(resource: Resource<K>) -> Resource<K> {
    OwnedMessage::serialized(OwnedMessage::new(resource).serialize())
        .parse::<Resource<K>>()
        .unwrap()
}

// Test: Resolve a value with borrowed input and shared ID across two kinds.
// Expected: Each kind dispatches to its own resolver and output type without
//       confusing identical IDs in different kinds.
#[async_test]
async fn dynamic_resolvers_keep_resource_kinds_and_borrowed_inputs_separate() {
    let mut resolver = resolver();
    resolver.add_resolver::<OtherKind, _, _, _>(Multiply(5));
    let prefix = String::from("result=");
    let resource: Resource<ValueKind> = Value { value: 7 }.into_resource();
    assert_eq!(
        resolver.resolve(resource, &prefix).await.unwrap(),
        "result=21"
    );
    let resource = Resource::<OtherKind>::new(Value { value: 7 });
    assert_eq!(resolver.resolve(resource, 2).await.unwrap(), 37);
}

// Test: Resolve nested resources through dynamic and link-time async resolvers.
// Expected: Nested resolution forwards borrowed input and reaches the correct
//       synchronous resolver, including resolvers registered at link time.
#[async_test]
async fn asynchronous_resolvers_can_resolve_dynamic_and_static_children() {
    let resolver = resolver();
    let dynamic = Resource::new(AsyncValue { value: 11 });
    assert_eq!(
        resolver.resolve(dynamic, "dynamic=").await.unwrap(),
        "dynamic=33"
    );
    let link_time = Resource::new(StaticAsyncValue { value: 13 });
    assert_eq!(
        resolver.resolve(link_time, "static=").await.unwrap(),
        "static=113"
    );
}

// Test: Add a resolver after cloning an empty or already-populated resolver.
// Expected: New registrations affect only the modified clone; earlier clones
//       neither gain later entries nor lose their existing entries.
#[async_test]
async fn cloned_resolvers_isolate_later_registrations() {
    let original = ResourceResolver::new();
    let mut modified = original.clone();
    modified.add_resolver::<ValueKind, _, _, _>(Multiply(2));
    let res = || Resource::<ValueKind>::new(Value { value: 3 });
    assert!(matches!(
        original.resolve(res(), "").await,
        Err(ResolveError::NoResolver {
            kind: "behavior_value",
            ..
        })
    ));
    assert_eq!(modified.resolve(res(), "").await.unwrap(), "6");
    let mut extended = modified.clone();
    extended.add_async_resolver(NestedResolver);
    let async_res = || Resource::new(AsyncValue { value: 5 });
    assert_eq!(extended.resolve(async_res(), "").await.unwrap(), "10");
    assert!(matches!(
        modified.resolve(async_res(), "").await,
        Err(ResolveError::NoResolver {
            kind: "behavior_value",
            ..
        })
    ));
}

// Test: Resolve an unregistered resource kind/ID on an empty resolver.
// Expected: Returns NoResolver naming both the kind and resource ID.
#[async_test]
async fn missing_resolver_error_reports_kind_and_id() {
    let empty = ResourceResolver::new();
    let error = empty
        .resolve(Resource::<ValueKind>::new(PlatformResource), "")
        .await
        .unwrap_err();
    assert!(matches!(
        &error,
        ResolveError::NoResolver {
            kind: "behavior_value",
            id
        } if id == "platform"
    ));
    assert_eq!(error.to_string(), "no resolver for behavior_value:platform");
}

// Test: Resolve deliberately failing sync and async backend requests.
// Expected: ResolverError exposes kind and ID and preserves the root io::Error.
#[async_test]
async fn backend_errors_preserve_identity_and_source() {
    let resolver = resolver();
    for (resource, expected_id) in [
        (Resource::new(Value { value: 0 }), "value"),
        (Resource::new(AsyncValue { value: 0 }), "async"),
    ] {
        let error = resolver.resolve(resource, "").await.unwrap_err();
        let ResolveError::ResolverError { kind, id, source } = error else {
            panic!("expected backend failure");
        };
        assert_eq!((kind, id.as_ref()), ("behavior_value", expected_id));
        let mut root: &(dyn std::error::Error + 'static) = source.as_ref();
        while let Some(next) = root.source() {
            root = next;
        }
        let io_err = root.downcast_ref::<io::Error>().unwrap();
        assert_eq!(io_err.kind(), io::ErrorKind::Other);
        assert_eq!(io_err.to_string(), "zero value rejected");
    }
}

// Test: Decode incompatible payloads claiming sync and async resource IDs.
// Expected: Both paths return ParseError with the original kind and ID instead
//       of invoking a resolver with the wrong payload type.
#[async_test]
async fn incompatible_payloads_report_parse_errors() {
    let resolver = resolver();
    for resource in [
        Resource::new(InvalidValue {
            value: "invalid number".into(),
        }),
        Resource::new(InvalidAsyncValue {
            value: "invalid number".into(),
        }),
    ] {
        let expected_id = resource.id().to_owned();
        let error = resolver.resolve(resource, "").await.unwrap_err();
        assert!(matches!(
            error,
            ResolveError::ParseError {
                kind: "behavior_value",
                id,
                ..
            } if id == expected_id
        ));
    }
}

// Test: Register the same dynamic synchronous resource resolver twice.
// Expected: Registration panics and names the conflicting kind and ID.
#[test]
#[should_panic(expected = "duplicate resolver for behavior_value:value")]
fn duplicate_dynamic_sync_registration_is_rejected() {
    let mut resolver = resolver();
    resolver.add_resolver::<ValueKind, _, _, _>(Multiply(7));
}

// Test: Register the same dynamic asynchronous resource resolver twice.
// Expected: Registration panics and names the conflicting kind and ID.
#[test]
#[should_panic(expected = "duplicate resolver for behavior_value:async")]
fn duplicate_dynamic_async_registration_is_rejected() {
    let mut resolver = resolver();
    resolver.add_async_resolver(NestedResolver);
}

// Test: Dynamically register a resolver already registered at link time.
// Expected: Static registrations participate in duplicate detection.
#[test]
#[should_panic(expected = "duplicate resolver for behavior_value:static")]
fn duplicate_static_registration_is_rejected() {
    ResourceResolver::new().add_resolver(StaticResolver);
}

// Test: Format a resource for diagnostics without exposing its payload.
// Expected: The resource ID appears in Debug output while payload text does
//       not.
#[test]
fn resource_debug_output_reports_identity_without_payload() {
    let resource = Resource::<ValueKind>::new(InvalidValue {
        value: "private-payload".into(),
    });
    let text = format!("{resource:?}");
    assert!(text.contains("value"));
    assert!(!text.contains("private-payload"));
}

// Test: Resolve serialized envelopes after malformed sync and async payloads.
// Expected: Parse failures stay request-local; subsequent dynamic and static
//       resources retain their identity, payload, and borrowed input.
#[async_test]
async fn serialized_resource_failures_do_not_poison_later_resolution() {
    let resolver = resolver();
    for bad in [
        Resource::new(InvalidValue {
            value: "invalid integer".into(),
        }),
        Resource::new(InvalidAsyncValue {
            value: "invalid integer".into(),
        }),
    ] {
        let err = resolver
            .resolve(roundtrip_serialized(bad), "")
            .await
            .unwrap_err();
        assert!(matches!(err, ResolveError::ParseError { .. }));
    }
    let prefix = String::from("wire=");
    for (resource, expected) in [
        (Resource::new(Value { value: 7 }), "wire=21"),
        (Resource::new(AsyncValue { value: 11 }), "wire=33"),
        (Resource::new(StaticValue { value: 13 }), "wire=113"),
        (Resource::new(StaticAsyncValue { value: 17 }), "wire=117"),
    ] {
        let resource = roundtrip_serialized(resource);
        assert_eq!(resolver.resolve(resource, &prefix).await.unwrap(), expected);
    }
}

enum OwnedKind {}
impl ResourceKind for OwnedKind {
    const NAME: &'static str = "behavior_owned";
}
impl CanResolveTo<OwnedResult> for OwnedKind {
    type Input<'a> = &'a str;
}

#[derive(MeshPayload)]
struct OwnedRequest {
    label: String,
    lanes: Vec<u64>,
    bytes: Vec<u8>,
    gate: mesh::OneshotReceiver<()>,
    lease: mesh::OneshotSender<()>,
}
impl ResourceId<OwnedKind> for OwnedRequest {
    const ID: &'static str = "owned";
}

struct OwnedResult {
    label: String,
    lanes: Vec<u64>,
    bytes: Vec<u8>,
    prefix: String,
    lease: mesh::OneshotSender<()>,
}

struct OwnedResolver;
#[async_trait]
impl AsyncResolveResource<OwnedKind, OwnedRequest> for OwnedResolver {
    type Output = OwnedResult;
    type Error = io::Error;

    async fn resolve(
        &self,
        _resolver: &ResourceResolver,
        resource: OwnedRequest,
        input: &str,
    ) -> Result<OwnedResult, Self::Error> {
        resource
            .gate
            .await
            .map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err))?;
        Ok(OwnedResult {
            label: resource.label,
            lanes: resource.lanes,
            bytes: resource.bytes,
            prefix: input.to_owned(),
            lease: resource.lease,
        })
    }
}

fn owned_request(
    label: &str,
    lanes: Vec<u64>,
    bytes: Vec<u8>,
) -> (
    Resource<OwnedKind>,
    mesh::OneshotSender<()>,
    mesh::OneshotReceiver<()>,
) {
    let (ready, gate) = mesh::oneshot();
    let (lease, released) = mesh::oneshot();
    let req = Resource::new(OwnedRequest {
        label: label.into(),
        lanes,
        bytes,
        gate,
        lease,
    });
    (req, ready, released)
}

async fn assert_pending<F: Future + Unpin>(fut: &mut F) {
    poll_fn(|cx| {
        assert!(Pin::new(&mut *fut).poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

async fn assert_owned_resolves(
    resolver: &ResourceResolver,
    label: &str,
    lanes: Vec<u64>,
    bytes: Vec<u8>,
    prefix: &str,
    serialized: bool,
) {
    let (req, ready, mut released) = owned_request(label, lanes.clone(), bytes.clone());
    let req = if serialized {
        roundtrip_serialized(req)
    } else {
        req
    };
    ready.send(());
    let output = resolver.resolve(req, prefix).await.unwrap();
    assert_eq!(
        (output.label.as_str(), output.prefix.as_str()),
        (label, prefix)
    );
    assert_eq!((output.lanes, output.bytes), (lanes, bytes));
    assert_pending(&mut released).await;
    output.lease.send(());
    assert_eq!(released.await.unwrap(), ());
}

// Test: Resolve owned payloads directly and through serialized envelopes.
// Expected: Every field and borrowed input survives type erasure, and the
//       returned object holds the channel lease until explicitly signaled.
#[async_test]
async fn owned_payload_resolution_preserves_all_fields_and_transfers_ownership() {
    let mut resolver = ResourceResolver::new();
    resolver.add_async_resolver(OwnedResolver);
    let prefix = String::from("borrowed=");
    for serialized in [false, true] {
        assert_owned_resolves(
            &resolver,
            "disk-λ",
            vec![0, 0x1_0000_0001, u64::MAX],
            vec![0, 0x80, 0xff, 7],
            &prefix,
            serialized,
        )
        .await;
    }
}

// Test: Cancel a pending serialized request while a cloned resolver serves
//       peers.
// Expected: Cancellation closes both owned endpoints without affecting peers,
//       and subsequent requests of both kinds still resolve normally.
#[async_test]
async fn cancelled_resolution_releases_ownership_without_poisoning_peers() {
    let mut resolver = resolver();
    resolver.add_async_resolver(OwnedResolver);
    let peer = resolver.clone();
    let (req, ready, mut released) = owned_request("cancelled", vec![11], vec![19]);
    let mut pending = Box::pin(resolver.resolve(roundtrip_serialized(req), "cancel="));
    assert_pending(&mut pending).await;
    assert_pending(&mut released).await;
    assert!(!ready.is_closed());
    let peer_req = Resource::new(AsyncValue { value: 9 });
    assert_eq!(peer.resolve(peer_req, "peer=").await.unwrap(), "peer=27");
    drop(pending);
    assert!(ready.is_closed());
    assert!(matches!(released.await, Err(mesh::RecvError::Closed)));
    assert_owned_resolves(&peer, "fresh", vec![23, 29], vec![31, 37], "after=", false).await;
    let val = Resource::<ValueKind>::new(Value { value: 5 });
    assert_eq!(resolver.resolve(val, "orig=").await.unwrap(), "orig=15");
}
