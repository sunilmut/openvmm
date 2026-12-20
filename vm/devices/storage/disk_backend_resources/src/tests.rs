// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::layer::RamDiskLayerHandle;
use mesh::OwnedMessage;
use pal_async::async_test;
use std::convert::Infallible;
use test_with_tracing::test;
use vm_resource::CanResolveTo;
use vm_resource::ResolveResource;
use vm_resource::ResourceResolver;

const SMALL_LAYER_LEN: u64 = 8192;
const LARGE_LAYER_LEN: u64 = 1 << 40;
const SECTOR_SIZE_4K: u32 = 4096;
const SECTOR_SIZE_512: u32 = 512;

#[derive(Copy, Clone)]
struct LayerSpec {
    len: Option<u64>,
    sector_size: Option<u32>,
    read_cache: bool,
    write_through: bool,
}

impl LayerSpec {
    fn settings(self) -> LayerSettings {
        LayerSettings {
            len: self.len,
            sector_size: self.sector_size,
        }
    }

    fn into_description(self) -> DiskLayerDescription {
        DiskLayerDescription {
            layer: RamDiskLayerHandle {
                len: self.len,
                sector_size: self.sector_size,
            }
            .into_resource(),
            read_cache: self.read_cache,
            write_through: self.write_through,
        }
    }
}

const TOP_LAYER_SPEC: LayerSpec = LayerSpec {
    len: Some(SMALL_LAYER_LEN),
    sector_size: Some(SECTOR_SIZE_4K),
    read_cache: true,
    write_through: true,
};
const MIDDLE_LAYER_SPEC: LayerSpec = LayerSpec {
    len: None,
    sector_size: None,
    read_cache: false,
    write_through: true,
};
const BOTTOM_LAYER_SPEC: LayerSpec = LayerSpec {
    len: Some(LARGE_LAYER_LEN),
    sector_size: Some(SECTOR_SIZE_512),
    read_cache: false,
    write_through: false,
};

#[derive(Debug, PartialEq, Eq)]
struct LayerSettings {
    len: Option<u64>,
    sector_size: Option<u32>,
}

impl CanResolveTo<LayerSettings> for DiskLayerHandleKind {
    type Input<'a> = ();
}

struct RamResolver;

impl ResolveResource<DiskLayerHandleKind, RamDiskLayerHandle> for RamResolver {
    type Output = LayerSettings;
    type Error = Infallible;

    fn resolve(&self, handle: RamDiskLayerHandle, _: ()) -> Result<LayerSettings, Infallible> {
        Ok(LayerSettings {
            len: handle.len,
            sector_size: handle.sector_size,
        })
    }
}

fn transfer(handle: LayeredDiskHandle) -> LayeredDiskHandle {
    OwnedMessage::serialized(OwnedMessage::new(handle).serialize())
        .parse()
        .unwrap()
}

// Test: Wrap a RAM layer with inherited sizing through the single-layer helper
//       and transfer its configuration through a serialized resource message.
// Expected: Exactly one RAM layer is emitted, without enabling read caching
//           or forwarding writes to a nonexistent lower layer.
#[test]
fn single_layer_preserves_default_io_policy() {
    let handle = transfer(LayeredDiskHandle::single_layer(RamDiskLayerHandle {
        len: None,
        sector_size: None,
    }));
    let [description] = &handle.layers[..] else {
        panic!("single-layer configuration did not contain exactly one layer");
    };
    assert_eq!(description.layer.id(), RamDiskLayerHandle::ID);
    assert!(!description.read_cache);
    assert!(!description.write_through);
}

// Test: Transfer three same-type layers with distinct sizing and policies,
//       then resolve each opaque child through a configuration-only stub.
// Expected: Layer order, inherited vs. explicit sizing, full 64-bit lengths,
//           and per-layer policies survive despite identical resource IDs.
#[async_test]
async fn serialized_layers_keep_order_payloads_and_policies() {
    let expected = [TOP_LAYER_SPEC, MIDDLE_LAYER_SPEC, BOTTOM_LAYER_SPEC];
    let bottom = RamDiskLayerHandle {
        len: BOTTOM_LAYER_SPEC.len,
        sector_size: BOTTOM_LAYER_SPEC.sector_size,
    };
    let handle = transfer(LayeredDiskHandle {
        layers: vec![
            TOP_LAYER_SPEC.into_description(),
            MIDDLE_LAYER_SPEC.into_description(),
            bottom.into_resource().into(),
        ],
    });
    let mut resolver = ResourceResolver::new();
    resolver.add_resolver(RamResolver);
    assert_eq!(handle.layers.len(), expected.len());
    for (description, spec) in handle.layers.into_iter().zip(expected) {
        assert_eq!(description.read_cache, spec.read_cache);
        assert_eq!(description.write_through, spec.write_through);
        assert_eq!(
            resolver.resolve(description.layer, ()).await.unwrap(),
            spec.settings()
        );
    }
}
