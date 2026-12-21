// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for async chipset device construction and cancellation.

use super::*;
use std::cell::Cell;
use std::future::Future;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;

async fn wait_until(ready: &Cell<bool>) {
    std::future::poll_fn(|_| {
        if ready.get() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

// Test: Suspend add_async after mapping a dynamic region, then complete it.
// Expected: Routes remain unmapped while suspended and publish on completion.
#[test]
fn add_async_publishes_routes_only_after_completion() {
    let chipset = TestChipset::default();
    let ready = Cell::new(false);
    let mut construction = std::pin::pin!(chipset.device_builder("async-device").add_async(
        async |services| {
            let mut region = services.register_mmio().new_io_region("async-dynamic", 4);
            region.map(100);
            wait_until(&ready).await;
            Device::new(Some(region), true)
        }
    ));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(construction.as_mut().poll(&mut cx).is_pending());
    assert_unmapped(&chipset, &[10, 100]);
    ready.set(true);
    let Poll::Ready(result) = construction.as_mut().poll(&mut cx) else {
        panic!("constructor did not complete");
    };
    let device = result.unwrap();
    for address in [10, 100] {
        let mut data = [0; 4];
        assert_eq!(chipset.mmio_read(address, &mut data), Some(()));
        assert_eq!(data, [1, 2, 3, 4]);
    }
    assert_eq!(device.lock().region.as_ref().unwrap().addr(), Some(100));
}

// Test: Construct a device via try_add_async that resolves immediately.
// Expected: Typed device handle is returned and static MMIO routes dispatch.
#[test]
fn try_add_async_publishes_ready_device() {
    let chipset = TestChipset::default();
    let mut construction = std::pin::pin!(
        chipset
            .device_builder("fallible-async")
            .try_add_async(async |_| Ok::<_, std::io::Error>(Device::new(None, true)))
    );
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(result) = construction.as_mut().poll(&mut cx) else {
        panic!("ready constructor did not complete");
    };
    let _device = result.unwrap();
    let mut data = [0; 4];
    assert_eq!(chipset.mmio_read(10, &mut data), Some(()));
    assert_eq!(data, [1, 2, 3, 4]);
}

// Test: Return an error from an asynchronous device constructor.
// Expected: Named public error retains source error and installs no route.
#[test]
fn async_constructor_failure_keeps_source_and_no_route() {
    let chipset = TestChipset::default();
    let mut construction = std::pin::pin!(
        chipset
            .device_builder::<Device>("async-failure")
            .try_add_async(async |_| Err(std::io::Error::other("async fixture failure")))
    );
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Err(error)) = construction.as_mut().poll(&mut cx) else {
        panic!("constructor error not returned");
    };
    assert_eq!(error.to_string(), "could not initialize async-failure");
    assert_eq!(
        error.source().unwrap().source().unwrap().to_string(),
        "async fixture failure"
    );
    assert_unmapped(&chipset, &[10]);
}

// Test: Drop a suspended try_add_async future after mapping a dynamic region,
// then construct another device at a different dynamic address.
// Expected: Cancelled device never publishes; later device routes cleanly.
#[test]
fn cancelled_async_construction_never_publishes_incomplete_device() {
    let chipset = TestChipset::default();
    let mut construction = Box::pin(
        chipset
            .device_builder::<Device>("cancelled-async")
            .try_add_async(async |services| {
                let mut region = services.register_mmio().new_io_region("cancelled", 4);
                region.map(100);
                std::future::pending::<()>().await;
                Ok::<_, std::io::Error>(Device::new(Some(region), true))
            }),
    );
    let mut cx = Context::from_waker(Waker::noop());
    assert!(construction.as_mut().poll(&mut cx).is_pending());
    drop(construction);
    assert_unmapped(&chipset, &[10, 100, 103]);
    let device = add_dynamic_device(&chipset, "completed-after-cancel", "completed", Some(200));
    assert_eq!(chipset.mmio_write(200, &[0x81, 0, 0xff, 0x27]), Some(()));
    for address in [10, 200, 203] {
        let mut data = [0; 4];
        assert_eq!(chipset.mmio_read(address, &mut data), Some(()));
        assert_eq!(data, [0x81, 0, 0xff, 0x27]);
    }
    assert_eq!(device.lock().writes, [(200, vec![0x81, 0, 0xff, 0x27])]);
    assert_unmapped(&chipset, &[100]);
}
