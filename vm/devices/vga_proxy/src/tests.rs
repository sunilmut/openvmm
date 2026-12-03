// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use chipset_device::io::deferred::DeferredToken;
use chipset_device::pci::PciConfigByteEnable;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Wake};
use test_with_tracing::test;
use vmcore::save_restore::SaveRestore;

#[derive(Default)]
struct Ports {
    active: Arc<Mutex<Vec<RangeInclusive<u16>>>>,
}

struct PortLease {
    active: Arc<Mutex<Vec<RangeInclusive<u16>>>>,
    range: RangeInclusive<u16>,
}

impl Drop for PortLease {
    fn drop(&mut self) {
        self.active.lock().retain(|r| *r != self.range);
    }
}

impl RegisterHostIoPortFastPath for Ports {
    fn register(&self, range: RangeInclusive<u16>) -> Box<dyn Send> {
        self.active.lock().push(range.clone());
        Box::new(PortLease {
            active: self.active.clone(),
            range,
        })
    }
}

enum HostRequest {
    Read(u16, mesh::OneshotSender<u32>),
    Write(u16, u32, mesh::OneshotSender<()>),
}

#[derive(Default)]
struct Host {
    requests: Mutex<VecDeque<HostRequest>>,
}

#[async_trait::async_trait]
impl ProxyVgaPciCfgAccess for Host {
    async fn vga_proxy_pci_read(&self, offset: u16) -> u32 {
        let (send, recv) = mesh::oneshot();
        self.requests
            .lock()
            .push_back(HostRequest::Read(offset, send));
        recv.await.unwrap()
    }

    async fn vga_proxy_pci_write(&self, offset: u16, value: u32) {
        let (send, recv) = mesh::oneshot();
        self.requests
            .lock()
            .push_back(HostRequest::Write(offset, value, send));
        recv.await.unwrap()
    }
}

impl Host {
    // Observe the next request at the host interface, not proxy-device state.
    fn next(&self) -> HostRequest {
        self.requests.lock().pop_front().unwrap()
    }
}

#[derive(Default)]
struct WakeFlag(AtomicBool);

impl Wake for WakeFlag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

// Require an asynchronously completed PCI operation.
fn deferred(result: IoResult) -> DeferredToken {
    let IoResult::Defer(token) = result else {
        panic!("expected deferred PCI access");
    };
    token
}

// Test: Check legacy PCI/port routing, reject straddling PIO, and drop queued IO.
// Expected: Named regions and BDF retain their legacy assignments; read buffers
//       stay unchanged, the read reports NoResponse, and all leases are released.
#[test]
fn host_port_leases_and_abandoned_reads_follow_device_lifetime() {
    let ports = Ports::default();
    let mut device = VgaProxyDevice::new(Arc::new(Host::default()), &ports);
    assert_eq!(
        *ports.active.lock(),
        [0x4ae8..=0x4ae9, 0x3b0..=0x3bf, 0x3c0..=0x3cf, 0x3d0..=0x3df]
    );
    assert_eq!(
        device.supports_pci().unwrap().suggested_bdf(),
        Some((0, 8, 0))
    );
    let mut bytes = [0xa5; 2];
    let pio = device.supports_pio().unwrap();
    assert_eq!(
        pio.get_static_regions(),
        [
            ("s3", 0x4ae8..=0x4ae9),
            ("mda", 0x3b0..=0x3bf),
            ("vga", 0x3c0..=0x3cf),
            ("cga", 0x3d0..=0x3df),
        ]
    );
    assert!(matches!(
        pio.io_read(0x3cf, &mut bytes),
        IoResult::Err(IoError::InvalidAccessSize)
    ));
    assert_eq!(bytes, [0xa5; 2]);
    assert!(matches!(
        pio.io_write(0x3cf, &[1, 2]),
        IoResult::Err(IoError::InvalidAccessSize)
    ));
    assert_eq!(pio.get_static_regions()[2].1, 0x3c0..=0x3cf);
    let mut value = 0;
    let mut token = deferred(device.supports_pci().unwrap().pci_cfg_read(
        0x10,
        ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
    ));
    drop(device);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        token.poll_read(&mut cx, &mut [0; 4]),
        Poll::Ready(Err(IoError::NoResponse))
    ));
    assert!(ports.active.lock().is_empty());
}

// Test: Complete two host reads out of order across a proxy lifecycle transition.
// Expected: Each token receives its own exact DWORD, pending buffers stay intact,
//       and host/queue readiness wakes the poller without losing accepted work.
#[test]
fn pending_reads_keep_their_identity_across_lifecycle_transitions() {
    let host = Arc::new(Host::default());
    let mut device = VgaProxyDevice::new(host.clone(), &Ports::default());
    let wake = Arc::new(WakeFlag::default());
    let waker = Waker::from(wake.clone());
    let mut cx = Context::from_waker(&waker);
    device.supports_poll_device().unwrap().poll_device(&mut cx);
    let mut value = 0;
    let mut first = deferred(device.pci_cfg_read(
        0x10,
        ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
    ));
    assert!(wake.0.swap(false, Ordering::SeqCst));
    let mut second = deferred(device.pci_cfg_read(
        0x14,
        ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
    ));
    device.poll_device(&mut cx);
    let HostRequest::Read(0x10, first_reply) = host.next() else {
        panic!("expected the first host read");
    };
    let HostRequest::Read(0x14, second_reply) = host.next() else {
        panic!("expected the second host read");
    };
    let mut bytes = [0xa5; 4];
    assert!(first.poll_read(&mut cx, &mut bytes).is_pending());
    second_reply.send(0x55667788);
    assert!(wake.0.swap(false, Ordering::SeqCst));
    device.poll_device(&mut cx);
    assert!(matches!(
        second.poll_read(&mut cx, &mut bytes),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(bytes, [0x88, 0x77, 0x66, 0x55]);
    bytes.fill(0xa5);
    assert!(first.poll_read(&mut cx, &mut bytes).is_pending());
    assert_eq!(bytes, [0xa5; 4]);
    device.start();
    assert!(std::pin::pin!(device.stop()).poll(&mut cx).is_ready());
    let saved = device.save().unwrap();
    device.restore(saved).unwrap();
    assert!(std::pin::pin!(device.reset()).poll(&mut cx).is_ready());
    device.start();
    first_reply.send(0x11223344);
    device.poll_device(&mut cx);
    assert!(matches!(
        first.poll_read(&mut cx, &mut bytes),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(bytes, [0x44, 0x33, 0x22, 0x11]);
}

// Test: Forward PCI writes with each of the fifteen valid byte-enable masks.
// Expected: Full writes bypass a host read; partial writes preserve disabled
//       lanes, and completion is withheld until the host acknowledges the write.
#[test]
fn writes_preserve_byte_lanes_and_wait_for_host_acknowledgment() {
    for (enable, value, expected) in [
        (PciConfigByteEnable::FULL, 0x11223344, 0x11223344),
        (PciConfigByteEnable::BYTE2, 0x00550000, 0xa155c3d4),
        (
            PciConfigByteEnable::new(0b0101).unwrap(),
            0x11223344,
            0xa122c344,
        ),
        (PciConfigByteEnable::BYTE0, 0x11223344, 0xa1b2c344),
        (PciConfigByteEnable::BYTE1, 0x11223344, 0xa1b233d4),
        (PciConfigByteEnable::LOW_WORD, 0x11223344, 0xa1b23344),
        (
            PciConfigByteEnable::new(0b0110).unwrap(),
            0x11223344,
            0xa12233d4,
        ),
        (
            PciConfigByteEnable::new(0b0111).unwrap(),
            0x11223344,
            0xa1223344,
        ),
        (PciConfigByteEnable::BYTE3, 0x11223344, 0x11b2c3d4),
        (
            PciConfigByteEnable::new(0b1001).unwrap(),
            0x11223344,
            0x11b2c344,
        ),
        (
            PciConfigByteEnable::new(0b1010).unwrap(),
            0x11223344,
            0x11b233d4,
        ),
        (
            PciConfigByteEnable::new(0b1011).unwrap(),
            0x11223344,
            0x11b23344,
        ),
        (PciConfigByteEnable::HIGH_WORD, 0x11223344, 0x1122c3d4),
        (
            PciConfigByteEnable::new(0b1101).unwrap(),
            0x11223344,
            0x1122c344,
        ),
        (
            PciConfigByteEnable::new(0b1110).unwrap(),
            0x11223344,
            0x112233d4,
        ),
    ] {
        let host = Arc::new(Host::default());
        let mut device = VgaProxyDevice::new(host.clone(), &Ports::default());
        let mut cx = Context::from_waker(Waker::noop());
        let mut token =
            deferred(device.pci_cfg_write(0x10, ByteEnabledDwordWrite::new(value, enable)));
        device.poll_device(&mut cx);
        if !enable.is_full() {
            let HostRequest::Read(0x10, reply) = host.next() else {
                panic!("expected the partial-write host read");
            };
            assert!(token.poll_write(&mut cx).is_pending());
            reply.send(0xa1b2c3d4);
            device.poll_device(&mut cx);
        }
        let HostRequest::Write(0x10, value, reply) = host.next() else {
            panic!("expected the host write");
        };
        assert_eq!(value, expected);
        assert!(token.poll_write(&mut cx).is_pending());
        reply.send(());
        device.poll_device(&mut cx);
        assert!(matches!(token.poll_write(&mut cx), Poll::Ready(Ok(()))));
    }
}

struct CommandStatus(AtomicU32);

#[async_trait::async_trait]
impl ProxyVgaPciCfgAccess for CommandStatus {
    async fn vga_proxy_pci_read(&self, offset: u16) -> u32 {
        assert_eq!(offset, 4);
        self.0.load(Ordering::SeqCst)
    }

    async fn vga_proxy_pci_write(&self, offset: u16, value: u32) {
        assert_eq!(offset, 4);
        // Model PCI Status write-one-to-clear bits beside the writable Command.
        self.0
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |old| {
                Some((old & !value & 0xffff0000) | (value & 0xffff))
            })
            .unwrap();
    }
}

// IGNORED: Reproduced a product bug: a partial write echoes unselected W1C
//       Status bits back to the host, clearing them during a Command-only write.
//
// Test: Enable memory decoding while a PCI Status parity-error bit is set.
// Expected: A low-word Command write leaves the unselected W1C Status bit set.
#[test]
#[ignore = "product bug: partial Command writes clear unselected W1C Status bits"]
fn command_write_does_not_clear_unselected_pci_status() {
    let host = Arc::new(CommandStatus(AtomicU32::new(0x80000000)));
    let mut device = VgaProxyDevice::new(host.clone(), &Ports::default());
    let mut cx = Context::from_waker(Waker::noop());
    let mut token = deferred(device.pci_cfg_write(
        4,
        ByteEnabledDwordWrite::new(2, PciConfigByteEnable::LOW_WORD),
    ));
    device.poll_device(&mut cx);
    assert!(matches!(token.poll_write(&mut cx), Poll::Ready(Ok(()))));
    assert_eq!(host.0.load(Ordering::SeqCst), 0x80000002);
}

// Test: Replace an idle poller's waker, enqueue a write, then acknowledge it.
// Expected: Only the current poller wakes for queued work and host readiness;
//       the deferred write completes only after the host acknowledges it.
#[test]
fn writes_wake_the_latest_poller_and_wait_for_acknowledgment() {
    let host = Arc::new(Host::default());
    let mut device = VgaProxyDevice::new(host.clone(), &Ports::default());
    let old = Arc::new(WakeFlag::default());
    let current = Arc::new(WakeFlag::default());
    let old_waker = Waker::from(old.clone());
    let current_waker = Waker::from(current.clone());
    device.poll_device(&mut Context::from_waker(&old_waker));
    let mut cx = Context::from_waker(&current_waker);
    device.poll_device(&mut cx);

    let mut token = deferred(device.pci_cfg_write(
        0xfc,
        ByteEnabledDwordWrite::with_all_bytes_enabled(0x89abcdef),
    ));
    assert!(current.0.swap(false, Ordering::SeqCst));
    assert!(!old.0.load(Ordering::SeqCst));
    assert!(token.poll_write(&mut cx).is_pending());
    device.poll_device(&mut cx);
    let HostRequest::Write(0xfc, 0x89abcdef, reply) = host.next() else {
        panic!("expected the original register and full write value");
    };
    assert!(token.poll_write(&mut cx).is_pending());
    reply.send(());
    assert!(current.0.swap(false, Ordering::SeqCst));
    assert!(!old.0.load(Ordering::SeqCst));
    device.poll_device(&mut cx);
    assert!(matches!(token.poll_write(&mut cx), Poll::Ready(Ok(()))));
    device.poll_device(&mut cx);
    assert!(host.requests.lock().is_empty());
}

// Test: Drop a proxy with a partial write queued, reading, or awaiting write ACK.
// Expected: Every abandoned write reports NoResponse, with no premature host
//       write before the read completes and no duplicate request on destruction.
#[test]
fn abandoned_writes_report_no_response_at_each_host_phase() {
    for phase in 0..=2 {
        let host = Arc::new(Host::default());
        let mut device = VgaProxyDevice::new(host.clone(), &Ports::default());
        let mut cx = Context::from_waker(Waker::noop());
        let mut token = deferred(device.pci_cfg_write(
            0x100,
            ByteEnabledDwordWrite::new(0x11223344, PciConfigByteEnable::HIGH_WORD),
        ));
        assert!(token.poll_write(&mut cx).is_pending());
        if phase >= 1 {
            device.poll_device(&mut cx);
        }
        if phase == 2 {
            let HostRequest::Read(0x100, reply) = host.next() else {
                panic!("expected a host read before a partial write");
            };
            reply.send(0xa1b2c3d4);
            device.poll_device(&mut cx);
        }
        assert!(token.poll_write(&mut cx).is_pending());
        drop(device);
        assert!(matches!(
            token.poll_write(&mut cx),
            Poll::Ready(Err(IoError::NoResponse))
        ));
        match phase {
            0 => {}
            1 => assert!(matches!(host.next(), HostRequest::Read(0x100, _))),
            2 => assert!(matches!(
                host.next(),
                HostRequest::Write(0x100, 0x1122c3d4, _)
            )),
            _ => unreachable!(),
        }
        assert!(host.requests.lock().is_empty());
    }
}

// Test: Restore into another proxy, reset pending mixed IO, and finish out of order.
// Expected: Stateless restore neither imports nor cancels requests; a ready
//       partial write bypasses a stalled read, and the source remains independent.
#[test]
fn restored_proxy_keeps_mixed_requests_and_other_devices_independent() {
    let source_host = Arc::new(Host::default());
    let target_host = Arc::new(Host::default());
    let mut source = VgaProxyDevice::new(source_host.clone(), &Ports::default());
    let mut target = VgaProxyDevice::new(target_host.clone(), &Ports::default());
    let mut cx = Context::from_waker(Waker::noop());
    let mut source_value = 0xa5a5a5a5;
    let mut source_token = deferred(source.pci_cfg_read(
        0x10,
        ByteEnabledDwordRead::with_all_bytes_enabled(&mut source_value),
    ));
    source.poll_device(&mut cx);
    let HostRequest::Read(0x10, source_reply) = source_host.next() else {
        panic!("expected the source read");
    };

    target.restore(source.save().unwrap()).unwrap();
    target.poll_device(&mut cx);
    assert!(target_host.requests.lock().is_empty());
    let mut target_value = 0x5a5a5a5a;
    let mut target_read = deferred(target.pci_cfg_read(
        0xffc,
        ByteEnabledDwordRead::with_all_bytes_enabled(&mut target_value),
    ));
    let mut target_write = deferred(target.pci_cfg_write(
        0x100,
        ByteEnabledDwordWrite::new(0xffff5566, PciConfigByteEnable::LOW_WORD),
    ));
    target.poll_device(&mut cx);
    let HostRequest::Read(0xffc, target_reply) = target_host.next() else {
        panic!("expected the complete extended configuration offset");
    };
    let HostRequest::Read(0x100, merge_reply) = target_host.next() else {
        panic!("expected the partial-write read at its own register");
    };
    target.restore(source.save().unwrap()).unwrap();
    assert!(std::pin::pin!(target.reset()).poll(&mut cx).is_ready());
    merge_reply.send(0xa1b2c3d4);
    target.poll_device(&mut cx);
    let HostRequest::Write(0x100, 0xa1b25566, write_reply) = target_host.next() else {
        panic!("expected a merged write despite the stalled earlier read");
    };
    assert!(target_write.poll_write(&mut cx).is_pending());
    write_reply.send(());
    target.poll_device(&mut cx);
    assert!(matches!(
        target_write.poll_write(&mut cx),
        Poll::Ready(Ok(()))
    ));
    let mut bytes = [0xa5; 4];
    assert!(target_read.poll_read(&mut cx, &mut bytes).is_pending());
    assert!(source_token.poll_read(&mut cx, &mut bytes).is_pending());
    assert_eq!(bytes, [0xa5; 4]);
    assert_eq!(source_value, 0xa5a5a5a5);
    assert_eq!(target_value, 0x5a5a5a5a);

    target_reply.send(0x87654321);
    target.poll_device(&mut cx);
    assert!(matches!(
        target_read.poll_read(&mut cx, &mut bytes),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(bytes, [0x21, 0x43, 0x65, 0x87]);
    bytes.fill(0xa5);
    assert!(source_token.poll_read(&mut cx, &mut bytes).is_pending());
    assert_eq!(bytes, [0xa5; 4]);
    source_reply.send(0x01234567);
    source.poll_device(&mut cx);
    assert!(matches!(
        source_token.poll_read(&mut cx, &mut bytes),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(bytes, [0x67, 0x45, 0x23, 0x01]);
    source.poll_device(&mut cx);
    target.poll_device(&mut cx);
    assert!(source_host.requests.lock().is_empty());
    assert!(target_host.requests.lock().is_empty());
}

// Test: Drop a partial-write token after its host read has been accepted.
// Expected: Losing the completion consumer does not cancel the accepted write;
//       its exact merged value reaches the host once and polling stays usable.
#[test]
fn dropped_completion_token_does_not_cancel_an_accepted_write() {
    let host = Arc::new(Host::default());
    let mut device = VgaProxyDevice::new(host.clone(), &Ports::default());
    let mut cx = Context::from_waker(Waker::noop());
    let token = deferred(device.pci_cfg_write(
        0x24,
        ByteEnabledDwordWrite::new(0x00007700, PciConfigByteEnable::BYTE1),
    ));
    device.poll_device(&mut cx);
    let HostRequest::Read(0x24, read_reply) = host.next() else {
        panic!("expected the accepted read-modify-write request");
    };
    drop(token);
    read_reply.send(0x12345678);
    device.poll_device(&mut cx);
    let HostRequest::Write(0x24, 0x12347778, write_reply) = host.next() else {
        panic!("expected the accepted write despite its dropped consumer");
    };
    write_reply.send(());
    device.poll_device(&mut cx);
    let mut value = 0;
    let mut next = deferred(device.pci_cfg_read(
        0x28,
        ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
    ));
    device.poll_device(&mut cx);
    let HostRequest::Read(0x28, read_reply) = host.next() else {
        panic!("expected the subsequent independent read");
    };
    read_reply.send(0x89abcdef);
    device.poll_device(&mut cx);
    let mut bytes = [0; 4];
    assert!(matches!(
        next.poll_read(&mut cx, &mut bytes),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(bytes, [0xef, 0xcd, 0xab, 0x89]);
    device.poll_device(&mut cx);
    assert!(host.requests.lock().is_empty());
}
