// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Framebuffer, VGA, RAM range, firmware, VPCI, VMGS, and cancellation tests.

use super::wire::Host;
use super::wire::setup;
use crate::GuestEmulationTransportClient;
use crate::error::CreateRamGpaRangeError;
use crate::error::LoadFirmwareError;
use crate::error::MapFramebufferError;
use crate::error::UnmapFramebufferError;
use crate::error::VmgsIoError;
use crate::error::VpciControlError;
use get_protocol as p;
use pal_async::DefaultDriver;
use pal_async::async_test;
use test_with_tracing::test;
use zerocopy::IntoBytes;

async fn check_framebuffer_status(
    client: &GuestEmulationTransportClient,
    host: &mut Host,
    st: u32,
) {
    let map_req = p::MapFramebufferRequest::new(0x1234_5000);
    let map_resp = p::MapFramebufferResponse::new(p::MapFramebufferStatus(st));
    let res = host
        .exchange(
            client.map_framebuffer(0x1234_5000),
            map_req.as_bytes(),
            map_resp.as_bytes(),
        )
        .await;
    if st == 0 {
        res.unwrap();
    } else {
        assert!(matches!(res, Err(MapFramebufferError(s)) if s.0 == st));
    }
    let unmap_resp = p::UnmapFramebufferResponse::new(p::UnmapFramebufferStatus(st));
    let res = host
        .exchange(
            client.unmap_framebuffer(),
            p::UnmapFramebufferRequest::new().as_bytes(),
            unmap_resp.as_bytes(),
        )
        .await;
    if st == 0 {
        res.unwrap();
    } else {
        assert!(matches!(res, Err(UnmapFramebufferError(s)) if s.0 == st));
    }
}

// Test: Map and unmap a framebuffer with success, failure, and unknown codes.
// Expected: Only SUCCESS succeeds; non-zero statuses return typed errors.
#[async_test]
async fn framebuffer_requests_preserve_addresses_and_host_failures(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    for status in [0, 1, 99] {
        check_framebuffer_status(&client, &mut host, status).await;
    }
}

// Test: Read and write proxied VGA PCI registers over GET.
// Expected: Offsets, values, and readback words survive wire round-trip.
#[async_test]
async fn vga_proxy_pci_requests_preserve_wire_parameters(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    let read = host
        .exchange(
            client.vga_proxy_pci_read(0x123),
            p::VgaProxyPciReadRequest::new(0x123).as_bytes(),
            p::VgaProxyPciReadResponse::new(0xdead_beef).as_bytes(),
        )
        .await;
    assert_eq!(read, 0xdead_beef);
    host.exchange(
        client.vga_proxy_pci_write(0x44, 0x8765_4321),
        p::VgaProxyPciWriteRequest::new(0x44, 0x8765_4321).as_bytes(),
        p::VgaProxyPciWriteResponse::new().as_bytes(),
    )
    .await;
}

// Test: Create and reset a host RAM GPA range with ROM flag enabled.
// Expected: Slot, address, length, and ROM flags match; handle resets slot.
#[async_test]
async fn ram_range_create_and_reset_preserve_wire_parameters(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    let flags = p::CreateRamGpaRangeFlags::new().with_rom_mb(true);
    let req = p::CreateRamGpaRangeRequest::new(7, 0x1000, 4, 2, flags);
    let ok = p::CreateRamGpaRangeResponse::new(p::CreateRamGpaRangeStatus::SUCCESS);
    let handle = host
        .exchange(
            client.create_ram_gpa_range(7, 0x1000, 4, 2, flags),
            req.as_bytes(),
            ok.as_bytes(),
        )
        .await
        .unwrap();
    host.exchange(
        client.reset_ram_gpa_range(handle),
        p::ResetRamGpaRangeRequest::new(7).as_bytes(),
        p::ResetRamGpaRangeResponse::new().as_bytes(),
    )
    .await;
}

async fn exchange_load_fw(
    client: &GuestEmulationTransportClient,
    host: &mut Host,
    status: p::LoadFirmwareStatus,
) -> Result<u64, LoadFirmwareError> {
    let req = p::LoadFirmwareRequest::new(0x9876_5432);
    let rsp = p::LoadFirmwareResponse::new(status, 0x1_2345_6789);
    host.exchange(
        client.load_firmware(0x9876_5432),
        req.as_bytes(),
        rsp.as_bytes(),
    )
    .await
}

// Test: Reject RAM-range creation and firmware load, then succeed on retry.
// Expected: Typed status errors propagate and a later load returns its offset.
#[async_test]
async fn ram_and_firmware_failures_are_reported_without_poisoning_transport(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    let flags = p::CreateRamGpaRangeFlags::new();
    let ram_req = p::CreateRamGpaRangeRequest::new(9, 0x1000, 2, 0, flags);
    let ram_err = p::CreateRamGpaRangeResponse::new(p::CreateRamGpaRangeStatus::SLOT_OCCUPIED);
    let ram_res = host
        .exchange(
            client.create_ram_gpa_range(9, 0x1000, 2, 0, flags),
            ram_req.as_bytes(),
            ram_err.as_bytes(),
        )
        .await;
    assert!(matches!(
        ram_res,
        Err(CreateRamGpaRangeError(
            p::CreateRamGpaRangeStatus::SLOT_OCCUPIED
        ))
    ));
    let fw_err = exchange_load_fw(&client, &mut host, p::LoadFirmwareStatus(99)).await;
    assert!(matches!(
        fw_err,
        Err(LoadFirmwareError(p::LoadFirmwareStatus(99)))
    ));
    let entry = exchange_load_fw(&client, &mut host, p::LoadFirmwareStatus::SUCCESS).await;
    assert_eq!(entry.unwrap(), 0x1_2345_6789);
}

async fn expect_vpci_ctrl_err(
    client: &GuestEmulationTransportClient,
    host: &mut Host,
    id: guid::Guid,
    code: p::VpciDeviceControlCode,
    status: p::VpciDeviceControlStatus,
) {
    let req = p::VpciDeviceControlRequest::new(code, id);
    let rsp = p::VpciDeviceControlResponse::new(status);
    let res = match code {
        p::VpciDeviceControlCode::OFFER => {
            host.exchange(client.offer_vpci_device(id), req.as_bytes(), rsp.as_bytes())
                .await
        }
        _ => {
            host.exchange(
                client.revoke_vpci_device(id),
                req.as_bytes(),
                rsp.as_bytes(),
            )
            .await
        }
    };
    assert!(matches!(res, Err(VpciControlError(s)) if s == status));
}

// Test: Reject VPCI offer, revoke, and binding state change at the host.
// Expected: Each operation retains bus ID and returns its typed status error.
#[async_test]
async fn vpci_control_failures_retain_bus_and_operation(driver: DefaultDriver) {
    use p::VpciDeviceControlCode as Code;
    use p::VpciDeviceControlStatus as Status;
    let (client, mut host, _task) = setup(&driver).await;
    let id = guid::Guid::new_random();
    for (code, status) in [
        (Code::OFFER, Status::DEVICE_NOT_FOUND),
        (Code::REVOKE, Status::INVALID_DEVICE_STATE),
    ] {
        expect_vpci_ctrl_err(&client, &mut host, id, code, status).await;
    }
    let req = p::VpciDeviceBindingChangeRequest::new(id, true);
    let rsp = p::VpciDeviceBindingChangeResponse::new(id, Status::GENERIC_FAILURE);
    let call = client.report_vpci_device_binding_state(id, true);
    let res = host.exchange(call, req.as_bytes(), rsp.as_bytes()).await;
    assert!(matches!(
        res,
        Err(VpciControlError(Status::GENERIC_FAILURE))
    ));
}

// Test: Clamp oversized VMGS transfer size returned by device info.
// Expected: Geometry survives and max transfer clamps to MAX_PAYLOAD_SIZE.
#[async_test]
async fn vmgs_device_info_clamps_transfer_size(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    let ok = p::VmgsGetDeviceInfoResponse::new(p::VmgsIoStatus::SUCCESS, 1024, 512, 4096, u32::MAX);
    let req = p::VmgsGetDeviceInfoRequest::new();
    let info = host
        .exchange(client.vmgs_get_device_info(), req.as_bytes(), ok.as_bytes())
        .await
        .unwrap();
    assert_eq!(info.capacity, 1024);
    assert_eq!(info.bytes_per_logical_sector, 512);
    assert_eq!(info.bytes_per_physical_sector, 4096);
    assert_eq!(info.maximum_transfer_size_bytes, p::MAX_PAYLOAD_SIZE as u32);
}

async fn check_vmgs_err<T>(
    host: &mut Host,
    call: impl Future<Output = Result<T, VmgsIoError>>,
    req: &[u8],
    rsp: &[u8],
    fail: p::VmgsIoStatus,
) {
    let res = host.exchange(call, req, rsp).await;
    assert!(matches!(res, Err(VmgsIoError(s)) if s == fail));
}

// Test: Propagate host VMGS errors on device info and flush calls.
// Expected: Both operations return VmgsIoError carrying the host status.
#[async_test]
async fn vmgs_info_and_flush_failures_return_typed_errors(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    let fail = p::VmgsIoStatus(99);
    let r = p::VmgsGetDeviceInfoRequest::new();
    let e = p::VmgsGetDeviceInfoResponse::new(fail, 0, 0, 0, 0);
    check_vmgs_err(
        &mut host,
        client.vmgs_get_device_info(),
        r.as_bytes(),
        e.as_bytes(),
        fail,
    )
    .await;
    let r = p::VmgsFlushRequest::new();
    let e = p::VmgsFlushResponse::new(fail);
    check_vmgs_err(
        &mut host,
        client.vmgs_flush(),
        r.as_bytes(),
        e.as_bytes(),
        fail,
    )
    .await;
}

// Test: Propagate host VMGS errors on read and write calls.
// Expected: Both operations return VmgsIoError carrying the host status.
#[async_test]
async fn vmgs_read_and_write_failures_return_typed_errors(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    let fail = p::VmgsIoStatus(99);
    let r = p::VmgsReadRequest::new(p::VmgsReadFlags::NONE, 17, 1);
    let e = p::VmgsReadResponse::new(fail);
    check_vmgs_err(
        &mut host,
        client.vmgs_read(17, 1, 512),
        r.as_bytes(),
        e.as_bytes(),
        fail,
    )
    .await;
    let payload = vec![0x5a; 512];
    let w_hdr = p::VmgsWriteRequest::new(p::VmgsWriteFlags::NONE, 19, 1);
    let r = [w_hdr.as_bytes(), &payload].concat();
    let e = p::VmgsWriteResponse::new(fail);
    check_vmgs_err(
        &mut host,
        client.vmgs_write(19, payload, 512),
        &r,
        e.as_bytes(),
        fail,
    )
    .await;
}

// Test: Drop an in-flight time query after host receipt, then query again.
// Expected: Canceled response is drained; next caller gets its own reply.
#[async_test]
async fn canceling_an_inflight_query_does_not_shift_later_responses(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    {
        let mut canceled = std::pin::pin!(client.host_time());
        assert!(futures::poll!(canceled.as_mut()).is_pending());
        host.expect(p::TimeRequest::new().as_bytes()).await;
    }
    let peer = async {
        host.send(p::TimeResponse::new(0, 101, 0, false).as_bytes())
            .await;
        host.expect(p::TimeRequest::new().as_bytes()).await;
        host.send(p::TimeResponse::new(0, 202, 0, false).as_bytes())
            .await;
    };
    let (time, ()) = futures::join!(client.host_time(), peer);
    assert_eq!(time.utc, 202);
}

// Test: Read and write three VMGS sectors with 64-bit offsets beyond u32::MAX.
// Expected: Literal wire headers carry 64-bit offsets and full payload bytes.
#[async_test]
async fn vmgs_multi_sector_io_preserves_full_offsets_and_payload(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    let payload: Vec<u8> = (0..1536).map(|i| (i % 251) as u8).collect();
    let write_header = [
        1, 2, 6, 0, 0, 0, 0, 0, 0xf0, 0xde, 0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12, 3, 0, 0, 0, 0, 0,
        0, 0,
    ];
    host.exchange(
        client.vmgs_write(0x1234_5678_9abc_def0, payload.clone(), 512),
        &[write_header.as_slice(), payload.as_slice()].concat(),
        &[1, 3, 6, 0, 0, 0, 0, 0],
    )
    .await
    .unwrap();
    let read_header = [
        1, 2, 5, 0, 0, 0, 0, 0, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 3, 0, 0, 0, 0, 0,
        0, 0,
    ];
    let response = [&[1, 3, 5, 0, 0, 0, 0, 0], payload.as_slice()].concat();
    let read = host
        .exchange(
            client.vmgs_read(0xfedc_ba98_7654_3210, 3, 512),
            &read_header,
            &response,
        )
        .await
        .unwrap();
    assert_eq!(read, payload);
}
