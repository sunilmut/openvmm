// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! IGVM attestation shared-DMA, cancellation, limit, and seed tests.

use super::wire::Host;
use super::wire::barrier;
use super::wire::setup;
use crate::error::IgvmAttestError;
use futures::FutureExt;
use get_protocol as p;
use pal_async::DefaultDriver;
use pal_async::async_test;
use std::pin::pin;
use test_with_tracing::test;
use user_driver::DmaClient;
use user_driver_emulated_mock::DeviceTestMemory;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

async fn send_attest_response(host: &mut Host, length: u32) {
    let resp = p::IgvmAttestResponse {
        message_header: p::HeaderGeneric::new(p::HostRequests::IGVM_ATTEST),
        length,
    };
    host.send(resp.as_bytes()).await;
}

fn expected_attest_req(agent: &[u8], report: &[u8]) -> p::IgvmAttestRequest {
    let mut req = p::IgvmAttestRequest::new_zeroed();
    req.message_header = p::HeaderGeneric::new(p::HostRequests::IGVM_ATTEST);
    req.number_gpa = 16;
    req.shared_gpa[1] = 4096;
    req.agent_data_length = agent.len() as u32;
    req.report_length = report.len() as u32;
    req.agent_data[..agent.len()].copy_from_slice(agent);
    req.report[..report.len()].copy_from_slice(report);
    req
}

fn write_shared_pages(memory: &DeviceTestMemory, gpas: &[u64], payload: &[u8]) {
    for (gpa, bytes) in gpas.iter().zip(payload.chunks(4096)) {
        memory.guest_memory().write_at(*gpa, bytes).unwrap();
    }
}

// Test: Run DMA-backed attestation concurrently with a primary time request.
// Expected: Request fields match, primary requests proceed, DMA is released.
#[async_test]
async fn attestation_uses_shared_memory_without_blocking_primary_requests(driver: DefaultDriver) {
    let (mut client, mut host, _task) = setup(&driver).await;
    let memory = DeviceTestMemory::new(4, true, "get-attestation");
    let dma = memory.dma_client();
    client.set_gpa_allocator(dma.clone());
    let mut call = pin!(client.igvm_attest(b"agent".to_vec(), b"report".to_vec(), 8192));
    assert!(call.as_mut().now_or_never().is_none());
    let req = p::IgvmAttestRequest::read_from_bytes(&host.receive().await).unwrap();
    assert_eq!(
        req.as_bytes(),
        expected_attest_req(b"agent", b"report").as_bytes()
    );
    barrier(&client, &mut host).await;
    assert!(call.as_mut().now_or_never().is_none());
    let payload: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();
    write_shared_pages(&memory, &req.shared_gpa, &payload);
    send_attest_response(&mut host, payload.len() as u32).await;
    assert_eq!(call.await.unwrap().response, payload);
    assert_eq!(dma.allocate_dma_buffer(8192).unwrap().pfns(), [0, 1]);
}

async fn run_fresh_attest(
    client: &crate::GuestEmulationTransportClient,
    host: &mut Host,
    memory: &DeviceTestMemory,
    dma: &dyn DmaClient,
    payload: &[u8],
) -> Vec<u8> {
    let peer = async {
        let req = p::IgvmAttestRequest::read_from_bytes(&host.receive().await).unwrap();
        assert_eq!(
            req.as_bytes(),
            expected_attest_req(b"new", b"req").as_bytes()
        );
        assert!(dma.allocate_dma_buffer(8192).is_err());
        write_shared_pages(memory, &[0, 4096], payload);
        send_attest_response(host, payload.len() as u32).await;
    };
    let (res, ()) = futures::join!(
        client.igvm_attest(b"new".to_vec(), b"req".to_vec(), 8192),
        peer
    );
    res.unwrap().response
}

// Test: Cancel an accepted attestation while the host owns its shared pages.
// Expected: Pages stay reserved until reply, then next attestation reuses pool.
#[async_test]
async fn canceled_attestation_retains_dma_until_reply_and_preserves_next_call(
    driver: DefaultDriver,
) {
    let (mut client, mut host, _task) = setup(&driver).await;
    let memory = DeviceTestMemory::new(4, true, "get-canceled-attestation");
    let dma = memory.dma_client();
    client.set_gpa_allocator(dma.clone());
    {
        let mut canceled = pin!(client.igvm_attest(b"old".to_vec(), b"old-report".to_vec(), 8192));
        assert!(canceled.as_mut().now_or_never().is_none());
        let req = p::IgvmAttestRequest::read_from_bytes(&host.receive().await).unwrap();
        let exp = expected_attest_req(b"old", b"old-report");
        assert_eq!(req.as_bytes(), exp.as_bytes());
    }
    assert!(dma.allocate_dma_buffer(8192).is_err());
    barrier(&client, &mut host).await;
    assert!(dma.allocate_dma_buffer(8192).is_err());
    send_attest_response(&mut host, 0).await;
    let payload: Vec<u8> = (0..5001).map(|i| (i % 239) as u8).collect();
    let got = run_fresh_attest(&client, &mut host, &memory, dma.as_ref(), &payload).await;
    assert_eq!(got, payload);
    assert_eq!(dma.allocate_dma_buffer(8192).unwrap().pfns(), [0, 1]);
}

// Test: Reject agent data and reports exceeding protocol size limits.
// Expected: Typed size errors return without emitting packets; channel works.
#[async_test]
async fn attestation_input_limits_return_errors_without_sending_packets(driver: DefaultDriver) {
    let (mut client, mut host, _task) = setup(&driver).await;
    let memory = DeviceTestMemory::new(8, true, "get-attestation-limits");
    client.set_gpa_allocator(memory.dma_client());
    let bad_agent = vec![1; p::IGVM_ATTEST_MSG_REQ_AGENT_DATA_MAX_SIZE + 1];
    let res = client.igvm_attest(bad_agent, Vec::new(), 4096).await;
    assert!(matches!(
        res,
        Err(IgvmAttestError::InvalidAgentDataSize { input_size, expected_size })
            if input_size == expected_size + 1
                && expected_size == p::IGVM_ATTEST_MSG_REQ_AGENT_DATA_MAX_SIZE
    ));
    let bad_report = vec![2; p::IGVM_ATTEST_MSG_REQ_REPORT_MAX_SIZE + 1];
    let res = client.igvm_attest(Vec::new(), bad_report, 4096).await;
    assert!(matches!(
        res,
        Err(IgvmAttestError::InvalidReportSize { input_size, expected_size })
            if input_size == expected_size + 1
                && expected_size == p::IGVM_ATTEST_MSG_REQ_REPORT_MAX_SIZE
    ));
    barrier(&client, &mut host).await;
}

// Test: Return the IGVM agent's generic failure sentinel as response length.
// Expected: Caller receives IgvmAgentGenericError instead of reading memory.
#[async_test]
async fn attestation_agent_failure_is_not_treated_as_a_response_length(driver: DefaultDriver) {
    let (mut client, mut host, _task) = setup(&driver).await;
    let memory = DeviceTestMemory::new(8, true, "get-attestation-error");
    client.set_gpa_allocator(memory.dma_client());
    let mut call = pin!(client.igvm_attest(Vec::new(), Vec::new(), 4096));
    assert!(call.as_mut().now_or_never().is_none());
    let req = p::IgvmAttestRequest::read_from_bytes(&host.receive().await).unwrap();
    assert_eq!(
        req.message_header.message_id(),
        p::HostRequests::IGVM_ATTEST
    );
    send_attest_response(&mut host, p::IGVM_ATTEST_VMWP_GENERIC_ERROR_CODE as u32).await;
    assert!(matches!(
        call.await,
        Err(IgvmAttestError::IgvmAgentGenericError)
    ));
}

// Test: Receive an attestation response exceeding the shared output buffer.
// Expected: Worker returns a descriptive fatal error without OOB reads.
#[async_test]
async fn oversized_attestation_response_is_a_reported_transport_failure(driver: DefaultDriver) {
    let (mut client, mut host, task) = setup(&driver).await;
    let memory = DeviceTestMemory::new(8, true, "get-attestation-oversize");
    client.set_gpa_allocator(memory.dma_client());
    let mut call = pin!(client.igvm_attest(Vec::new(), Vec::new(), 4096));
    assert!(call.as_mut().now_or_never().is_none());
    let req = p::IgvmAttestRequest::read_from_bytes(&host.receive().await).unwrap();
    assert_eq!(
        req.message_header.message_id(),
        p::HostRequests::IGVM_ATTEST
    );
    send_attest_response(&mut host, 4097).await;
    let error = anyhow::Error::new(task.await.unwrap_err());
    assert!(format!("{error:#}").contains("reported size 4097 was larger than maximum size 4096"));
}

// Test: Request attestation with missing allocator or exhausted DMA pool.
// Expected: Worker reports distinct setup/allocation errors without hanging.
#[async_test]
async fn attestation_allocator_failures_are_reported_by_the_worker(driver: DefaultDriver) {
    for configured in [false, true] {
        let (mut client, _host, task) = setup(&driver).await;
        let memory = DeviceTestMemory::new(2, true, "get-attestation-no-memory");
        if configured {
            client.set_gpa_allocator(memory.dma_client());
        }
        let mut call = pin!(client.igvm_attest(Vec::new(), Vec::new(), 8192));
        assert!(call.as_mut().now_or_never().is_none());
        let error = anyhow::Error::new(task.await.unwrap_err());
        let expected = if configured {
            "failed to allocate memory for attestation request"
        } else {
            "gpa allocator is unavailable"
        };
        assert!(format!("{error:#}").contains(expected));
    }
}

// Test: Receive an encryption seed whose declared length exceeds its buffer.
// Expected: Public seed API returns a malformed-length error.
#[async_test]
async fn protection_seed_rejects_an_oversized_declared_length(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    let mut response = p::GuestStateProtectionByIdResponse::new_zeroed();
    response.message_header = p::HeaderGeneric::new(p::HostRequests::GUEST_STATE_PROTECTION_BY_ID);
    response.seed.length = response.seed.buffer.len() as u32 + 1;
    let error = host
        .exchange(
            client.guest_state_protection_data_by_id(),
            p::GuestStateProtectionByIdRequest::new().as_bytes(),
            response.as_bytes(),
        )
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("reported len > actual len"));
}
