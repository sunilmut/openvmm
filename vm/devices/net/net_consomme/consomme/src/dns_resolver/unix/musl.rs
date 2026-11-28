// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Global resolver backend implementation for MUSL libc.

// UNSAFETY: FFI calls to libc resolver functions.
#![expect(unsafe_code)]

use super::DnsRequestInternal;
use super::DnsResponse;
use super::build_servfail_response;
use libc::c_int;

unsafe extern "C" {
    pub fn res_send(msg: *const u8, msglen: c_int, answer: *mut u8, anslen: c_int) -> c_int;
}

/// Handle a DNS query using global resolver functions (MUSL libc).
pub fn handle_dns_query(request: DnsRequestInternal) {
    let mut answer = vec![0u8; 4096];

    // SAFETY: res_send is called with valid query buffer and answer buffer.
    // All buffers are properly sized and aligned.
    let answer_len = unsafe {
        res_send(
            request.query.as_ptr(),
            request.query.len() as c_int,
            answer.as_mut_ptr(),
            answer.len() as c_int,
        )
    };

    if answer_len > 0 {
        answer.truncate(answer_len as usize);
        request.response_sender.send(DnsResponse {
            flow: request.flow,
            response_data: answer,
        });
    } else {
        tracing::error!("DNS query failed, returning SERVFAIL");
        let response = build_servfail_response(&request.query);
        request.response_sender.send(DnsResponse {
            flow: request.flow,
            response_data: response,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    // Test: Call the musl resolver with a reply buffer shorter than a DNS header.
    // Expected: The resolver rejects the buffer with -1 instead of writing past it.
    #[test]
    fn test_res_init_and_res_send_callable() {
        let dns_query =
            crate::dns_resolver::build_query(0x1234, "local.test", smoltcp::wire::DnsQueryType::A);
        let mut answer = [0x5a; 11];

        // SAFETY: res_send is called with valid query buffer and answer buffer.
        let answer_len = unsafe {
            res_send(
                dns_query.as_ptr(),
                dns_query.len() as c_int,
                answer.as_mut_ptr(),
                answer.len() as c_int,
            )
        };
        assert_eq!(answer_len, -1);
        assert_eq!(answer, [0x5a; 11]);
    }
}
