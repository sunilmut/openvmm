// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for mesh RPC splitting, failable handlers, and fallible senders.

use super::*;
use futures::FutureExt;
use pal_async::async_test;

// Test: Split a received RPC and complete its response separately from input.
// Expected: Input and reply survive and caller remains pending until complete.
#[async_test]
async fn split_rpc_preserves_input_and_response() {
    let (send, request) = oneshot::<Rpc<u32, u32>>();
    let mut pending = Box::pin(send.call(std::convert::identity, 7));
    assert!(pending.as_mut().now_or_never().is_none());
    let request = request.await.unwrap();
    assert_eq!(*request.input(), 7);
    let (input, response) = request.split();
    assert_eq!(input, 7);
    response.complete(input * 3);
    assert_eq!(pending.await.unwrap(), 21);
}

// Test: Handle requests synchronously, asynchronously, and when detached.
// Expected: Callers get computed results and detached handlers still execute.
#[async_test]
async fn handlers_deliver_results_and_detached_work_runs() {
    let (send, request) = oneshot::<Rpc<u32, u32>>();
    let pending = send.call(std::convert::identity, 9);
    request.await.unwrap().handle_sync(|input| input + 1);
    assert_eq!(pending.await.unwrap(), 10);
    let (send, mut requests) = crate::channel::<Rpc<u32, u32>>();
    let pending = send.call(std::convert::identity, 11);
    requests
        .recv()
        .await
        .unwrap()
        .handle(async |input| input * 2)
        .await;
    assert_eq!(pending.await.unwrap(), 22);
    let mut observed = None;
    Rpc::<u32, u32>::detached(13).handle_sync(|input| {
        observed = Some(input);
        input
    });
    assert_eq!(observed, Some(13));
}

// Test: Succeed and fail inside handle_must_succeed.
// Expected: Success replies normally; failure returns locally and closes reply.
#[async_test]
async fn must_succeed_handler_distinguishes_local_failure() {
    let (send, request) = oneshot::<Rpc<u32, u32>>();
    let pending = send.call(std::convert::identity, 3);
    request
        .await
        .unwrap()
        .handle_must_succeed(async |input| Ok::<_, &str>(input + 4))
        .await
        .unwrap();
    assert_eq!(pending.await.unwrap(), 7);
    let (send, request) = oneshot::<Rpc<u32, u32>>();
    let pending = send.call(std::convert::identity, 3);
    let result = request
        .await
        .unwrap()
        .handle_must_succeed(async |_| Err("local failure"))
        .await;
    assert_eq!(result, Err("local failure"));
    assert!(matches!(
        pending.await,
        Err(RpcError::Channel(RecvError::Closed))
    ));
}

// Test: Complete failable sync RPCs with ok and error handler results.
// Expected: Caller observes exact value or original remote call error.
#[async_test]
async fn failable_sync_handler_preserves_values_and_errors() {
    let (send, request) = oneshot::<Rpc<u32, RemoteResult<u32>>>();
    let pending = send.call_failable(std::convert::identity, 5);
    request
        .await
        .unwrap()
        .handle_failable_sync(|input| Ok::<_, std::io::Error>(input * 2));
    assert_eq!(pending.await.unwrap(), 10);

    let (send, request) = oneshot::<Rpc<u32, RemoteResult<u32>>>();
    let pending = send.call_failable(std::convert::identity, 5);
    request
        .await
        .unwrap()
        .handle_failable_sync(|_| Err::<u32, _>(std::io::Error::other("sync failure")));
    assert!(matches!(
        pending.await,
        Err(RpcError::Call(err)) if err.to_string() == "sync failure"
    ));
}

// Test: Complete failable async RPCs with ok and error handler results.
// Expected: Caller observes exact value or original remote call error.
#[async_test]
async fn failable_async_handler_preserves_values_and_errors() {
    let (send, request) = oneshot::<Rpc<u32, RemoteResult<u32>>>();
    let pending = send.call_failable(std::convert::identity, 5);
    request
        .await
        .unwrap()
        .handle_failable(async |input| Ok::<_, std::io::Error>(input * 3))
        .await;
    assert_eq!(pending.await.unwrap(), 15);

    let (send, request) = oneshot::<Rpc<u32, RemoteResult<u32>>>();
    let pending = send.call_failable(std::convert::identity, 5);
    request
        .await
        .unwrap()
        .handle_failable(async |_| Err::<u32, _>(std::io::Error::other("async failure")))
        .await;
    assert!(matches!(
        pending.await,
        Err(RpcError::Call(err)) if err.to_string() == "async failure"
    ));
}

// Test: Fail a request explicitly vs dropping a responder without replying.
// Expected: Call errors remain distinct from RecvError::Closed channel errors.
#[async_test]
async fn explicit_failure_is_distinct_from_dropped_response() {
    let (send, request) = oneshot::<Rpc<(), RemoteResult<u32>>>();
    let pending = send.call_failable(std::convert::identity, ());
    request
        .await
        .unwrap()
        .fail(std::io::Error::other("request rejected"));
    assert!(matches!(
        pending.await,
        Err(RpcError::Call(err)) if err.to_string() == "request rejected"
    ));
    let (send, request) = oneshot::<Rpc<(), Result<u32, &'static str>>>();
    let pending = send.call_failable(std::convert::identity, ());
    drop(request.await.unwrap());
    assert!(matches!(
        pending.await,
        Err(RpcError::Channel(RecvError::Closed))
    ));
}

struct FallibleSender<T>(Option<OneshotSender<T>>);

impl<T: Send + 'static> TryRpcSend for FallibleSender<T> {
    type Message = T;
    type Error = &'static str;

    fn try_send_rpc(self, message: T) -> Result<(), Self::Error> {
        self.0.ok_or("unavailable")?.send(message);
        Ok(())
    }
}

// Test: Send ok and rejected requests through the TryRpcSend adapter.
// Expected: Replies arrive on success and send errors return immediately.
#[async_test]
async fn fallible_senders_preserve_send_errors_and_replies() {
    let (send, request) = oneshot::<Rpc<u32, u32>>();
    let pending = FallibleSender(Some(send))
        .try_call(std::convert::identity, 17)
        .unwrap();
    request.await.unwrap().complete(23);
    assert_eq!(pending.await.unwrap(), 23);
    assert_eq!(
        FallibleSender::<Rpc<u32, u32>>(None)
            .try_call(std::convert::identity, 17)
            .unwrap_err(),
        "unavailable"
    );
    let (send, request) = oneshot::<Rpc<u32, Result<u32, &'static str>>>();
    let pending = FallibleSender(Some(send))
        .try_call_failable(std::convert::identity, 17)
        .unwrap();
    request.await.unwrap().complete(Err("call failure"));
    assert!(matches!(pending.await, Err(RpcError::Call("call failure"))));
    assert_eq!(
        FallibleSender::<Rpc<u32, Result<u32, &'static str>>>(None)
            .try_call_failable(std::convert::identity, 17)
            .unwrap_err(),
        "unavailable"
    );
}
