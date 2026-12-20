// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pal_async::socket::PolledSocket;
use std::future::Future;
use std::io::IoSlice;
use std::io::Read;
use std::io::Write;
use std::os::fd::AsFd;
use std::os::fd::OwnedFd;
use std::task::Poll;
use std::time::Duration;
use test_with_tracing::test;
use unix_socket::ScmReceiver;
use unix_socket::UnixStream;
use zerocopy::IntoBytes;

const MAX_PAYLOAD_SIZE: u32 = 4 * 1024 * 1024;
const OVERSIZED_PAYLOAD_LEN: u32 = MAX_PAYLOAD_SIZE + 1;
const HEADER_LEN: usize = size_of::<VhostUserMsgHeader>();
const FRAGMENT_PREFIX_LEN: usize = 3;
const TRUNCATION_CUTS: [usize; 4] = [0, 5, HEADER_LEN, HEADER_LEN + 2];
const BINARY_PAYLOAD: &[u8] = b"\0\xffx";
const RESERVED_VERSION_THREE: u32 = 3;

fn pair(driver: &DefaultDriver) -> (VhostUserSocket, UnixStream) {
    let (receive, send) = UnixStream::pair().unwrap();
    (
        VhostUserSocket::new(PolledSocket::new(driver, receive).unwrap()),
        send,
    )
}

fn socket_pair(driver: &DefaultDriver) -> (VhostUserSocket, VhostUserSocket) {
    let (sender, stream) = pair(driver);
    let receiver = VhostUserSocket::new(PolledSocket::new(driver, stream).unwrap());
    (sender, receiver)
}

async fn assert_pending_once<F: Future>(future: &mut std::pin::Pin<&mut F>) {
    std::future::poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

fn header(size: u32) -> VhostUserMsgHeader {
    VhostUserMsgHeader {
        request: VhostUserRequestCode::SET_CONFIG.0,
        flags: VHOST_USER_FLAG_VERSION | VHOST_USER_FLAG_NEED_REPLY,
        size,
    }
}

fn verify_fd_reaches_peer(fd: OwnedFd, peer: &mut UnixStream, token: &[u8]) {
    let mut received = UnixStream::from(fd);
    received.write_all(token).unwrap();
    let mut actual = vec![0; token.len()];
    peer.set_nonblocking(true).unwrap();
    peer.read_exact(&mut actual).unwrap();
    assert_eq!(actual, token);
    drop(received);
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
}

async fn verify_failed_frame_releases_fd(
    driver: &DefaultDriver,
    scm: &mut ScmReceiver,
    advertised_size: u32,
    partial_body: Option<&[u8]>,
) -> SocketError {
    let (socket, mut peer) = pair(driver);
    let (mut event, mut event_peer) = UnixStream::pair().unwrap();
    let request = header(advertised_size);
    assert_eq!(
        unix_socket::send_with_fds(
            peer.as_fd(),
            &[IoSlice::new(request.as_bytes())],
            [event.as_fd()],
        )
        .unwrap(),
        HEADER_LEN
    );
    if let Some(body) = partial_body {
        peer.write_all(body).unwrap();
        drop(peer);
    }
    let error = socket.recv_message(scm).await.unwrap_err();
    assert!(scm.fds().is_empty());
    event_peer.write_all(b"kept").unwrap();
    event.set_nonblocking(true).unwrap();
    let mut actual = [0; 4];
    event.read_exact(&mut actual).unwrap();
    assert_eq!(&actual, b"kept");
    drop(event);
    event_peer.set_nonblocking(true).unwrap();
    assert_eq!(event_peer.read(&mut [0]).unwrap(), 0);
    error
}

async fn verify_recovery_frame(driver: &DefaultDriver, scm: &mut ScmReceiver, body: &[u8]) {
    let (socket, mut peer) = pair(driver);
    peer.write_all(header(body.len() as u32).as_bytes())
        .unwrap();
    peer.write_all(body).unwrap();
    let (actual, payload, fds) = socket.recv_message(scm).await.unwrap();
    assert_eq!(actual.size, body.len() as u32);
    assert_eq!(payload, body);
    assert!(fds.is_empty());
    assert!(scm.fds().is_empty());
}

// Test: Transfer a maximum-size payload and an attached fd over a socket pair.
// Expected: Partial sends preserve every payload byte and deliver the fd once
//           to its peer while leaving the ancillary receiver empty.
#[async_test]
async fn large_message_transfers_max_payload_and_fd(driver: DefaultDriver) {
    let (sender, stream) = pair(&driver);
    let receiver = VhostUserSocket::new(PolledSocket::new(&driver, stream).unwrap());
    let payload: Vec<u8> = (0..MAX_PAYLOAD_SIZE).map(|index| index as u8).collect();
    let request = header(payload.len() as u32);
    let (event, mut event_peer) = UnixStream::pair().unwrap();
    let mut scm = ScmReceiver::new(VHOST_USER_MAX_FDS);
    let (sent, received) = futures::future::join(
        sender.send_message(&request, &payload, &[event.as_fd()]),
        receiver.recv_message(&mut scm),
    )
    .await;
    sent.unwrap();
    let (actual, bytes, mut fds) = received.unwrap();
    assert_eq!(actual.request, request.request);
    assert!(actual.need_reply() && actual.version_valid() && !actual.is_reply());
    assert_eq!(bytes, payload);
    assert_eq!(fds.len(), 1);
    assert!(scm.fds().is_empty());
    drop(event);
    verify_fd_reaches_peer(fds.pop().unwrap(), &mut event_peer, b"event");
}

// Test: Exchange a request and its reply header over a vhost-user socket pair.
// Expected: The reply preserves the request code, sets REPLY, clears
//           NEED_REPLY, and carries no payload or descriptors.
#[async_test]
async fn reply_message_clears_need_reply_over_socket(driver: DefaultDriver) {
    let (sender, stream) = pair(&driver);
    let receiver = VhostUserSocket::new(PolledSocket::new(&driver, stream).unwrap());
    let request = header(0);
    let mut scm = ScmReceiver::new(VHOST_USER_MAX_FDS);
    sender
        .send_message(&request, &[], &[] as &[OwnedFd])
        .await
        .unwrap();
    let (actual, _, _) = receiver.recv_message(&mut scm).await.unwrap();
    let reply = VhostUserMsgHeader::reply(&actual, 0);
    receiver
        .send_message(&reply, &[], &[] as &[OwnedFd])
        .await
        .unwrap();
    let (reply, bytes, fds) = sender.recv_message(&mut scm).await.unwrap();
    assert_eq!(reply.request, request.request);
    assert!(reply.is_reply() && !reply.need_reply() && reply.version_valid());
    assert!(bytes.is_empty() && fds.is_empty());
}

// Test: Receive a fragmented header and a stray descriptor on payload bytes.
// Expected: The partial header waits, payload-only descriptors are closed, and
//           the reused ScmReceiver does not leak them into the next frame.
#[async_test]
async fn fragmented_header_discards_payload_descriptors(driver: DefaultDriver) {
    let (socket, mut peer) = pair(&driver);
    let request = header(3);
    peer.write_all(&request.as_bytes()[..FRAGMENT_PREFIX_LEN])
        .unwrap();
    let mut scm = ScmReceiver::new(VHOST_USER_MAX_FDS);
    let (stray, mut stray_peer) = UnixStream::pair().unwrap();
    stray_peer
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let (_, payload, fds) = {
        let mut receive = std::pin::pin!(socket.recv_message(&mut scm));
        assert_pending_once(&mut receive).await;
        peer.write_all(&request.as_bytes()[FRAGMENT_PREFIX_LEN..])
            .unwrap();
        let sent =
            unix_socket::send_with_fds(peer.as_fd(), &[IoSlice::new(b"abc")], [stray.as_fd()]);
        assert_eq!(sent.unwrap(), 3);
        drop(stray);
        receive.await.unwrap()
    };
    assert_eq!(payload, b"abc");
    assert!(fds.is_empty());
    assert_eq!(stray_peer.read(&mut [0]).unwrap(), 0);
    peer.write_all(header(0).as_bytes()).unwrap();
    let (_, payload, fds) = socket.recv_message(&mut scm).await.unwrap();
    assert!(payload.is_empty() && fds.is_empty() && scm.fds().is_empty());
}

// Test: Close the peer at empty, mid-header, header-end, and mid-body points.
// Expected: Every truncation returns SocketError::Closed with no leftover fds.
#[async_test]
async fn truncated_frames_at_each_phase_return_closed(driver: DefaultDriver) {
    let mut frame = header(4).as_bytes().to_vec();
    frame.extend_from_slice(b"body");
    for count in TRUNCATION_CUTS {
        let (socket, mut peer) = pair(&driver);
        peer.write_all(&frame[..count]).unwrap();
        drop(peer);
        let mut scm = ScmReceiver::new(VHOST_USER_MAX_FDS);
        assert!(matches!(
            socket.recv_message(&mut scm).await,
            Err(SocketError::Closed)
        ));
        assert!(scm.fds().is_empty());
    }
}

// Test: Advertise an oversized payload and send a message to a closed peer.
// Expected: Oversized frames return PayloadTooLarge with the exact count; a
//           closed peer send returns SocketError::Io.
#[async_test]
async fn oversized_frame_and_closed_send_return_errors(driver: DefaultDriver) {
    let (socket, mut peer) = pair(&driver);
    peer.write_all(header(OVERSIZED_PAYLOAD_LEN).as_bytes())
        .unwrap();
    let mut scm = ScmReceiver::new(VHOST_USER_MAX_FDS);
    assert!(matches!(
        socket.recv_message(&mut scm).await,
        Err(SocketError::PayloadTooLarge(OVERSIZED_PAYLOAD_LEN))
    ));
    let (socket, peer) = pair(&driver);
    drop(peer);
    assert!(matches!(
        socket
            .send_message(&header(0), &[], &[] as &[OwnedFd])
            .await,
        Err(SocketError::Io(_))
    ));
}

// Test: Receive VHOST_USER_MAX_FDS descriptors followed by an fd-free frame.
// Expected: Descriptor order and liveness survive sender close, each reaches
//           only its peer, and the following frame sees no stale fds.
#[async_test]
async fn maximum_descriptors_and_following_frame_are_isolated(driver: DefaultDriver) {
    let (sender, receiver) = socket_pair(&driver);
    let (descriptors, mut peers): (Vec<_>, Vec<_>) = (0..VHOST_USER_MAX_FDS)
        .map(|_| UnixStream::pair().unwrap())
        .unzip();
    let len = BINARY_PAYLOAD.len() as u32;
    sender
        .send_message(&header(len), BINARY_PAYLOAD, &descriptors)
        .await
        .unwrap();
    drop(descriptors);
    sender
        .send_message(&header(0), &[], &[] as &[OwnedFd])
        .await
        .unwrap();
    let mut scm = ScmReceiver::new(VHOST_USER_MAX_FDS);
    let (actual, payload, fds) = receiver.recv_message(&mut scm).await.unwrap();
    assert_eq!(actual.request, VhostUserRequestCode::SET_CONFIG.0);
    assert_eq!(actual.size, len);
    assert_eq!(payload, BINARY_PAYLOAD);
    assert_eq!(fds.len(), VHOST_USER_MAX_FDS);
    assert!(scm.fds().is_empty());
    for (index, (fd, peer)) in fds.into_iter().zip(&mut peers).enumerate() {
        verify_fd_reaches_peer(fd, peer, &[index as u8, 0xff]);
    }
    let (actual, payload, fds) = receiver.recv_message(&mut scm).await.unwrap();
    assert!(actual.size == 0 && payload.is_empty() && fds.is_empty() && scm.fds().is_empty());
}

// Test: Reject an oversized frame carrying a live header descriptor.
// Expected: PayloadTooLarge drops the received descriptor without harming its
//           sender, and the ScmReceiver works for a subsequent valid frame.
#[async_test]
async fn oversized_frame_releases_descriptor_and_recovers(driver: DefaultDriver) {
    let mut scm = ScmReceiver::new(VHOST_USER_MAX_FDS);
    let error =
        verify_failed_frame_releases_fd(&driver, &mut scm, OVERSIZED_PAYLOAD_LEN, None).await;
    assert!(matches!(
        error,
        SocketError::PayloadTooLarge(OVERSIZED_PAYLOAD_LEN)
    ));
    verify_recovery_frame(&driver, &mut scm, b"ok").await;
}

// Test: Reject a truncated frame carrying a live header descriptor.
// Expected: Closed drops the received descriptor without harming its sender,
//           and the ScmReceiver works for a subsequent valid frame.
#[async_test]
async fn truncated_frame_releases_descriptor_and_recovers(driver: DefaultDriver) {
    let mut scm = ScmReceiver::new(VHOST_USER_MAX_FDS);
    let error = verify_failed_frame_releases_fd(&driver, &mut scm, 2, Some(b"x")).await;
    assert!(matches!(error, SocketError::Closed));
    verify_recovery_frame(&driver, &mut scm, b"ok").await;
}

// Test: Reject version three even though its low bit is also set.
// Expected: The protocol's two-bit version field equals one, not merely odd.
// IGNORED: version_valid checks only bit zero, accepting reserved version 3;
//          reproduced enabled and retained without changing production code.
#[test]
#[ignore = "version_valid accepts reserved vhost-user version three"]
fn reserved_version_three_is_rejected() {
    let mut request = header(0);
    request.flags = RESERVED_VERSION_THREE | VHOST_USER_FLAG_NEED_REPLY;
    assert!(!request.version_valid());
}
