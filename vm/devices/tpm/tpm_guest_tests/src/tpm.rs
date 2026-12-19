// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// UNSAFETY: Windows FFI
#![cfg_attr(windows, expect(unsafe_code))]

cfg_select! {
    unix => {
        use unix::Tpm as TpmInner;
    }
    windows => {
        use windows::Tpm as TpmInner;
    }
}

use std::io;

use tpm_lib::TpmEngine;
use tpm_lib::TpmEngineError;
use tpm_lib::TpmEngineHelper;

/// Simple cross-platform TPM access (Linux: /dev/tpmrm0|/dev/tpm0, Windows: TBS).
/// Blocking, minimal, not thread-safe across simultaneous transmit calls (uses Mutex).
///
/// Linux notes:
///   Prefer the resource manager device (/dev/tpmrm0) when available.
///   Transmit writes the full command then reads the TPM2 header (10 bytes) to learn total size.
///
/// Windows notes:
///   Uses TBS (TPM Base Services). Link with tbs.dll (implicit).
///   Requires the tbs development headers at build time only for reference; here we redefine what is needed.
pub struct Tpm {
    inner: TpmInner,
}

/// Low-level TPM transport abstraction.
pub trait RawTpm {
    fn transmit_raw(&self, command: &[u8]) -> io::Result<Vec<u8>>;
}

impl Tpm {
    /// Open default TPM device / context.
    pub fn open() -> io::Result<Self> {
        TpmInner::open().map(|inner| Tpm { inner })
    }

    /// Transmit a TPM command buffer and return the full response.
    /// Command must already contain a valid TPM header with correct length.
    pub fn transmit(&self, command: &[u8]) -> io::Result<Vec<u8>> {
        if command.len() < 10 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Command too short",
            ));
        }

        self.inner.transmit(command)
    }

    /// Consume this TPM handle and return an engine adapter implementing [`TpmEngine`].
    pub fn into_engine(self) -> DriverTpmEngine<Self>
    where
        Self: Sized + RawTpm + Send,
    {
        DriverTpmEngine::new(self)
    }

    /// Consume this TPM handle and construct a [`TpmEngineHelper`] backed by the device engine.
    pub fn into_engine_helper(self) -> TpmEngineHelper<DriverTpmEngine<Self>>
    where
        Self: Sized + RawTpm + Send,
    {
        TpmEngineHelper::new(self.into_engine())
    }
}

impl RawTpm for Tpm {
    fn transmit_raw(&self, command: &[u8]) -> io::Result<Vec<u8>> {
        self.transmit(command)
    }
}

/// Adapter that lets a [`RawTpm`] implementation satisfy the [`TpmEngine`] trait.
pub struct DriverTpmEngine<T> {
    tpm: T,
}

impl<T> DriverTpmEngine<T> {
    pub fn new(tpm: T) -> Self {
        Self { tpm }
    }
}

impl<T> TpmEngine for DriverTpmEngine<T>
where
    T: RawTpm + Send,
{
    fn execute_command(
        &mut self,
        command: &mut [u8],
        response: &mut [u8],
    ) -> Result<(), TpmEngineError> {
        if command.len() < 10 {
            return Err(TpmEngineError::new(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TPM command shorter than header",
            )));
        }

        let reply = self
            .tpm
            .transmit_raw(command)
            .map_err(TpmEngineError::new)?;

        if reply.len() > response.len() {
            return Err(TpmEngineError::new(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "TPM response length {} exceeds reply buffer {}",
                    reply.len(),
                    response.len()
                ),
            )));
        }

        let filled = reply.len();
        response[..filled].copy_from_slice(&reply);
        response[filled..].fill(0);

        Ok(())
    }

    fn command_response_buffer_size(&self) -> usize {
        // The guest cannot query which reference implementation backs the vTPM.
        tpm_lib::TPM_V185_BUFFER_SIZE
    }

    fn max_nv_index_size(&self) -> u16 {
        // The guest cannot query which reference implementation backs the vTPM,
        // so assume the largest so reads are never truncated.
        tpm_lib::TPM_V185_MAX_NV_INDEX_SIZE
    }
}

#[cfg(unix)]
mod unix {
    use parking_lot::Mutex;
    use std::fs::OpenOptions;
    use std::io;
    use std::io::Read;
    use std::io::Write;

    /// Struct that holds the TPM device handle.
    pub struct Tpm {
        file: Mutex<std::fs::File>,
    }

    impl Tpm {
        /// Open a TPM device.
        pub fn open() -> io::Result<Self> {
            let candidates = ["/dev/tpmrm0", "/dev/tpm0"];
            let mut last_err = None;
            for path in candidates {
                match OpenOptions::new().read(true).write(true).open(path) {
                    Ok(f) => {
                        return Ok(Tpm {
                            file: Mutex::new(f),
                        });
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            Err(last_err
                .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "No TPM device")))
        }

        /// Send a command to TPM.
        pub fn transmit(&self, command: &[u8]) -> io::Result<Vec<u8>> {
            let mut f = self.file.lock();

            // Write full command
            f.write_all(command)?;

            // Read TPM header (10 bytes)
            let mut header = [0u8; 10];
            f.read_exact(&mut header)?;

            // Parse total response size (bytes 2..6 big-endian)
            let size = u32::from_be_bytes([header[2], header[3], header[4], header[5]]) as usize;
            if size < 10 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Invalid TPM response length",
                ));
            }
            let mut resp = Vec::with_capacity(size);
            resp.extend_from_slice(&header);

            let remaining = size - 10;
            if remaining > 0 {
                let mut rest = vec![0u8; remaining];
                f.read_exact(&mut rest)?;
                resp.extend_from_slice(&rest);
            }

            Ok(resp)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::tpm::RawTpm;
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        use test_with_tracing::test;

        const TPM_HEADER_SIZE: usize = 10;
        const SOCKET_TIMEOUT: Duration = Duration::from_secs(5);
        const NV_HANDLE: u32 = 0x0150_0016;
        const TPM_RC_HANDLE_1: u32 = 0x018b;
        const CONCURRENT_CALLERS: usize = 4;
        const EXCHANGES_PER_CALLER: usize = 4;
        const TEST_COMMAND: [u8; 12] = [0x80, 1, 0, 0, 0, 12, 0, 0, 1, 0x7b, 0x91, 0xff];
        const EMPTY_OK_RESPONSE: [u8; 10] = [0x80, 1, 0, 0, 0, 10, 0, 0, 0, 0];
        const BINARY_OK_RESPONSE: [u8; 13] = [0x80, 1, 0, 0, 0, 13, 0, 0, 0, 0, 0x91, 0, 0xff];
        const SHORT_LEN_RESPONSE: [u8; 10] = [0x80, 1, 0, 0, 0, 9, 0, 0, 0, 0];
        const TRUNCATED_HEADER_RESPONSE: [u8; 9] = [0x80, 1, 0, 0, 0, 10, 0, 0, 0];
        const TRUNCATED_BODY_RESPONSE: [u8; 11] = [0x80, 1, 0, 0, 0, 13, 0, 0, 0, 0, 0x91];
        const TAGGED_OK_HEADER: [u8; 10] = [0x80, 1, 0, 0, 0, 12, 0, 0, 0, 0];
        const NV_READ_PUBLIC_CMD: [u8; 14] =
            [0x80, 1, 0, 0, 0, 14, 0, 0, 1, 0x69, 1, 0x50, 0, 0x16];
        const TPM_RC_HANDLE_RESPONSE: [u8; 10] = [0x80, 1, 0, 0, 0, 10, 0, 0, 1, 0x8b];

        fn pair() -> (crate::tpm::Tpm, UnixStream) {
            let (device, peer) = UnixStream::pair().unwrap();
            for socket in [&device, &peer] {
                socket.set_read_timeout(Some(SOCKET_TIMEOUT)).unwrap();
                socket.set_write_timeout(Some(SOCKET_TIMEOUT)).unwrap();
            }
            (
                crate::tpm::Tpm {
                    inner: Tpm {
                        file: Mutex::new(OwnedFd::from(device).into()),
                    },
                },
                peer,
            )
        }

        fn serve_byte_by_byte(mut peer: UnixStream, expected_cmd: &[u8], response: &[u8]) {
            let mut received = vec![0; expected_cmd.len()];
            peer.read_exact(&mut received).unwrap();
            assert_eq!(received, expected_cmd);
            for &byte in response {
                peer.write_all(&[byte]).unwrap();
            }
        }

        fn serve_tagged_exchanges(
            mut peer: UnixStream,
            cmd_header: &[u8],
            callers: usize,
            iters: usize,
        ) {
            let mut seen = vec![vec![false; iters]; callers];
            for _ in 0..callers * iters {
                let mut req = vec![0; cmd_header.len() + 2];
                peer.read_exact(&mut req).unwrap();
                assert_eq!(&req[..cmd_header.len()], cmd_header);
                let (c, i) = (
                    req[cmd_header.len()] as usize,
                    req[cmd_header.len() + 1] as usize,
                );
                assert!(c < callers && i < iters && !seen[c][i]);
                seen[c][i] = true;
                for byte in TAGGED_OK_HEADER.into_iter().chain([c as u8, i as u8]) {
                    peer.write_all(&[byte]).unwrap();
                }
            }
            assert!(seen.iter().flatten().all(|v| *v));
        }

        // Test: Send commands through the Unix file transport and return
        // byte-fragmented responses.
        // Expected: Commands arrive intact, fragmented responses reassemble
        // cleanly, and short commands emit nothing.
        #[test]
        fn unix_transport_preserves_fragmented_response_and_command_bytes() {
            let responses: [&[u8]; 2] = [&EMPTY_OK_RESPONSE, &BINARY_OK_RESPONSE];
            for response in responses {
                let (device, peer) = pair();
                std::thread::scope(|s| {
                    s.spawn(move || serve_byte_by_byte(peer, &TEST_COMMAND, response));
                    assert_eq!(device.transmit_raw(&TEST_COMMAND).unwrap(), response);
                });
            }
            let (device, mut peer) = pair();
            peer.set_nonblocking(true).unwrap();
            assert_eq!(
                device
                    .transmit(&[0; TPM_HEADER_SIZE - 1])
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                peer.read(&mut [0]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }

        // Test: Return a header declaring under ten bytes, a truncated header,
        // or a truncated body.
        // Expected: Invalid lengths return InvalidData and truncations return
        // UnexpectedEof.
        #[test]
        fn unix_transport_rejects_invalid_and_truncated_response_lengths() {
            let cases: [(&[u8], io::ErrorKind); 3] = [
                (&SHORT_LEN_RESPONSE, io::ErrorKind::InvalidData),
                (&TRUNCATED_HEADER_RESPONSE, io::ErrorKind::UnexpectedEof),
                (&TRUNCATED_BODY_RESPONSE, io::ErrorKind::UnexpectedEof),
            ];
            for (response, kind) in cases {
                let (device, peer) = pair();
                std::thread::scope(|s| {
                    s.spawn(move || serve_byte_by_byte(peer, &TEST_COMMAND, response));
                    assert_eq!(device.transmit(&TEST_COMMAND).unwrap_err().kind(), kind);
                });
            }
        }

        // Test: Build the public engine helper from a socket-backed TPM and
        // issue nv_read_public returning TPM_RC_HANDLE.
        // Expected: Exact NV_ReadPublic command bytes reach the peer and
        // TpmCommandFailed(0x18b) is returned.
        #[test]
        fn unix_tpm_engine_helper_preserves_nv_handle_and_tpm_failure() {
            let (device, peer) = pair();
            std::thread::scope(|s| {
                s.spawn(move || {
                    serve_byte_by_byte(peer, &NV_READ_PUBLIC_CMD, &TPM_RC_HANDLE_RESPONSE)
                });
                let err = device
                    .into_engine_helper()
                    .nv_read_public(NV_HANDLE)
                    .unwrap_err();
                assert!(matches!(
                    err,
                    tpm_lib::TpmCommandError::TpmCommandFailed {
                        response_code: TPM_RC_HANDLE_1
                    }
                ));
            });
        }

        // Test: Run four concurrent callers on one shared Unix TPM handle with
        // byte-fragmented tagged replies.
        // Expected: Mutual exclusion serializes each full exchange so every
        // caller receives only its own tagged reply.
        #[test]
        fn shared_unix_transport_serializes_complete_command_response_exchanges() {
            let (device, peer) = pair();
            let barrier = std::sync::Barrier::new(CONCURRENT_CALLERS);
            std::thread::scope(|s| {
                s.spawn(move || {
                    serve_tagged_exchanges(
                        peer,
                        &TEST_COMMAND[..TPM_HEADER_SIZE],
                        CONCURRENT_CALLERS,
                        EXCHANGES_PER_CALLER,
                    )
                });
                for caller in 0..CONCURRENT_CALLERS as u8 {
                    let (device, barrier) = (&device, &barrier);
                    s.spawn(move || {
                        barrier.wait();
                        for iter in 0..EXCHANGES_PER_CALLER as u8 {
                            let mut req = TEST_COMMAND;
                            req[TPM_HEADER_SIZE..].copy_from_slice(&[caller, iter]);
                            let mut expected = [0u8; 12];
                            expected[..TPM_HEADER_SIZE].copy_from_slice(&TAGGED_OK_HEADER);
                            expected[TPM_HEADER_SIZE..].copy_from_slice(&[caller, iter]);
                            assert_eq!(device.transmit_raw(&req).unwrap(), expected);
                        }
                    });
                }
            });
        }
    }
}

#[cfg(windows)]
mod windows {
    use parking_lot::Mutex;
    use std::ffi::c_void;
    use std::io;

    /// Struct that holds the TBS handle and the lock.
    pub struct Tpm {
        handle: win_ffi::TBS_HCONTEXT,
        lock: Mutex<()>,
    }

    // SAFETY: A TBS context handle is not tied to the thread that created it,
    // and is only closed on drop, which requires exclusive access.
    unsafe impl Send for Tpm {}
    // SAFETY: Shared access only submits commands, which are serialized by
    // `lock`.
    unsafe impl Sync for Tpm {}

    impl Tpm {
        /// Open a TPM device.
        pub fn open() -> io::Result<Self> {
            let params2 = win_ffi::TBS_CONTEXT_PARAMS2 {
                version: win_ffi::TPM_VERSION_20, // required for PARAMS2
                Anonymous: win_ffi::TBS_CONTEXT_PARAMS2_FLAGS { asUINT32: 0x6 }, // includeTpm12 | includeTpm20
            };

            let mut handle: win_ffi::TBS_HCONTEXT = std::ptr::null_mut();
            // SAFETY: `params2` is a valid TBS_CONTEXT_PARAMS2 (identified by its
            // version field), and `handle` is a valid, pointer-sized out pointer.
            let rc = unsafe {
                win_ffi::Tbsi_Context_Create(
                    std::ptr::from_ref(&params2),
                    std::ptr::from_mut(&mut handle),
                )
            };
            if rc == win_ffi::TBS_SUCCESS {
                return Ok(Tpm {
                    handle,
                    lock: Mutex::new(()),
                });
            }

            if rc == 0x8028_400F {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "TPM not found (TBS_E_TPM_NOT_FOUND) rc=0x{rc:08x}. System reports TPM present so this may indicate a TBS access restriction (service state, policy) or a virtualization layer issue."
                    ),
                ));
            }
            Err(io::Error::other(format!(
                "Tbsi_Context_Create failed rc=0x{rc:08x}"
            )))
        }

        /// Send a command to TPM.
        pub fn transmit(&self, command: &[u8]) -> io::Result<Vec<u8>> {
            if command.len() > u32::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Command too large",
                ));
            }
            let _g = self.lock.lock();
            let mut buf = vec![0u8; 8192];
            let mut out_len: u32 = buf.len() as u32;
            // SAFETY: `self.handle` is an open TBS context, `command` is valid
            // for `command.len()` bytes (checked to fit in u32 above), and `buf`
            // is writable for `out_len` bytes.
            let rc = unsafe {
                win_ffi::Tbsip_Submit_Command(
                    self.handle,
                    win_ffi::TBS_COMMAND_LOCALITY_ZERO,
                    win_ffi::TBS_COMMAND_PRIORITY_NORMAL,
                    command.as_ptr(),
                    command.len() as u32,
                    buf.as_mut_ptr(),
                    std::ptr::from_mut::<u32>(&mut out_len),
                )
            };

            if rc != win_ffi::TBS_SUCCESS {
                return Err(io::Error::other(format!(
                    "Tbsip_Submit_Command failed: 0x{rc:08x}"
                )));
            }

            buf.truncate(out_len as usize);
            if buf.len() < 10 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Response too short",
                ));
            }
            let declared = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]) as usize;
            if declared != buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "Response length mismatch: declared {declared} actual {}",
                        buf.len()
                    ),
                ));
            }
            Ok(buf)
        }
    }

    impl Drop for Tpm {
        fn drop(&mut self) {
            // SAFETY: `self.handle` is an open TBS context owned by `self`, and
            // it is not used after this.
            unsafe { win_ffi::Tbsip_Context_Close(self.handle) };
        }
    }

    /// Minimal subset of TBS FFI we need (manual because windows crate does not currently expose TBS APIs).
    mod win_ffi {
        use super::c_void;

        #[expect(non_camel_case_types)]
        pub type TBS_HCONTEXT = *mut c_void;

        pub const TBS_SUCCESS: u32 = 0;
        pub const TPM_VERSION_20: u32 = 2;
        pub const TBS_COMMAND_LOCALITY_ZERO: u32 = 0;
        pub const TBS_COMMAND_PRIORITY_NORMAL: u32 = 100;

        /// Allow non-snake / camel case naming that matches the Windows SDK for FFI correctness.
        #[expect(non_snake_case)]
        #[repr(C)]
        pub union TBS_CONTEXT_PARAMS2_FLAGS {
            pub asUINT32: u32, // bit 0: requestRaw, bit 1: includeTpm12, bit 2: includeTpm20
        }

        #[repr(C)]
        #[expect(non_snake_case)]
        pub struct TBS_CONTEXT_PARAMS2 {
            pub version: u32, // must be TPM_VERSION_20 for PARAMS2
            pub Anonymous: TBS_CONTEXT_PARAMS2_FLAGS,
        }

        // SAFETY: These declarations match the signatures in tbs.h, where
        // TBS_HCONTEXT is a pointer-sized handle.
        #[link(name = "tbs")]
        unsafe extern "system" {
            pub fn Tbsi_Context_Create(
                params: *const TBS_CONTEXT_PARAMS2,
                handle: *mut TBS_HCONTEXT,
            ) -> u32;
            pub fn Tbsip_Context_Close(handle: TBS_HCONTEXT) -> u32;
            pub fn Tbsip_Submit_Command(
                handle: TBS_HCONTEXT,
                locality: u32,
                priority: u32,
                commandBuffer: *const u8,
                commandBufferSize: u32,
                resultBuffer: *mut u8,
                resultBufferSize: *mut u32,
            ) -> u32;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use std::sync::Arc;
    use test_with_tracing::test;

    const GUARD_BYTE: u8 = 0xa7;
    const OVERSIZE_FILL_BYTE: u8 = 0x91;
    const TPM_HEADER_SIZE: usize = 10;
    const OVERSIZE_REPLY_LEN: usize = 32;
    const SHORT_REPLY_BUF_LEN: usize = 31;
    const TEST_COMMAND: [u8; 12] = [0x80, 1, 0, 0, 0, 12, 0, 0, 1, 0x7b, 0x91, 0xff];
    const SAMPLE_REPLY: [u8; 13] = [0x80, 1, 0, 0, 0, 13, 0, 0, 0, 0, 0x91, 0, 0xff];
    type Calls = Arc<Mutex<Vec<Vec<u8>>>>;

    struct Transport {
        calls: Calls,
        reply: Result<Vec<u8>, io::ErrorKind>,
    }

    impl RawTpm for Transport {
        fn transmit_raw(&self, command: &[u8]) -> io::Result<Vec<u8>> {
            self.calls.lock().push(command.to_vec());
            self.reply.clone().map_err(io::Error::from)
        }
    }

    fn test_engine(reply: Result<Vec<u8>, io::ErrorKind>) -> (DriverTpmEngine<Transport>, Calls) {
        let calls = Calls::default();
        let engine = DriverTpmEngine::new(Transport {
            calls: calls.clone(),
            reply,
        });
        (engine, calls)
    }

    // Test: Forward binary command bytes to a recording raw transport and copy
    // a shorter response into a guarded slice.
    // Expected: Command is forwarded unchanged, reply is copied, trailing slice
    // bytes are zeroed, and outer guard bytes stay intact.
    #[test]
    fn engine_forwards_exact_command_and_pads_only_the_response_slice() {
        let (mut engine, calls) = test_engine(Ok(SAMPLE_REPLY.to_vec()));
        let mut cmd = TEST_COMMAND;
        let mut storage = [GUARD_BYTE; 32];
        engine
            .execute_command(&mut cmd, &mut storage[4..24])
            .unwrap();
        assert_eq!(cmd, TEST_COMMAND);
        assert_eq!(*calls.lock(), [TEST_COMMAND.to_vec()]);
        assert_eq!(&storage[..4], &[GUARD_BYTE; 4]);
        assert_eq!(&storage[4..17], &SAMPLE_REPLY);
        assert_eq!(&storage[17..24], &[0; 7]);
        assert_eq!(&storage[24..], &[GUARD_BYTE; 8]);
        assert_eq!(
            engine.max_nv_index_size(),
            tpm_lib::TPM_V185_MAX_NV_INDEX_SIZE
        );
        assert_eq!(
            engine.command_response_buffer_size(),
            tpm_lib::TPM_V185_BUFFER_SIZE
        );
    }

    // Test: Submit every command length below the ten-byte TPM header and an
    // oversize response.
    // Expected: Short commands never reach transport; oversize response fails
    // after one call; output buffer is untouched.
    #[test]
    fn invalid_command_and_response_lengths_preserve_output_buffers() {
        let (mut engine, calls) = test_engine(Ok(vec![OVERSIZE_FILL_BYTE; OVERSIZE_REPLY_LEN]));
        for len in 0..TPM_HEADER_SIZE {
            let mut out = [GUARD_BYTE; SHORT_REPLY_BUF_LEN];
            let err = engine
                .execute_command(&mut vec![0; len], &mut out)
                .unwrap_err();
            assert!(err.to_string().contains("TPM command shorter than header"));
            assert_eq!(out, [GUARD_BYTE; SHORT_REPLY_BUF_LEN]);
        }
        assert!(calls.lock().is_empty());
        let mut out = [GUARD_BYTE; SHORT_REPLY_BUF_LEN];
        let mut cmd = TEST_COMMAND;
        let err = engine.execute_command(&mut cmd, &mut out).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("TPM response length 32 exceeds reply buffer 31"));
        assert_eq!(
            (calls.lock().len(), out),
            (1, [GUARD_BYTE; SHORT_REPLY_BUF_LEN])
        );
    }

    // Test: Return a raw transport failure while executing a valid command.
    // Expected: The adapter returns the original failure context after one
    // exact command and leaves output unchanged.
    #[test]
    fn transport_failure_does_not_publish_partial_output() {
        let (mut engine, calls) = test_engine(Err(io::ErrorKind::PermissionDenied));
        let mut out = [GUARD_BYTE; 32];
        let mut cmd = TEST_COMMAND;
        let err = engine.execute_command(&mut cmd, &mut out).unwrap_err();
        assert!(err.to_string().contains("permission denied"));
        assert_eq!(*calls.lock(), [TEST_COMMAND.to_vec()]);
        assert_eq!(out, [GUARD_BYTE; 32]);
    }
}
