# `openvmm_hyperv_adapter`

Windows `cdylib` (`openvmm_hyperv_adapter.dll`) and `rlib` crate that connects
the Hyper-V VM management service to an out-of-process `openvmm.exe --rpc`
worker over Win32 `AF_UNIX` TTRPC (`vmservice.VM`).

## Architecture and repository ownership

```text
Windows host repo                             openvmm repo (this workspace)
+----------------------------------+          +------------------------------------------+
| Hyper-V VM management service   |  C ABI   | openvmm_hyperv_adapter.dll (this crate)  |
| (C++ COM host)                   |<========>|   (loaded in-proc by the host)            |
+----------------------------------+   v1     |        |                                 |
                                   (maintained|        | AF_UNIX TTRPC (vmservice.VM)    |
                                    contract) |        | [internal - evolves in lockstep]|
                                              |        v                                 |
                                              | openvmm.exe --rpc  --> WHP --> L2 Guest  |
                                              +------------------------------------------+
```

- **Cross-repo contract:** The versioned C ABI (`OpenVmmHyperVGetApi`) is
  defined in `include/openvmm_hyperv_abi.h` (`OPENVMM_HYPERV_ABI_VERSION_1`)
  and implemented in `src/abi.rs`. Keep the host-side declaration in sync
  with this header and deploy the DLL with a matching host.
- **Internal OpenVMM boundary:** Because `openvmm_hyperv_adapter.dll` and
  `openvmm.exe` are built from the same workspace, the `mesh_rpc` /
  `openvmm_ttrpc_vmservice` protocol between them is strictly internal and does
  not require cross-repo versioning.

## Module layout

- `include/openvmm_hyperv_abi.h` — Canonical pure-C/C++ ABI v1 header. The
  Windows x64 check-in gate builds the adapter DLL, compiles the C consumer in
  `examples/abi_consumer.c` against this header and the DLL import library, and
  runs it against the built DLL.
- `src/abi.rs` — Exports `OpenVmmHyperVGetApi`, validates `requestedAbiVersion`,
  `struct_size`, and `reserved` bytes, marshals UTF-16 parameters, supports
  two-call surrogate-safe error queries, and catches unwinding panics at the
  FFI boundary. `catch_unwind` cannot recover panics in `panic = "abort"`
  builds.
- `src/hcs_schema.rs` — `serde::Deserialize` wire DTOs for the public Windows
  HCS `Schema::ComputeSystem` JSON format (`SchemaVersion 2.x`), keeping
  external HCS wire types cleanly isolated from internal domain/protobuf types.
- `src/config.rs` — Translates `HcsComputeSystem` JSON + host-controlled launch
  parameters into strongly typed domain structs (`WorkerConfig`, `ScsiDiskConfig`,
  `NicConfig`, `SmbiosSystemConfig`), requires an absolute `openvmm.exe` path,
  validates path/GUID/MAC/duplicate invariants, maps UEFI Secure Boot template
  GUIDs, and builds `openvmm_ttrpc_vmservice::CreateVmRequest`.
- `src/runtime.rs` — Ref-counted shared `pal_async::DefaultPool` runtime
  (`SharedRuntimeLease` with thread-local re-entrancy detection so callbacks
  cannot deadlock the runtime; the host may call `FreeLibrary` only after
  `quiesce` returns `S_OK`), a bounded async `PolledPipe` COM2 log sink
  (4 MiB cap, `SECURITY_ANONYMOUS` SQOS), and an adapter log kept to a strict
  4 MiB cap by discarding old contents before a write would exceed the limit
  and truncating oversized records. Worker stderr goes directly to an inherited
  log file that is not size-capped.
- `src/worker.rs` — Async `OpenVmmWorker` actor (`WorkerActor::run`) creating
  and holding kernel VMSwitch DIO switch ports (`vmswitch::kernel::SwitchPort`)
  in `vmms.exe` for the VM lifetime, atomically creating each VM's `D:P`-protected
  `run\<nonce>\` directory (`RuntimeDirGuard` / `ChildInitGuard`), driving
  `mesh_rpc::Client` TTRPC calls (including `ShutdownVM(MECHANISM_HYPERV_IC)`
  and `WaitVM` guest-halt watching), and awaiting process exit via `PolledWait`.
- `src/win32.rs` — Minimal Windows interop helpers built on `pal::windows`
  (`Job`, `process::Builder` with `MitigationPolicy` and
  `ChildProcessPolicy::Disallow`, `LocalSecurityDescriptor`,
  `create_directory_with_security`, `BorrowedHandleExt`), plus named-pipe
  existence probing (`WaitNamedPipeW`), `TokenUser` SID extraction, reparse-point
  rejection, and `HRESULT` mapping.
- `src/worker/tests.rs` and `src/worker/test_support.rs` — Worker actor and
  TTRPC tests with a reusable mock VM service.

Known follow-ups, each tracked by a `TODO` comment in the source:

- Add explicit security descriptors for the COM1 and COM2 pipe servers.
- Launch the worker with `DETACHED_PROCESS`.
- Apply the protected log-directory DACL without a worker token, and reject
  reparse points in path ancestors.
- Confirm that an existing COM1 pipe server is trusted before connecting to it.
- Cap the worker stderr log size.
- Reject SCSI layouts the OpenVMM server cannot represent: more than one
  controller, or a LUN above 255.
- Give the worker a minimal environment block.
- Restore process-token privileges after the worker launch.
- Bound the wait after forcibly terminating the worker.
- Decide whether a `TeardownVM` failure should fail the stop operation.

## Build and test

From the repository root on Windows (with MSVC Build Tools on `PATH`):

```cmd
cargo fmt -p openvmm_hyperv_adapter --check
cargo xtask fmt --pass lints
cargo clippy -p openvmm_hyperv_adapter --no-deps --all-targets -- -D warnings
cargo doc --no-deps -p openvmm_hyperv_adapter
cargo test -p openvmm_hyperv_adapter
cargo build --release -p openvmm_hyperv_adapter
```

Key outputs:

- `target\debug\openvmm_hyperv_adapter.dll` / `target\release\openvmm_hyperv_adapter.dll` (ABI entry point: `OpenVmmHyperVGetApi`)
