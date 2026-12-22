# `openvmm_hyperv_adapter`

Windows `cdylib` (`openvmm_hyperv_adapter.dll`) and `rlib` crate that bridges
Hyper-V's VMMS static C++ COM shim (`vmmsopenvmm.lib` in `os.2020`) to an
out-of-process `openvmm.exe --rpc` worker over Win32 `AF_UNIX` TTRPC
(`vmservice.VM`).

## Architecture and repository ownership

```text
os.2020 repo                                  openvmm repo (this workspace)
+----------------------------------+          +------------------------------------------+
| vmms.exe + vmmsopenvmm.lib       |  C ABI   | openvmm_hyperv_adapter.dll (this crate)  |
| (private VMMS COM / MIDL shim)   |<========>|   (loaded in-proc into vmms.exe)         |
+----------------------------------+   v1     |        |                                 |
                                   (maintained|        | AF_UNIX TTRPC (vmservice.VM)    |
                                    contract) |        | [internal - evolves in lockstep]|
                                              |        v                                 |
                                              | openvmm.exe --rpc  --> WHP --> L2 Guest  |
                                              +------------------------------------------+
```

- **Cross-repo contract:** The versioned C ABI (`OpenVmmHyperVGetApi`) is
  defined in `include/openvmm_hyperv_abi.h` (`OPENVMM_HYPERV_ABI_VERSION_1`),
  implemented in `src/abi.rs`, and mirrored by
  `onecore/vm/vmms/openvmm/OpenVmmHyperVAbi.h` in `os.2020`. Deploy the DLL
  with a matching shim and update any explicit `AdapterDllPath` override.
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
  two-call surrogate-safe error queries, and wraps all FFI entry points in
  `catch_unwind`.
- `src/hcs_schema.rs` — `serde::Deserialize` wire DTOs for the public Windows
  HCS `Schema::ComputeSystem` JSON format (`SchemaVersion 2.x`), keeping
  external HCS wire types cleanly isolated from internal domain/protobuf types.
- `src/config.rs` — Translates `HcsComputeSystem` JSON + host-controlled launch
  parameters into strongly typed domain structs (`WorkerConfig`, `ScsiDiskConfig`,
  `NicConfig`, `SmbiosSystemConfig`), validates path/GUID/MAC/duplicate
  invariants, maps UEFI Secure Boot template GUIDs, and builds
  `openvmm_ttrpc_vmservice::CreateVmRequest`.
- `src/runtime.rs` — Ref-counted shared `pal_async::DefaultPool` runtime
  (`SharedRuntimeLease` with thread-local re-entrancy detection so `FreeLibrary`
  is always safe and callbacks can never deadlock the runtime) plus bounded
  async `PolledPipe` COM2 (4 MiB cap, `SECURITY_ANONYMOUS` SQOS) and worker
  stderr (16 MiB cap) log sinks.
- `src/worker.rs` — Async `OpenVmmWorker` actor (`run_worker_actor`) creating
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
  rejection, COM1/COM2 SDDL builders, and `HRESULT` mapping.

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
