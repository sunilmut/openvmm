# `openvmm_vmms_adapter`

Windows `cdylib` (`openvmm_vmms_adapter.dll`) and `rlib` crate that bridges
Hyper-V's VMMS static C++ COM shim (`vmmsopenvmm.lib` in `os.2020`) to an
out-of-process `openvmm.exe --rpc` worker over Win32 `AF_UNIX` TTRPC
(`vmservice.VM`).

## Architecture and repository ownership

```text
os.2020 repo                                  openvmm repo (this workspace)
+----------------------------------+          +------------------------------------------+
| vmms.exe + vmmsopenvmm.lib       |  C ABI   | openvmm_vmms_adapter.dll (this crate)    |
| (private VMMS COM / MIDL shim)   |<========>|   (loaded in-proc into vmms.exe)         |
+----------------------------------+   v1     |        |                                 |
                                   (maintained|        | AF_UNIX TTRPC (vmservice.VM)    |
                                    contract) |        | [internal - evolves in lockstep]|
                                              |        v                                 |
                                              | openvmm.exe --rpc  --> WHP --> L2 Guest  |
                                              +------------------------------------------+
```

- **Cross-repo contract:** Only the versioned C ABI (`OpenVmmVmmsGetApi`,
  `OPENVMM_VMMS_ABI_VERSION = 1` in `include/openvmm_vmms_abi.h` and
  `src/abi.rs`, mirrored by `onecore/vm/vmms/openvmm/OpenVmmVmmsAbi.h` in
  `os.2020`) crosses the repo boundary and must stay binary-compatible.
- **Internal OpenVMM boundary:** Because `openvmm_vmms_adapter.dll` and
  `openvmm.exe` are built from the same workspace, the `mesh_rpc` /
  `openvmm_ttrpc_vmservice` protocol between them is strictly internal and does
  not require cross-repo versioning.

## Module layout

- `include/openvmm_vmms_abi.h` — Canonical pure-C/C++ ABI v1 header verified by
  compile-time size/alignment/offset tests in `src/abi.rs`.
- `src/abi.rs` — Exports `OpenVmmVmmsGetApi`, validates `requestedAbiVersion`,
  `struct_size`, and `reserved` bytes, marshals UTF-16 parameters, supports
  two-call surrogate-safe error queries, and wraps all FFI entry points in
  `catch_unwind`.
- `src/config.rs` — Safe configuration validation (including path-traversal
  rejection on `vm_id` and named-pipe prefix checks) and
  `openvmm_ttrpc_vmservice::CreateVmRequest` construction.
- `src/worker.rs` — Fully async `OpenVmmWorker` running on a shared,
  ref-counted `pal_async::DefaultPool` runtime (cleanly joined on last worker
  drop for safe `FreeLibrary`), launching `openvmm.exe` via
  `CreateProcessAsUserW` under VMMS's per-VM `WpToken`
  (`NT VIRTUAL MACHINE\<VM-GUID>`) inside a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
  Job Object, isolating each VM's `AF_UNIX` socket inside a `D:P`-protected
  per-VM `run\<nonce>\` directory (`SYSTEM + VM-SID`) with reparse-point checks,
  driving `mesh_rpc::Client` through a `mesh` actor task, capturing both COM2
  (4 MiB cap, `SECURITY_ANONYMOUS` SQOS) and worker stderr (16 MiB cap) over
  async `PolledPipe` tasks, and waiting on process exit with `PolledWait`.
- `src/win32.rs` — Windows helpers (`CreateProcessAsUserW` / `CreateProcessW`
  with explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, Job Objects, `TokenUser`
  SID extraction, protected directory DACLs, reparse-point rejection,
  `DuplicateHandle`, validated COM1 named-pipe ACLs, and `HRESULT` mapping).

## Build and test

From the repository root on Windows (with MSVC Build Tools on `PATH`):

```cmd
cargo fmt -p openvmm_vmms_adapter --check
cargo xtask fmt --pass lints
cargo clippy -p openvmm_vmms_adapter --no-deps --all-targets -- -D warnings
cargo doc --no-deps -p openvmm_vmms_adapter
cargo test -p openvmm_vmms_adapter
cargo build --release -p openvmm_vmms_adapter
```

Key outputs:

- `target\debug\openvmm_vmms_adapter.dll` / `target\release\openvmm_vmms_adapter.dll` (sole export: `OpenVmmVmmsGetApi`)
