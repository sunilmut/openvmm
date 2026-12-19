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
  `OPENVMM_VMMS_ABI_VERSION = 1` in `src/abi.rs`, mirrored by
  `onecore/vm/vmms/openvmm/OpenVmmVmmsAbi.h` in `os.2020`) crosses the repo
  boundary and must stay binary-compatible.
- **Internal OpenVMM boundary:** Because `openvmm_vmms_adapter.dll` and
  `openvmm.exe` are built from the same workspace, the `mesh_rpc` /
  `openvmm_ttrpc_vmservice` protocol between them is strictly internal and does
  not require cross-repo versioning.

## Module layout

- `src/abi.rs` — Exports `OpenVmmVmmsGetApi`, validates `requestedAbiVersion`
  and `struct_size`, marshals UTF-16 parameters, and wraps all FFI calls in
  `catch_unwind`.
- `src/config.rs` — Safe configuration validation and
  `openvmm_ttrpc_vmservice::CreateVmRequest` construction.
- `src/worker.rs` — `OpenVmmWorker` lifecycle controller (`CapabilitiesVM`,
  `CreateVM`, `ResumeVM`, `PauseVM`, `ShutdownVM`, `TeardownVM`,
  `PropertiesVM`, `Quit`), `mesh_rpc::ClientBuilder` with 50 ms dial retry,
  separate stdout (`NUL`) vs. stderr log capture, COM2 drain thread, and
  deterministic `Drop` teardown.
- `src/win32.rs` — Minimal Windows helpers (`DuplicateHandle`, COM1 named-pipe
  Admin DACL via `SetNamedSecurityInfoW`, and `HRESULT` mapping).

## Build and test

From the repository root on Windows (with MSVC Build Tools on `PATH`):

```cmd
cargo fmt -p openvmm_vmms_adapter --check
cargo clippy -p openvmm_vmms_adapter --no-deps --all-targets -- -D warnings
cargo test -p openvmm_vmms_adapter
cargo build -p openvmm -p openvmm_vmms_adapter
```

Key output:

- `target\debug\openvmm_vmms_adapter.dll` (sole export: `OpenVmmVmmsGetApi`)
