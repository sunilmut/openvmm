# `openvmm_hyperv_adapter`

The Hyper-V VM management service (`vmms.exe`) loads
`openvmm_hyperv_adapter.dll` to use OpenVMM as a VM backend. The adapter
translates HCS compute-system configuration and manages Windows-specific
process, network, serial-console, and logging integration. Each VM runs in its
own `openvmm.exe --rpc` worker through the Windows Hypervisor Platform (WHP).
This crate builds both the DLL (`cdylib`) and an `rlib` for Rust tests.

## Boundaries and contracts

```text
Windows host repo                          OpenVMM repo (this workspace)
+-------------------------------+          +---------------------------------------+
| vmms.exe                      |  C ABI   | openvmm_hyperv_adapter.dll           |
| Hyper-V VM management service |<========>| (loaded into vmms.exe)                |
+-------------------------------+   v1     |      | private AF_UNIX TTRPC           |
                                           |      v                                |
                                           | per-VM openvmm.exe --rpc             |
                                           |      | WHP -> guest VM                |
                                           +---------------------------------------+
```

Process and identity boundaries (per VM):

```text
+------------------- vmms.exe (host identity) -------------------+
| Hyper-V VM management service + openvmm_hyperv_adapter.dll     |
|                         same process                           |
+------------------------------+---------------------------------+
                               | launches / private AF_UNIX TTRPC
                               v
+------------ openvmm.exe --rpc (worker process) ----------------+
| worker process token if supplied; otherwise host identity      |
+----------------------------------------------------------------+
```

- **Host-to-adapter contract:** The versioned C ABI (`OpenVmmHyperVGetApi`) is
  defined in [the ABI header](include/openvmm_hyperv_abi.h) and implemented in
  [src/abi.rs](src/abi.rs). Keep the host-side declaration in sync with this
  header and deploy the DLL with a matching host.
- **Adapter-to-worker boundary:** The DLL and `openvmm.exe` are built from the
  same workspace. Their `mesh_rpc` / `openvmm_ttrpc_vmservice` protocol over
  Win32 `AF_UNIX` TTRPC is private and evolves in lockstep, not as a separate
  cross-repo contract.

## From creation to unload

In the steps below, `api.<name>` denotes a function pointer in the adapter's
v1 API table that the host invokes.

1. **Configure:** The host obtains the adapter's v1 API table (`api`) through
   `OpenVmmHyperVGetApi` and invokes `api.createWorker` with HCS
   `Schema::ComputeSystem` JSON plus host-controlled paths and an optional
   per-VM worker token. The adapter validates and translates these inputs
   into a worker configuration and a TTRPC `CreateVmRequest`.
2. **Launch:** The adapter's implementation of `api.createWorker` creates a
   protected per-VM `run\<nonce>\` directory for the RPC socket, starts
   `openvmm.exe --rpc` in a Job Object, and creates VMSwitch DirectIO ports
   for configured NICs in the host process. It returns a worker handle
   without waiting for the VM to start.
3. **Run:** The host invokes `api.initialize`; the adapter connects to the
   worker over AF_UNIX TTRPC and creates the VM paused. The host then invokes
   `api.start`, `api.pause`, or `api.resume` as needed. State-changing
   operations run in submission order. `api.queryState` uses a separate
   connection so it need not wait for a long-running operation.
4. **Stop and unload:** The host invokes `api.shutdown` to request ACPI
   shutdown; the adapter waits for guest halt and tears down the VM. Forced
   shutdown skips the cooperative wait. The host can invoke
   `api.guestShutdown` for a Hyper-V shutdown-integration action without
   tearing down the worker. Once `api.createWorker` succeeds, the host owns
   the worker even if `api.initialize` fails: it must invoke
   `api.destroyWorker` and wait for its completion, which follows all other
   operations and event callbacks. After destroying all workers, the host
   invokes `api.quiesce` and may unload the DLL only when it returns `S_OK`.

Accepted asynchronous operations invoke their completion callback exactly
once, possibly before the call returns; rejected calls invoke none. Callback
order can differ from operation order, so the host uses the supplied sequence
numbers. Guest-halt and worker-exit notifications arrive through a separate
event callback.

## Queue model

Inside the adapter DLL, each VM has its own actor, two inbound command queues,
and zero or one outbound event queue. These queues are not shared between VMs:

- **Operations:** `api.initialize`, `api.start`, `api.pause`, `api.resume`,
  `api.shutdown`, `api.guestShutdown`, and `api.powerOff` enter this queue.
  The adapter assigns operation IDs under a per-VM submission lock, preserving
  the order of concurrent submissions.
- **Control:** `api.cancel` and `api.destroyWorker` enter a separate queue so
  the actor can handle them while an operation is in flight.
- **Events (outbound, optional):** When the host supplies `onEvent`, one queue
  carries guest-halt and worker-exit notifications from the actor to its
  event callback task. Without `onEvent`, no event queue is created.

```text
adapter DLL (inside vmms.exe)                          worker processes
  VM A [ops A] -----+--> actor task A <--TTRPC--> openvmm A
                    |          |
       [control A] -+          v
  VMMS callback A <-- completion task(s) A

  VM B [ops B] -----+--> actor task B <--TTRPC--> openvmm B
                    |          |
       [control B] -+          v
  VMMS callback B <-- completion task(s) B

  shared adapter runtime (ready A/B actor and completion tasks):
    [runnable queue] --> [one IOCP thread]
```

The actor checks control messages first, then process-exit and guest-halt
notifications and the current operation. It removes the next operation from
its queue only when none is in flight. Cancellation can abort a queued or
in-flight operation; destruction aborts remaining operations and waits for
their callbacks before its own completion. `api.queryState` bypasses these
queues, using a separate per-VM RPC connection; its result is not ordered
with state operations.

The adapter spawns a separate async actor task per VM; query and callback
forwarding tasks are separate too. All of them run on the process-wide
`DefaultPool` (one IOCP thread). The pool has a shared runnable-task queue,
distinct from the per-VM command queues. When an actor's polled queue, an
adapter-to-worker TTRPC call, a process wait, or a timer becomes ready, the
runtime wakes it; a single task poll can process several ready messages
before returning `Pending`. While awaiting the worker's TTRPC response with
nothing else ready, the actor yields so other VMs can progress. Scheduling
is cooperative: there is no per-VM thread, time slice, or cross-VM
service-order or latency guarantee. A blocking callback or task that does
not yield can delay every VM, so host callbacks must be non-blocking.

There is no outbound completion queue: each accepted operation and each
`api.queryState` call has its own callback-forwarding task. Callback delivery
can differ from operation order. Successful queued-operation completions and
events receive increasing numbers from the same per-VM sequence; failed
completions and the `api.destroyWorker` completion use zero. `api.queryState`
callbacks have no sequence field.

## Host-side I/O

- **Networking:** The adapter creates and holds each VMSwitch DirectIO port
  in `vmms.exe` for the VM lifetime. It passes the port identifiers to the
  worker in `CreateVmRequest` so the guest's synthetic NICs use those ports;
  the adapter does not proxy guest network traffic.
- **Serial console and diagnostics:** COM1 can connect to an existing named
  pipe server or have the worker create one. The adapter drains the worker's
  COM2 pipe into a bounded log and passes an inherited stderr log file to
  the worker. The stderr log is not yet size-capped.
- **Adapter diagnostics:** The DLL registers its own handle to the VMMS
  TraceLogging provider `Microsoft.Windows.HyperV.Management`
  (`4ddf50d0-75de-4fbe-8f08-f8936638e7a1`). Capture keyword `0x40`
  (VirtualMachine) at informational level or higher verbosity. Filter for
  `OpenVmmAdapter` events and the `VmId` field. The shared runtime drops
  the registration before DLL unload. There is no adapter log file.

## Security and isolation

- **Host and adapter:** The DLL runs inside `vmms.exe` under the host's
  identity. The C ABI is a repository boundary, not a process or privilege
  boundary; the adapter validates input but is not isolated from its host.
- **Worker process:** A host-supplied per-VM token (such as a `WpToken`) runs
  `openvmm.exe` under that identity when available; without one, the worker
  inherits `vmms.exe`'s identity. Its kill-on-close Job Object governs
  lifetime, while process mitigations and a policy disallowing child
  processes constrain execution. None of these substitutes for a per-VM
  token's privilege separation.
- **VM files and IPC:** A randomly named, protected per-VM runtime directory
  holds the AF_UNIX RPC socket. The configured log directory holds the
  COM2 and worker stderr logs; protecting that parent directory
  without a worker token is still a follow-up.

## Implementation map

- [include/openvmm_hyperv_abi.h](include/openvmm_hyperv_abi.h) and
  [src/abi.rs](src/abi.rs): the C ABI, input validation, and callback forwarding.
  The Windows x64 check-in gate exercises it with
  [examples/abi_consumer.c](examples/abi_consumer.c).
- [src/hcs_schema.rs](src/hcs_schema.rs) and [src/config.rs](src/config.rs):
  HCS JSON types, validation, and TTRPC request translation.
- [src/worker.rs](src/worker.rs): per-VM actor, process lifecycle, and VMSwitch
  port ownership.
- [src/runtime.rs](src/runtime.rs), [src/trace.rs](src/trace.rs), and
  [src/win32.rs](src/win32.rs): shared async runtime, console capture,
  ETW diagnostics, process launch, and Windows security helpers.
  [Worker tests](src/worker/tests.rs) use a
  [mock VM service](src/worker/test_support.rs).

## Known follow-ups

Each is marked with a `TODO` in the source.

**Required before production use:**

- Launch workers with `DETACHED_PROCESS` once the PAL process builder supports
  it; otherwise a service host gives each worker a hidden console.
- Supply restricted security descriptors for the COM1 and COM2 named-pipe
  servers created by `openvmm.exe`; they currently use the default DACL.

**Security and isolation hardening:**

- Apply the protected log-directory DACL even without a worker token, and
  reject reparse points in path ancestors.
- Verify that an existing COM1 pipe server is trusted before connecting to it.
- Give the worker a minimal environment block and restore process-token
  privileges after launch.

**Compatibility and reliability:**

- Cap the worker stderr log size.
- Reject SCSI layouts the OpenVMM server cannot represent: more than one
  controller or a LUN above 255.
- Bound the wait after forcibly terminating the worker.

**Open behavior decision:** Decide whether a `TeardownVM` failure should fail
the stop operation.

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
