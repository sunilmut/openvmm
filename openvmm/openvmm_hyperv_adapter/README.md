# `openvmm_hyperv_adapter`

A host process, such as the Hyper-V VM management service (`vmms.exe`), loads
`openvmm_hyperv_adapter.dll` to use OpenVMM as a VM backend. The adapter
translates HCS compute-system configuration and manages Windows-specific
process, network, serial-console, and logging integration. Each VM runs in its
own `openvmm.exe --rpc` worker through the Windows Hypervisor Platform (WHP).
This crate builds both the DLL (`cdylib`) and an `rlib` for Rust tests.

## Boundaries and contracts

```text
Windows host repo                          OpenVMM repo (this workspace)
+-------------------------------+          +---------------------------------------+
| Host process, such as         |  C ABI   | openvmm_hyperv_adapter.dll            |
| vmms.exe or vmcompute.exe     |<========>| (loaded into the host)                |
+-------------------------------+   v1     |      | private AF_UNIX TTRPC           |
                                           |      v                                |
                                           | per-VM openvmm.exe --rpc             |
                                           |      | WHP -> guest VM                |
                                           +---------------------------------------+
```

Process and identity boundaries (per VM):

```text
+----------------- host process (host identity) -----------------+
| host service + openvmm_hyperv_adapter.dll                      |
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

1. **Configure:** The host calls `OpenVmmHyperVGetApi` with its ETW provider
   to get the adapter's v1 API table (`api`), then invokes `api.createWorker`
   with HCS `Schema::ComputeSystem` JSON plus host-controlled paths and an
   optional per-VM worker token. The adapter validates and translates these
   inputs into a worker configuration and a TTRPC `CreateVmRequest`.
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
   `api.guestShutdown` to ask the guest, through the Hyper-V Shutdown IC, to
   power off, reboot, or hibernate without tearing down the worker. It
   completes when the guest accepts the request, or with
   `HRESULT_FROM_WIN32(ERROR_NOT_READY)` when the guest cannot accept it yet.
   A guest that then powers off raises a guest-halt event. Once
   `api.createWorker` succeeds, the host owns the worker even if
   `api.initialize` fails: it must invoke `api.destroyWorker` and wait for its
   completion, which follows all other operations and event callbacks. After
   destroying all workers, the host invokes `api.quiesce` and may unload the
   DLL only when it returns `S_OK`.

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

Each pool uses one runnable queue to schedule **all tasks for its VM**.
The queue holds ready tasks, not commands or results. Arrows show message
flow, not scheduling.

```text
adapter DLL (host process)                                      workers

  VM A                 +------- DefaultPool A --------+
                       | driver A / IOCP thread A     |
                       | [runnable queue A]           |
                       |   for scheduling all A tasks |
                       |                              |
  [ops A] --------+--->| actor task A <---------------+--TTRPC--> openvmm A
  [control A] ----+    |       | operation result     |
                       |       v                      |
  host callback A <----| completion task(s) A         |
                       +------------------------------+

  VM B                 +------- DefaultPool B --------+
                       | driver B / IOCP thread B     |
                       | [runnable queue B]           |
                       |   for scheduling all B tasks |
                       |                              |
  [ops B] --------+--->| actor task B <---------------+--TTRPC--> openvmm B
  [control B] ----+    |       | operation result     |
                       |       v                      |
  host callback B <----| completion task(s) B         |
                       +------------------------------+
```

The actor checks control messages first, then process-exit and guest-halt
notifications and the current operation. It removes the next operation from
its queue only when none is in flight. Cancellation can abort a queued or
in-flight operation; destruction aborts remaining operations and waits for
their callbacks before its own completion. `api.queryState` bypasses these
queues, using a separate per-VM RPC connection; its result is not ordered
with state operations.

Each worker owns one `DefaultPool` with its own IOCP thread and driver.
The actor, queries, COM2 capture, event and completion callbacks all run
on that VM's pool. A ready TTRPC call, process wait, or timer wakes the
waiting task.
Scheduling within a VM is cooperative, so a blocking callback can stall
that VM. Other VMs run independently and their callbacks can run concurrently.

The pool exits after the last driver and task are dropped. Each exiting
thread hands off its join handle and joins the previous retired thread, if
any. `api.quiesce` joins the last retired thread and reports `ERROR_BUSY`
while any thread remains unjoined. There is no shared IOCP or driver lock.

There is no outbound completion queue: each accepted operation and each
`api.queryState` call has its own callback-forwarding task. Callback delivery
can differ from operation order. Successful queued-operation completions and
events receive increasing numbers from the same per-VM sequence; failed
completions and the `api.destroyWorker` completion use zero. `api.queryState`
callbacks have no sequence field.

## Host-side I/O

- **Networking:** The adapter creates and holds each VMSwitch DirectIO port
  in the host process for the VM lifetime. It passes the port identifiers to the
  worker in `CreateVmRequest` so the guest's synthetic NICs use those ports;
  the adapter does not proxy guest network traffic.
- **Serial console and diagnostics:** COM1 can connect to an existing named
  pipe server or have the worker create one. The adapter drains the worker's
  COM2 pipe into a bounded log and passes an inherited stderr log file to
  the worker. The stderr log is not yet size-capped.
- **Adapter diagnostics:** The DLL writes TraceLogging events to the ETW
  provider that the host passes to `OpenVmmHyperVGetApi`, and sets the host's
  keyword on each event. Capture that provider and keyword at informational
  level or higher verbosity. Filter for `OpenVmmAdapter` events and the
  `VmId` field. The ABI reports only an `HRESULT`; an error event gives the
  reason for each failure. A `createWorker` failure before the VM ID is
  validated has an empty `VmId`. Worker teardown releases the registration
  before DLL unload. There is no adapter log file.

## Security and isolation

- **Host and adapter:** The DLL runs inside the host process under the host's
  identity. The C ABI is a repository boundary, not a process or privilege
  boundary; the adapter validates input but is not isolated from its host.
- **Worker process:** A host-supplied per-VM token (such as a `WpToken`) runs
  `openvmm.exe` under that identity when available; without one, the worker
  inherits the host's identity. Its kill-on-close Job Object governs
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
  [src/win32.rs](src/win32.rs): per-VM async runtime, console capture,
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
