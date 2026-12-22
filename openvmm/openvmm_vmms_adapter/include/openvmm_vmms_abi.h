// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Canonical C/C++ header for the versioned C ABI exported by
// `openvmm_vmms_adapter.dll` (`openvmm/openvmm_vmms_adapter/src/abi.rs`).
//
// Consumers (such as `vmmsopenvmm.lib` in `os.2020`) load the DLL dynamically
// via `LoadLibraryExW` and resolve `OpenVmmVmmsGetApi`.

#pragma once

#include <stdint.h>
#include <windows.h>

#define OPENVMM_VMMS_ABI_VERSION_1 1u
#define OPENVMM_VMMS_GET_API_EXPORT_NAME "OpenVmmVmmsGetApi"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct OpenVmmVmmsWorker OpenVmmVmmsWorker;

typedef enum OpenVmmVmmsVmState {
    OpenVmmVmmsVmState_Uninitialized = 0,
    OpenVmmVmmsVmState_Paused = 1,
    OpenVmmVmmsVmState_Running = 2,
    OpenVmmVmmsVmState_Halted = 3,
} OpenVmmVmmsVmState;

// COM1 named-pipe connection mode stored in `OpenVmmVmmsCreateParams.com1PipeMode`.
typedef enum OpenVmmVmmsSerialPipeMode {
    // Match Hyper-V semantics: connect as a named-pipe client when the pipe
    // already exists (e.g., Azure HostAgent RDNPC `SerialPort_Listen`);
    // otherwise create the pipe server atomically with an explicit SDDL.
    OpenVmmVmmsSerialPipeMode_Auto = 0,
    // Always create the named pipe as a server (`FILE_CREATE` + atomic SDDL).
    OpenVmmVmmsSerialPipeMode_ServerOnly = 1,
    // Always connect as a client to an already-created named pipe server.
    OpenVmmVmmsSerialPipeMode_ClientOnly = 2,
} OpenVmmVmmsSerialPipeMode;

// Guest power operation invoked via the Hyper-V Shutdown Integration Component
// (`OpenVmmVmmsApiV1.guestShutdown`).
typedef enum OpenVmmVmmsGuestPowerOp {
    OpenVmmVmmsGuestPowerOp_PowerOff = 1,
    OpenVmmVmmsGuestPowerOp_Reboot = 2,
    OpenVmmVmmsGuestPowerOp_Hibernate = 3,
} OpenVmmVmmsGuestPowerOp;

// Kind of an unsolicited worker event (`OpenVmmVmmsEvent.kind`).
typedef enum OpenVmmVmmsEventKind {
    // The guest halted on its own, outside a host-requested stop.
    OpenVmmVmmsEventKind_GuestHalted = 1,
    // The `openvmm.exe` worker process exited.
    OpenVmmVmmsEventKind_WorkerExited = 2,
    // The guest rebooted; the VM was reset in place and keeps running.
    OpenVmmVmmsEventKind_GuestReset = 3,
} OpenVmmVmmsEventKind;

// Operational status reported by the Hyper-V Heartbeat IC.
typedef enum OpenVmmVmmsHeartbeatStatus {
    // VMBus channel is disconnected or not yet negotiated.
    OpenVmmVmmsHeartbeatStatus_Disconnected = 0,
    // Negotiated, awaiting the initial guest heartbeat reply.
    OpenVmmVmmsHeartbeatStatus_NoContact = 1,
    // Guest is actively responding to heartbeats.
    OpenVmmVmmsHeartbeatStatus_Ok = 2,
    // Guest stopped responding after previously succeeding.
    OpenVmmVmmsHeartbeatStatus_LostCommunication = 3,
} OpenVmmVmmsHeartbeatStatus;

// Guest application health state reported by Heartbeat IC v3.1+.
typedef enum OpenVmmVmmsHeartbeatAppState {
    OpenVmmVmmsHeartbeatAppState_Unknown = 0,
    OpenVmmVmmsHeartbeatAppState_Healthy = 1,
    OpenVmmVmmsHeartbeatAppState_Critical = 2,
} OpenVmmVmmsHeartbeatAppState;

// KVP pool selector matching Hyper-V `IC_KVP_EXCHANGE_POOL`.
typedef enum OpenVmmVmmsKvpPool {
    OpenVmmVmmsKvpPool_External = 0,
    OpenVmmVmmsKvpPool_Guest = 1,
    OpenVmmVmmsKvpPool_Auto = 2,
    OpenVmmVmmsKvpPool_AutoExternal = 3,
} OpenVmmVmmsKvpPool;

// Guest network adapter IP configuration (KVP IC v5), using inline
// NUL-terminated UTF-16 strings with semicolon-delimited lists.
typedef struct OpenVmmVmmsKvpIpInfo {
    uint32_t structSize;
    // Address family bitmap (0 = None, 1 = IPv4, 2 = IPv6, 3 = IPv4v6).
    uint8_t addressFamily;
    uint8_t dhcpEnabled;
    // Number of valid entries in `origins` (0..128).
    uint16_t originCount;
    // Flattened IPv4 + IPv6 address origins (0 = Unknown, 1 = Other,
    // 2 = Static).
    uint16_t origins[128];
    WCHAR ipAddresses[1024];
    WCHAR subnets[1024];
    WCHAR gateways[512];
    WCHAR dnsServers[1024];
} OpenVmmVmmsKvpIpInfo;

typedef struct OpenVmmVmmsEvent {
    uint32_t structSize;
    // `OpenVmmVmmsEventKind`.
    uint32_t kind;
    // Position in the worker's ordering of completions and events.
    uint64_t sequence;
    // Process exit code for `WorkerExited` when `hasExitCode != 0`.
    uint32_t exitCode;
    uint8_t hasExitCode;
    uint8_t reserved[3];
} OpenVmmVmmsEvent;

// Callbacks run on the adapter's runtime thread. Implementations must be
// thread-safe and non-blocking, and must not call `quiesce` or unload the
// adapter. Pointer arguments are valid only for the duration of the call.

// Unsolicited worker events. Never runs after the worker's `destroyWorker`
// completion has been invoked.
typedef void(WINAPI* OpenVmmVmmsOnEventFn)(
    void* context,
    const OpenVmmVmmsEvent* event);

// Completion of an accepted asynchronous operation; invoked exactly once.
// `sequence` orders the completion against other completions and events of
// the same worker (0 on failure). `errorMessage` is NULL on success.
typedef void(WINAPI* OpenVmmVmmsOnCompleteFn)(
    void* context,
    uint64_t operationId,
    HRESULT result,
    uint64_t sequence,
    PCWSTR errorMessage);

// Completion of `queryState`; invoked exactly once. `state` is valid only
// when `result` succeeds.
typedef void(WINAPI* OpenVmmVmmsOnStateFn)(
    void* context,
    HRESULT result,
    OpenVmmVmmsVmState state,
    PCWSTR errorMessage);

// Completion of an asynchronous call that returns only a result; invoked
// exactly once. `errorMessage` is NULL on success.
typedef void(WINAPI* OpenVmmVmmsOnResultFn)(
    void* context,
    HRESULT result,
    PCWSTR errorMessage);

// Completion of `kvpEnumerate`; invoked exactly once. `key` and `value` are
// non-NULL only when `result` succeeds. Past the last entry, `result` is
// HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS).
typedef void(WINAPI* OpenVmmVmmsOnKvpItemFn)(
    void* context,
    HRESULT result,
    PCWSTR key,
    PCWSTR value,
    PCWSTR errorMessage);

// Completion of `kvpGetIpInfo`; invoked exactly once. `info` is non-NULL
// only when `result` succeeds.
typedef void(WINAPI* OpenVmmVmmsOnKvpIpInfoFn)(
    void* context,
    HRESULT result,
    const OpenVmmVmmsKvpIpInfo* info,
    PCWSTR errorMessage);

typedef struct OpenVmmVmmsCreateParams {
    uint32_t structSize;
    PCWSTR vmId;
    PCWSTR openVmmPath;
    PCWSTR firmwarePath;
    PCWSTR logDirectory;
    // Required UTF-8 Windows HCS `Schema::ComputeSystem` JSON document
    // describing the VM topology, firmware/UEFI, storage, serial ports, and
    // network adapters. Must be non-null and <= 4 MiB.
    const char* vmConfigJson;
    uint32_t vmConfigJsonBytes;
    // `OpenVmmVmmsSerialPipeMode` (0 = Auto, 1 = ServerOnly, 2 = ClientOnly).
    uint8_t com1PipeMode;
    uint8_t reserved[3];
    // Optional Windows access token (e.g., Hyper-V's per-VM
    // `NT VIRTUAL MACHINE\<VM-GUID>` WpToken) used to launch `openvmm.exe`
    // via `CreateProcessAsUserW`. When NULL, inherits the caller's token.
    HANDLE workerProcessToken;
    // Optional callback for unsolicited worker events.
    OpenVmmVmmsOnEventFn onEvent;
    void* onEventContext;
    // Optional directory containing a saved OpenVMM snapshot. When non-NULL,
    // `initialize` restores the VM paused instead of creating it.
    PCWSTR restoreDirectory;
} OpenVmmVmmsCreateParams;

// Asynchronous operation without extra arguments. On success writes the
// operation ID (usable with `cancel`) before the completion can run.
typedef HRESULT(WINAPI* OpenVmmVmmsOpFn)(
    OpenVmmVmmsWorker* worker,
    OpenVmmVmmsOnCompleteFn onComplete,
    void* context,
    uint64_t* operationId);

// Asynchronous functions share one contract: a call that fails returns an
// error and never invokes its callback; a call that succeeds invokes its
// callback exactly once, possibly before the call returns. Operations on a
// worker run in submission order; callbacks for different operations may be
// invoked in any order, so order by `sequence`.
typedef struct OpenVmmVmmsApiV1 {
    uint32_t structSize;
    uint32_t abiVersion;

    // Spawns `openvmm.exe` and returns the worker. Does not wait for the VM;
    // call `initialize` next.
    HRESULT(WINAPI* createWorker)(
        const OpenVmmVmmsCreateParams* params,
        OpenVmmVmmsWorker** worker);

    // Connects to `openvmm.exe` and creates the VM paused.
    OpenVmmVmmsOpFn initialize;

    // Destroys the worker. The handle is invalid once the call returns. The
    // completion (operation ID 0) runs after every other callback for this
    // worker, and no callback for it runs afterwards.
    HRESULT(WINAPI* destroyWorker)(
        OpenVmmVmmsWorker* worker,
        OpenVmmVmmsOnCompleteFn onComplete,
        void* context);

    HRESULT(WINAPI* duplicateProcessHandle)(
        const OpenVmmVmmsWorker* worker,
        HANDLE* processHandle);

    // The job kills `openvmm.exe` when its last handle closes.
    HRESULT(WINAPI* duplicateJobHandle)(
        const OpenVmmVmmsWorker* worker,
        HANDLE* jobHandle);

    HRESULT(WINAPI* getProcessId)(
        const OpenVmmVmmsWorker* worker,
        uint32_t* processId);

    OpenVmmVmmsOpFn start;
    OpenVmmVmmsOpFn pause;
    OpenVmmVmmsOpFn resume;

    // Requests ACPI shutdown and waits for the guest to halt, or tears the VM
    // down when `force != 0`.
    HRESULT(WINAPI* shutdown)(
        OpenVmmVmmsWorker* worker,
        uint8_t force,
        OpenVmmVmmsOnCompleteFn onComplete,
        void* context,
        uint64_t* operationId);

    // Invokes the Hyper-V Shutdown Integration Component (`MECHANISM_HYPERV_IC`)
    // for guest power-off, reboot, or hibernate without tearing down the
    // worker. `operation` is an `OpenVmmVmmsGuestPowerOp`. Completes once the
    // guest IC acknowledges the request.
    HRESULT(WINAPI* guestShutdown)(
        OpenVmmVmmsWorker* worker,
        uint32_t operation,
        uint8_t force,
        OpenVmmVmmsOnCompleteFn onComplete,
        void* context,
        uint64_t* operationId);

    // Tears down the guest VM; `openvmm.exe` stays alive until `destroyWorker`.
    OpenVmmVmmsOpFn powerOff;

    // Aborts a queued or in-flight operation; its completion reports
    // `E_ABORT`. No effect on completed operations. A command already sent to
    // `openvmm.exe` may still take effect.
    HRESULT(WINAPI* cancel)(
        OpenVmmVmmsWorker* worker,
        uint64_t operationId);

    // Queries the live VM state (diagnostic; not ordered with operations).
    HRESULT(WINAPI* queryState)(
        OpenVmmVmmsWorker* worker,
        OpenVmmVmmsOnStateFn onState,
        void* context);

    // Copies the last diagnostic UTF-16 error message for `worker` (or the
    // calling thread's last `createWorker` error when `worker` is NULL).
    // Passing `buffer == NULL` or `bufferChars == 0` returns the required
    // length in UTF-16 code units excluding the terminator.
    uint32_t(WINAPI* getLastErrorMessage)(
        const OpenVmmVmmsWorker* worker,
        PWSTR buffer,
        uint32_t bufferChars);

    // Joins the adapter's runtime threads once no worker or callback is
    // outstanding. Returns S_OK when the DLL may be unloaded,
    // HRESULT_FROM_WIN32(ERROR_BUSY) while work is outstanding, and
    // RPC_E_WRONG_THREAD when called from an adapter callback.
    HRESULT(WINAPI* quiesce)(void);

    // Reserved for future detach, attach, and modify operations; NULL.
    const void* reservedDetach;
    const void* reservedAttach;
    const void* reservedModify;

    // Hard-resets the VM in place.
    OpenVmmVmmsOpFn reset;

    // Saves guest memory and device state into `destinationDirectory`, then
    // tears the VM down. The snapshot replaces any existing directory only
    // once fully written.
    HRESULT(WINAPI* save)(
        OpenVmmVmmsWorker* worker,
        PCWSTR destinationDirectory,
        OpenVmmVmmsOnCompleteFn onComplete,
        void* context,
        uint64_t* operationId);

    // Synchronous IC status getters answered from the last status reported
    // by the VM (no RPC). Before the first report they read as disconnected.
    // They fail with HRESULT_FROM_WIN32(ERROR_INVALID_STATE) when the VM is
    // not running.
    HRESULT(WINAPI* getHeartbeatStatus)(
        const OpenVmmVmmsWorker* worker,
        OpenVmmVmmsHeartbeatStatus* status,
        OpenVmmVmmsHeartbeatAppState* appState);
    HRESULT(WINAPI* getKvpStatus)(
        const OpenVmmVmmsWorker* worker,
        uint8_t* connected);
    HRESULT(WINAPI* getShutdownIcStatus)(
        const OpenVmmVmmsWorker* worker,
        uint8_t* connected);

    // Asynchronous KVP calls (not ordered with state operations). `pool` is
    // an `OpenVmmVmmsKvpPool`.
    HRESULT(WINAPI* kvpEnumerate)(
        OpenVmmVmmsWorker* worker,
        uint32_t pool,
        uint32_t index,
        OpenVmmVmmsOnKvpItemFn onItem,
        void* context);
    HRESULT(WINAPI* kvpSet)(
        OpenVmmVmmsWorker* worker,
        uint32_t pool,
        PCWSTR key,
        PCWSTR value,
        OpenVmmVmmsOnResultFn onResult,
        void* context);
    HRESULT(WINAPI* kvpDelete)(
        OpenVmmVmmsWorker* worker,
        uint32_t pool,
        PCWSTR key,
        OpenVmmVmmsOnResultFn onResult,
        void* context);
    HRESULT(WINAPI* kvpGetIpInfo)(
        OpenVmmVmmsWorker* worker,
        PCWSTR macAddress,
        OpenVmmVmmsOnKvpIpInfoFn onInfo,
        void* context);
    // `info` is read before the call returns.
    HRESULT(WINAPI* kvpSetIpInfo)(
        OpenVmmVmmsWorker* worker,
        PCWSTR adapterId,
        const OpenVmmVmmsKvpIpInfo* info,
        OpenVmmVmmsOnResultFn onResult,
        void* context);
} OpenVmmVmmsApiV1;

typedef HRESULT(WINAPI* OpenVmmVmmsGetApiFn)(
    uint32_t requestedAbiVersion,
    OpenVmmVmmsApiV1* api);

HRESULT WINAPI OpenVmmVmmsGetApi(
    uint32_t requestedAbiVersion,
    OpenVmmVmmsApiV1* api);

#ifdef __cplusplus
}
#endif
