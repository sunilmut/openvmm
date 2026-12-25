// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Canonical C/C++ header for the versioned C ABI exported by
// `openvmm_hyperv_adapter.dll` (`openvmm/openvmm_hyperv_adapter/src/abi.rs`).
//
// Consumers load the DLL dynamically via `LoadLibraryExW`, resolve
// `OpenVmmHyperVGetApi` with `GetProcAddress`, and call it with their ETW
// provider to get the function table.

#pragma once

#include <stdint.h>
#include <windows.h>

#define OPENVMM_HYPERV_ABI_VERSION_1 1u
#define OPENVMM_HYPERV_GET_API_EXPORT_NAME "OpenVmmHyperVGetApi"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct OpenVmmHyperVWorker OpenVmmHyperVWorker;

typedef enum OpenVmmHyperVVmState {
    OpenVmmHyperVVmState_Uninitialized = 0,
    OpenVmmHyperVVmState_Paused = 1,
    OpenVmmHyperVVmState_Running = 2,
    OpenVmmHyperVVmState_Halted = 3,
} OpenVmmHyperVVmState;

// COM1 named-pipe connection mode stored in `OpenVmmHyperVCreateParams.com1PipeMode`.
typedef enum OpenVmmHyperVSerialPipeMode {
    // Match Hyper-V semantics: connect as a named-pipe client when the pipe
    // already exists (e.g., Azure HostAgent RDNPC `SerialPort_Listen`);
    // otherwise create the pipe server atomically with an explicit SDDL.
    OpenVmmHyperVSerialPipeMode_Auto = 0,
    // Always create the named pipe as a server (`FILE_CREATE` + atomic SDDL).
    OpenVmmHyperVSerialPipeMode_ServerOnly = 1,
    // Always connect as a client to an already-created named pipe server.
    OpenVmmHyperVSerialPipeMode_ClientOnly = 2,
} OpenVmmHyperVSerialPipeMode;

// Guest power operation invoked via the Hyper-V Shutdown Integration Component
// (`OpenVmmHyperVApiV1.guestShutdown`).
typedef enum OpenVmmHyperVGuestPowerOp {
    OpenVmmHyperVGuestPowerOp_PowerOff = 1,
    OpenVmmHyperVGuestPowerOp_Reboot = 2,
    OpenVmmHyperVGuestPowerOp_Hibernate = 3,
} OpenVmmHyperVGuestPowerOp;

// Kind of an unsolicited worker event (`OpenVmmHyperVEvent.kind`).
typedef enum OpenVmmHyperVEventKind {
    // The guest halted on its own, outside a host-requested stop.
    OpenVmmHyperVEventKind_GuestHalted = 1,
    // The `openvmm.exe` worker process exited.
    OpenVmmHyperVEventKind_WorkerExited = 2,
} OpenVmmHyperVEventKind;

typedef struct OpenVmmHyperVEvent {
    uint32_t structSize;
    // `OpenVmmHyperVEventKind`.
    uint32_t kind;
    // Position in the worker's ordering of completions and events.
    uint64_t sequence;
    // Process exit code for `WorkerExited` when `hasExitCode != 0`.
    uint32_t exitCode;
    uint8_t hasExitCode;
    uint8_t reserved[3];
} OpenVmmHyperVEvent;

// Callbacks run on the worker's IOCP thread and can run concurrently for
// different workers. Implementations must be thread-safe and non-blocking,
// and must not call `quiesce` or unload the adapter. Pointer arguments are
// valid only for the duration of the call.

// Unsolicited worker events. Never runs after the worker's `destroyWorker`
// completion has been invoked.
typedef void(WINAPI* OpenVmmHyperVOnEventFn)(
    void* context,
    const OpenVmmHyperVEvent* event);

// Completion of an accepted asynchronous operation; invoked exactly once.
// `sequence` orders the completion against other completions and events of
// the same worker (0 on failure and for `destroyWorker`).
typedef void(WINAPI* OpenVmmHyperVOnCompleteFn)(
    void* context,
    uint64_t operationId,
    HRESULT result,
    uint64_t sequence);

// Completion of `queryState`; invoked exactly once. `state` is valid only
// when `result` succeeds.
typedef void(WINAPI* OpenVmmHyperVOnStateFn)(
    void* context,
    HRESULT result,
    OpenVmmHyperVVmState state);

typedef struct OpenVmmHyperVCreateParams {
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
    // `OpenVmmHyperVSerialPipeMode` (0 = Auto, 1 = ServerOnly, 2 = ClientOnly).
    uint8_t com1PipeMode;
    uint8_t reserved[3];
    // Optional Windows access token (e.g., Hyper-V's per-VM
    // `NT VIRTUAL MACHINE\<VM-GUID>` WpToken) used to launch `openvmm.exe`
    // via `CreateProcessAsUserW`. When NULL, inherits the caller's token.
    HANDLE workerProcessToken;
    // Optional callback for unsolicited worker events.
    OpenVmmHyperVOnEventFn onEvent;
    void* onEventContext;
} OpenVmmHyperVCreateParams;

// Asynchronous operation without extra arguments. On success writes the
// operation ID (usable with `cancel`) before the completion can run.
typedef HRESULT(WINAPI* OpenVmmHyperVOpFn)(
    OpenVmmHyperVWorker* worker,
    OpenVmmHyperVOnCompleteFn onComplete,
    void* context,
    uint64_t* operationId);

// Asynchronous functions share one contract: a call that fails returns an
// error and never invokes its callback; a call that succeeds invokes its
// callback exactly once, possibly before the call returns. Operations on a
// worker run in submission order; callbacks for different operations may be
// invoked in any order, so order by `sequence`.
//
// Return values and callbacks carry only an HRESULT. The adapter writes the
// reason for each failure to the host's ETW provider.
typedef struct OpenVmmHyperVApiV1 {
    // Set by the caller to the size of its table, at least
    // `sizeof(OpenVmmHyperVApiV1)`. The adapter fills the V1 table and sets
    // this field to the V1 size.
    uint32_t structSize;
    uint32_t abiVersion;

    // Spawns `openvmm.exe` and returns the worker. Does not wait for the VM;
    // call `initialize` next.
    HRESULT(WINAPI* createWorker)(
        const OpenVmmHyperVCreateParams* params,
        OpenVmmHyperVWorker** worker);

    // Connects to `openvmm.exe` and creates the VM paused.
    OpenVmmHyperVOpFn initialize;

    // Destroys the worker. The handle is invalid once the call returns. The
    // completion (operation ID 0, sequence 0) runs after every other callback
    // for this worker, and no callback for it runs afterwards.
    HRESULT(WINAPI* destroyWorker)(
        OpenVmmHyperVWorker* worker,
        OpenVmmHyperVOnCompleteFn onComplete,
        void* context);

    // Each returns a new handle that the caller owns and closes with
    // `CloseHandle`.
    HRESULT(WINAPI* duplicateProcessHandle)(
        const OpenVmmHyperVWorker* worker,
        HANDLE* processHandle);

    // The job kills `openvmm.exe` when its last handle closes.
    HRESULT(WINAPI* duplicateJobHandle)(
        const OpenVmmHyperVWorker* worker,
        HANDLE* jobHandle);

    HRESULT(WINAPI* getProcessId)(
        const OpenVmmHyperVWorker* worker,
        uint32_t* processId);

    OpenVmmHyperVOpFn start;
    OpenVmmHyperVOpFn pause;
    OpenVmmHyperVOpFn resume;

    // Requests ACPI shutdown and waits for the guest to halt, or tears the VM
    // down when `force != 0`.
    HRESULT(WINAPI* shutdown)(
        OpenVmmHyperVWorker* worker,
        uint8_t force,
        OpenVmmHyperVOnCompleteFn onComplete,
        void* context,
        uint64_t* operationId);

    // Invokes the Hyper-V Shutdown Integration Component (`MECHANISM_HYPERV_IC`)
    // for guest power-off, reboot, or hibernate without tearing down the
    // worker. `operation` is an `OpenVmmHyperVGuestPowerOp`. Completes once the
    // guest IC acknowledges the request, or with
    // `HRESULT_FROM_WIN32(ERROR_NOT_READY)` when the guest cannot accept it
    // yet, for example before its Shutdown IC connects.
    HRESULT(WINAPI* guestShutdown)(
        OpenVmmHyperVWorker* worker,
        uint32_t operation,
        uint8_t force,
        OpenVmmHyperVOnCompleteFn onComplete,
        void* context,
        uint64_t* operationId);

    // Tears down the guest VM; `openvmm.exe` stays alive until `destroyWorker`.
    OpenVmmHyperVOpFn powerOff;

    // Aborts a queued or in-flight operation; its completion reports
    // `E_ABORT`. No effect on completed operations. A command already sent to
    // `openvmm.exe` may still take effect.
    HRESULT(WINAPI* cancel)(
        OpenVmmHyperVWorker* worker,
        uint64_t operationId);

    // Queries the live VM state (diagnostic; not ordered with operations).
    HRESULT(WINAPI* queryState)(
        OpenVmmHyperVWorker* worker,
        OpenVmmHyperVOnStateFn onState,
        void* context);

    // Joins the adapter's runtime threads once no worker or callback is
    // outstanding. Returns S_OK when the DLL may be unloaded,
    // HRESULT_FROM_WIN32(ERROR_BUSY) while work is outstanding, and
    // RPC_E_WRONG_THREAD when called from an adapter callback. Several
    // threads may call it at once; each gets S_OK only after every runtime
    // thread has exited and been joined.
    HRESULT(WINAPI* quiesce)(void);

    // Reserved for future detach, attach, and modify operations; NULL.
    const void* reservedDetach;
    const void* reservedAttach;
    const void* reservedModify;
} OpenVmmHyperVApiV1;

// Host information passed to `OpenVmmHyperVGetApi`. The adapter writes its
// TraceLogging events to the host's ETW provider.
typedef struct OpenVmmHyperVHostParams {
    // Must equal `sizeof(OpenVmmHyperVHostParams)`.
    uint32_t structSize;
    // Required nonzero GUID of the host's ETW provider.
    GUID traceProviderId;
    // Must be zero.
    uint32_t reserved;
    // Required UTF-8 NUL-terminated name of the host's ETW provider, at most
    // 32,767 bytes long without the NUL.
    const char* traceProviderName;
    // Keyword set on every adapter event.
    uint64_t traceKeyword;
} OpenVmmHyperVHostParams;

// Call before any other adapter function. The first successful call sets the
// ETW provider in `hostParams` for the life of the DLL. A later call with the
// same provider succeeds; a call with a different provider fails with
// HRESULT_FROM_WIN32(ERROR_ALREADY_INITIALIZED) and does not write `api`.
typedef HRESULT(WINAPI* OpenVmmHyperVGetApiFn)(
    uint32_t requestedAbiVersion,
    const OpenVmmHyperVHostParams* hostParams,
    OpenVmmHyperVApiV1* api);

HRESULT WINAPI OpenVmmHyperVGetApi(
    uint32_t requestedAbiVersion,
    const OpenVmmHyperVHostParams* hostParams,
    OpenVmmHyperVApiV1* api);

#ifdef __cplusplus
}
#endif
