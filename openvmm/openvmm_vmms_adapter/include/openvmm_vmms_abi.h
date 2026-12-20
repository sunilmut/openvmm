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

// UEFI Secure Boot initial variable template stored in
// `OpenVmmVmmsCreateParams.secureBootTemplate`.
typedef enum OpenVmmVmmsSecureBootTemplate {
    OpenVmmVmmsSecureBootTemplate_None = 0,
    OpenVmmVmmsSecureBootTemplate_MicrosoftWindows = 1,
    OpenVmmVmmsSecureBootTemplate_MicrosoftUefiCertificateAuthority = 2,
} OpenVmmVmmsSecureBootTemplate;

// Guest power operation invoked via the Hyper-V Shutdown Integration Component
// (`OpenVmmVmmsApiV1.guestShutdown`).
typedef enum OpenVmmVmmsGuestPowerOp {
    OpenVmmVmmsGuestPowerOp_PowerOff = 1,
    OpenVmmVmmsGuestPowerOp_Reboot = 2,
    OpenVmmVmmsGuestPowerOp_Hibernate = 3,
} OpenVmmVmmsGuestPowerOp;

// Synthetic VMBus NIC attached to a Hyper-V VMSwitch DirectIO port.
typedef struct OpenVmmVmmsNicConfig {
    uint32_t structSize;
    PCWSTR nicId;      // ChannelInstanceGuid (GUID string)
    PCWSTR macAddress; // MAC address ("12-34-56-78-9A-BC")
    PCWSTR switchId;   // VMSwitch GUID string
    PCWSTR portId;     // VMSwitch DIO port GUID string (created and held by adapter for VM lifetime)
} OpenVmmVmmsNicConfig;

// Optional callback invoked when the guest halts on its own (e.g., guest ACPI
// power-off or Hyper-V IC shutdown) outside of an adapter-initiated
// `powerOff`/`destroyWorker`.
//
// Runs on the adapter's internal async runtime thread: implementations must be
// thread-safe, non-blocking, and must not synchronously call back into adapter
// entry points (including `destroyWorker`). Guaranteed never to run after
// `destroyWorker` returns.
typedef void(WINAPI* OpenVmmVmmsOnGuestHaltFn)(
    void* context,
    OpenVmmVmmsVmState newState);

typedef struct OpenVmmVmmsCreateParams {
    uint32_t structSize;
    PCWSTR vmId;
    PCWSTR openVmmPath;
    PCWSTR firmwarePath;
    PCWSTR diskPath;
    PCWSTR com1PipePath;
    PCWSTR logDirectory;
    uint64_t memoryMb;
    uint32_t processorCount;
    uint8_t secureBootEnabled;
    // `OpenVmmVmmsSerialPipeMode` (0 = Auto, 1 = ServerOnly, 2 = ClientOnly).
    uint8_t com1PipeMode;
    // `OpenVmmVmmsSecureBootTemplate` (0 = None, 1 = MicrosoftWindows, 2 = MicrosoftUefiCA).
    uint8_t secureBootTemplate;
    uint8_t reserved[1];
    // Optional Windows access token (e.g., Hyper-V's per-VM
    // `NT VIRTUAL MACHINE\<VM-GUID>` WpToken) used to launch `openvmm.exe`
    // via `CreateProcessAsUserW`. When NULL, inherits the caller's token.
    HANDLE workerProcessToken;
    // Optional callback fired when `WaitVM` observes a guest-initiated halt.
    OpenVmmVmmsOnGuestHaltFn onGuestHalt;
    void* onGuestHaltContext;
    // Optional array of synthetic VMBus NICs attached to Hyper-V VMSwitch ports.
    const OpenVmmVmmsNicConfig* nics;
    uint32_t nicCount;
    uint32_t nicReserved;
} OpenVmmVmmsCreateParams;

typedef struct OpenVmmVmmsApiV1 {
    uint32_t structSize;
    uint32_t abiVersion;

    HRESULT(WINAPI* createWorker)(
        const OpenVmmVmmsCreateParams* params,
        OpenVmmVmmsWorker** worker);

    void(WINAPI* destroyWorker)(
        OpenVmmVmmsWorker* worker);

    HRESULT(WINAPI* duplicateProcessHandle)(
        const OpenVmmVmmsWorker* worker,
        HANDLE* processHandle);

    HRESULT(WINAPI* getProcessId)(
        const OpenVmmVmmsWorker* worker,
        uint32_t* processId);

    HRESULT(WINAPI* start)(
        OpenVmmVmmsWorker* worker);

    HRESULT(WINAPI* pause)(
        OpenVmmVmmsWorker* worker);

    HRESULT(WINAPI* resume)(
        OpenVmmVmmsWorker* worker);

    HRESULT(WINAPI* shutdown)(
        OpenVmmVmmsWorker* worker,
        uint8_t force);

    HRESULT(WINAPI* powerOff)(
        OpenVmmVmmsWorker* worker);

    HRESULT(WINAPI* queryState)(
        OpenVmmVmmsWorker* worker,
        OpenVmmVmmsVmState* state);

    // Copies the last diagnostic UTF-16 error message for `worker` (or the
    // calling thread's last `createWorker` error when `worker` is NULL).
    // Passing `buffer == NULL` or `bufferChars == 0` returns the required
    // length in UTF-16 code units excluding the NUL terminator.
    uint32_t(WINAPI* getLastErrorMessage)(
        const OpenVmmVmmsWorker* worker,
        PWSTR buffer,
        uint32_t bufferChars);

    // Invokes the Hyper-V Shutdown Integration Component (`MECHANISM_HYPERV_IC`)
    // for cooperative guest power-off, reboot, or hibernate without tearing down
    // the worker. Returns once the guest IC acknowledges the request.
    HRESULT(WINAPI* guestShutdown)(
        OpenVmmVmmsWorker* worker,
        OpenVmmVmmsGuestPowerOp operation,
        uint8_t force);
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
