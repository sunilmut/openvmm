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

// Optional callback invoked when the guest halts on its own (e.g., guest ACPI
// power-off or reboot) outside of an adapter-initiated `powerOff`/`destroyWorker`.
// Guaranteed never to run after `destroyWorker` returns.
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
    uint8_t reserved[3];
    // Optional Windows access token (e.g., Hyper-V's per-VM
    // `NT VIRTUAL MACHINE\<VM-GUID>` WpToken) used to launch `openvmm.exe`
    // via `CreateProcessAsUserW`. When NULL, inherits the caller's token.
    HANDLE workerProcessToken;
    // Optional callback fired when `WaitVM` observes a guest-initiated halt.
    OpenVmmVmmsOnGuestHaltFn onGuestHalt;
    void* onGuestHaltContext;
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
