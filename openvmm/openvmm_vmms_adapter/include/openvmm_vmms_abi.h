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
    // Guest-halt callback only: the guest rebooted and the VM was reset in
    // place and is running again. Never returned by `queryState`.
    OpenVmmVmmsVmState_GuestReset = 4,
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

// Operational status reported by the Hyper-V Heartbeat Integration Component.
typedef enum OpenVmmVmmsHeartbeatStatus {
    OpenVmmVmmsHeartbeatStatus_Disconnected = 0,
    OpenVmmVmmsHeartbeatStatus_NoContact = 1,
    OpenVmmVmmsHeartbeatStatus_Ok = 2,
    OpenVmmVmmsHeartbeatStatus_LostCommunication = 3,
} OpenVmmVmmsHeartbeatStatus;

// Guest application health state reported by Heartbeat IC v3.1+.
typedef enum OpenVmmVmmsHeartbeatAppState {
    OpenVmmVmmsHeartbeatAppState_Unknown = 0,
    OpenVmmVmmsHeartbeatAppState_Healthy = 1,
    OpenVmmVmmsHeartbeatAppState_Critical = 2,
} OpenVmmVmmsHeartbeatAppState;

// Hyper-V KVP Exchange pool selector (matches `IC_KVP_EXCHANGE_POOL`).
typedef enum OpenVmmVmmsKvpPool {
    OpenVmmVmmsKvpPool_External = 0,
    OpenVmmVmmsKvpPool_Guest = 1,
    OpenVmmVmmsKvpPool_Auto = 2,
    OpenVmmVmmsKvpPool_AutoExternal = 3,
} OpenVmmVmmsKvpPool;

// Guest network adapter IP configuration exchanged via Hyper-V KVP IC v5.
// Fixed-size inline UTF-16 buffers match `KvpExchangeProtocol.h` wire limits
// so no cross-DLL heap allocation or free callback is needed.
typedef struct OpenVmmVmmsKvpIpInfo {
    uint32_t structSize;
    // Bitmap: 0 = None, 1 = IPv4, 2 = IPv6, 3 = IPv4v6.
    uint8_t addressFamily;
    uint8_t dhcpEnabled;
    uint16_t originCount;
    // Flattened IPv4 + IPv6 address origins: 0 = Unknown, 1 = Other, 2 = Static.
    uint16_t origins[128];
    // Semicolon-delimited NUL-terminated UTF-16 lists.
    wchar_t ipAddresses[1024];
    wchar_t subnets[1024];
    wchar_t gateways[512];
    wchar_t dnsServers[1024];
} OpenVmmVmmsKvpIpInfo;

// Optional callback invoked when the guest halts on its own (e.g., guest ACPI
// power-off or Hyper-V IC shutdown) outside of an adapter-initiated
// `powerOff`/`destroyWorker`, with `newState` = `OpenVmmVmmsVmState_Halted`.
// Also invoked with `OpenVmmVmmsVmState_GuestReset` after each guest reboot
// that OpenVMM handled by resetting the VM in place (`stopOnReset` false).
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
    // Optional callback fired when `WaitVM` observes a guest-initiated halt.
    OpenVmmVmmsOnGuestHaltFn onGuestHalt;
    void* onGuestHaltContext;
    // Optional UTF-16 NUL-terminated directory containing a saved OpenVMM
    // snapshot (`manifest.json`, `state.bin`, `memory.bin`). When non-NULL,
    // `createWorker` restores the VM paused via `RestoreVM` instead of cold
    // creating it via `CreateVM`.
    PCWSTR restoreDirectory;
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

    // Performs an in-place hard reset (`ResetVM`) of the VM.
    HRESULT(WINAPI* reset)(
        OpenVmmVmmsWorker* worker);

    // Captures guest memory and device state to `destinationDirectory`
    // (`SaveVM`) and tears down the VM so the saved snapshot is immutable.
    HRESULT(WINAPI* save)(
        OpenVmmVmmsWorker* worker,
        PCWSTR destinationDirectory);

    // Queries the live Hyper-V Heartbeat Integration Component status.
    HRESULT(WINAPI* getHeartbeatStatus)(
        OpenVmmVmmsWorker* worker,
        OpenVmmVmmsHeartbeatStatus* status,
        OpenVmmVmmsHeartbeatAppState* appState);

    // Queries whether the guest Hyper-V KVP Integration Component is connected.
    HRESULT(WINAPI* getKvpStatus)(
        OpenVmmVmmsWorker* worker,
        uint8_t* connected);

    // Enumerates a single guest KVP entry at `(pool, index)`.
    // Returns `HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS)` when `index` is past the end.
    HRESULT(WINAPI* kvpEnumerate)(
        OpenVmmVmmsWorker* worker,
        uint32_t pool,
        uint32_t index,
        PWSTR keyBuffer,
        uint32_t keyBufferChars,
        PWSTR valueBuffer,
        uint32_t valueBufferChars);

    // Sets a string key/value entry in a guest KVP pool.
    HRESULT(WINAPI* kvpSet)(
        OpenVmmVmmsWorker* worker,
        uint32_t pool,
        PCWSTR key,
        PCWSTR value);

    // Deletes a key from a guest KVP pool.
    HRESULT(WINAPI* kvpDelete)(
        OpenVmmVmmsWorker* worker,
        uint32_t pool,
        PCWSTR key);

    // Queries guest network adapter IP configuration via Hyper-V KVP IC v5.
    HRESULT(WINAPI* kvpGetIpInfo)(
        OpenVmmVmmsWorker* worker,
        PCWSTR macAddress,
        OpenVmmVmmsKvpIpInfo* outInfo);

    // Configures guest network adapter IP settings via Hyper-V KVP IC v5.
    HRESULT(WINAPI* kvpSetIpInfo)(
        OpenVmmVmmsWorker* worker,
        PCWSTR adapterId,
        const OpenVmmVmmsKvpIpInfo* info);

    // Queries whether the guest Hyper-V Shutdown Integration Component is connected.
    HRESULT(WINAPI* getShutdownIcStatus)(
        OpenVmmVmmsWorker* worker,
        uint8_t* connected);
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
