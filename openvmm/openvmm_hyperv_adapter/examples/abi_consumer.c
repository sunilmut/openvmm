// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Small C consumer smoke test for the public Hyper-V adapter ABI. Build it
// against the adapter DLL import library and run it beside the DLL.

#include "openvmm_hyperv_abi.h"

#include <stdio.h>
#include <wchar.h>

#define CHECK(condition)                  \
    do {                                  \
        if (!(condition)) {               \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            return 1;                     \
        }                                 \
    } while (0)

// {f3031e4b-2be6-493e-8175-3e2c1ec085b1}: an example ETW provider. A real host
// passes its own provider.
static const GUID ExampleProviderId = {
    0xf3031e4b, 0x2be6, 0x493e, {0x81, 0x75, 0x3e, 0x2c, 0x1e, 0xc0, 0x85, 0xb1}};

int main(void) {
    OpenVmmHyperVHostParams host = {0};
    OpenVmmHyperVApiV1 api = {0};
    OpenVmmHyperVCreateParams params = {0};
    OpenVmmHyperVWorker* worker = NULL;
    WCHAR error[128];
    uint32_t errorChars;

    host.structSize = (uint32_t)sizeof(host);
    host.traceProviderId = ExampleProviderId;
    host.traceProviderName = "OpenVmm.HyperVAdapter.Example";
    host.traceKeyword = 0x1;

    CHECK(OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION_1, &host, NULL) == E_POINTER);
    CHECK(OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION_1, NULL, &api) == E_POINTER);

    api.structSize = (uint32_t)sizeof(api);
    CHECK(OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION_1 + 1, &host, &api) == E_NOINTERFACE);

    api.structSize = (uint32_t)(sizeof(api) - sizeof(void*));
    CHECK(OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION_1, &host, &api) == E_INVALIDARG);

    api.structSize = (uint32_t)sizeof(api);
    CHECK(OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION_1, &host, &api) == S_OK);
    CHECK(api.structSize == sizeof(api));
    CHECK(api.abiVersion == OPENVMM_HYPERV_ABI_VERSION_1);
    CHECK(api.createWorker != NULL);
    CHECK(api.initialize != NULL);
    CHECK(api.destroyWorker != NULL);
    CHECK(api.duplicateProcessHandle != NULL);
    CHECK(api.duplicateJobHandle != NULL);
    CHECK(api.getProcessId != NULL);
    CHECK(api.start != NULL);
    CHECK(api.pause != NULL);
    CHECK(api.resume != NULL);
    CHECK(api.shutdown != NULL);
    CHECK(api.guestShutdown != NULL);
    CHECK(api.powerOff != NULL);
    CHECK(api.cancel != NULL);
    CHECK(api.queryState != NULL);
    CHECK(api.getLastErrorMessage != NULL);
    CHECK(api.quiesce != NULL);
    CHECK(api.reservedDetach == NULL);
    CHECK(api.reservedAttach == NULL);
    CHECK(api.reservedModify == NULL);
    CHECK(api.reset != NULL);
    CHECK(api.save != NULL);
    CHECK(api.getHeartbeatStatus != NULL);
    CHECK(api.getKvpStatus != NULL);
    CHECK(api.getShutdownIcStatus != NULL);
    CHECK(api.kvpEnumerate != NULL);
    CHECK(api.kvpSet != NULL);
    CHECK(api.kvpDelete != NULL);
    CHECK(api.kvpGetIpInfo != NULL);
    CHECK(api.kvpSetIpInfo != NULL);

    params.structSize = (uint32_t)sizeof(params);
    params.vmConfigJson = "{}";
    params.vmConfigJsonBytes = 1;
    params.com1PipeMode = (uint8_t)OpenVmmHyperVSerialPipeMode_Auto;
    CHECK(api.createWorker(&params, NULL) == E_POINTER);

    worker = (OpenVmmHyperVWorker*)(uintptr_t)1;
    CHECK(api.createWorker(&params, &worker) == E_INVALIDARG);
    CHECK(worker == NULL);

    errorChars = api.getLastErrorMessage(NULL, NULL, 0);
    CHECK(errorChars > 0 && errorChars < (uint32_t)(sizeof(error) / sizeof(error[0])));
    CHECK(api.getLastErrorMessage(
              NULL, error, (uint32_t)(sizeof(error) / sizeof(error[0]))) == errorChars);
    CHECK(wcsstr(error, L"params.vm_id") != NULL);

    return 0;
}
