// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Small C consumer smoke test for the public Hyper-V adapter ABI. Flowey builds
// this against the adapter DLL import library and runs it beside the DLL.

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

int main(void) {
    OpenVmmHyperVApiV1 api = {0};
    OpenVmmHyperVCreateParams params = {0};
    OpenVmmHyperVWorker* worker = NULL;
    WCHAR error[128];
    uint32_t errorChars;

    CHECK(OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION_1, NULL) == E_POINTER);

    api.structSize = (uint32_t)sizeof(api);
    CHECK(OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION_1 + 1, &api) == E_NOINTERFACE);

    api.structSize = (uint32_t)(sizeof(api) - sizeof(void*));
    CHECK(OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION_1, &api) == E_INVALIDARG);

    api.structSize = (uint32_t)sizeof(api);
    CHECK(OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION_1, &api) == S_OK);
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
