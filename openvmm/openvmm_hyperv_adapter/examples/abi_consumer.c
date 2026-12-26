// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Small C consumer smoke test for the public Hyper-V adapter ABI. It loads
// the adapter the way a host does; run it beside the DLL.

#include "openvmm_hyperv_abi.h"

#include <stdio.h>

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
    HMODULE module = NULL;
    OpenVmmHyperVGetApiFn getApi = NULL;
    OpenVmmHyperVApiV1 api = {0};
    OpenVmmHyperVHostParams host = {0};
    OpenVmmHyperVContext* context = NULL;
    OpenVmmHyperVCreateParams params = {0};
    OpenVmmHyperVWorker* worker = NULL;

    module = LoadLibraryExW(
        L"openvmm_hyperv_adapter.dll", NULL, LOAD_LIBRARY_SEARCH_APPLICATION_DIR);
    CHECK(module != NULL);
    getApi = (OpenVmmHyperVGetApiFn)GetProcAddress(
        module, OPENVMM_HYPERV_GET_API_EXPORT_NAME);
    CHECK(getApi != NULL);

    CHECK(getApi(OPENVMM_HYPERV_ABI_VERSION_1, NULL) == E_POINTER);

    api.structSize = (uint32_t)sizeof(api);
    CHECK(getApi(OPENVMM_HYPERV_ABI_VERSION_1 + 1, &api) == E_NOINTERFACE);

    api.structSize = (uint32_t)(sizeof(api) - sizeof(void*));
    CHECK(getApi(OPENVMM_HYPERV_ABI_VERSION_1, &api) == E_INVALIDARG);

    api.structSize = (uint32_t)sizeof(api);
    CHECK(getApi(OPENVMM_HYPERV_ABI_VERSION_1, &api) == S_OK);
    CHECK(api.structSize == sizeof(api));
    CHECK(api.abiVersion == OPENVMM_HYPERV_ABI_VERSION_1);
    CHECK(api.createContext != NULL);
    CHECK(api.closeContext != NULL);
    CHECK(api.createWorker != NULL);
    CHECK(api.worker.initialize != NULL);
    CHECK(api.worker.destroy != NULL);
    CHECK(api.worker.duplicateProcessHandle != NULL);
    CHECK(api.worker.duplicateJobHandle != NULL);
    CHECK(api.worker.getProcessId != NULL);
    CHECK(api.worker.start != NULL);
    CHECK(api.worker.pause != NULL);
    CHECK(api.worker.resume != NULL);
    CHECK(api.worker.shutdown != NULL);
    CHECK(api.worker.guestShutdown != NULL);
    CHECK(api.worker.powerOff != NULL);
    CHECK(api.worker.cancel != NULL);
    CHECK(api.worker.queryState != NULL);
    CHECK(api.worker.reservedDetach == NULL);
    CHECK(api.worker.reservedAttach == NULL);
    CHECK(api.worker.reservedModify == NULL);
    CHECK(api.worker.reset != NULL);
    CHECK(api.worker.save != NULL);
    CHECK(api.worker.getHeartbeatStatus != NULL);
    CHECK(api.worker.getKvpStatus != NULL);
    CHECK(api.worker.getShutdownIcStatus != NULL);
    CHECK(api.worker.kvpEnumerate != NULL);
    CHECK(api.worker.kvpSet != NULL);
    CHECK(api.worker.kvpDelete != NULL);
    CHECK(api.worker.kvpGetIpInfo != NULL);
    CHECK(api.worker.kvpSetIpInfo != NULL);

    host.structSize = (uint32_t)sizeof(host);
    host.traceProviderId = ExampleProviderId;
    host.traceProviderName = "OpenVmm.HyperVAdapter.Example";
    host.traceKeyword = 0x1;
    CHECK(api.createContext(&host, NULL) == E_POINTER);

    context = (OpenVmmHyperVContext*)(uintptr_t)1;
    CHECK(api.createContext(NULL, &context) == E_POINTER);
    CHECK(context == NULL);

    CHECK(api.createContext(&host, &context) == S_OK);
    CHECK(context != NULL);

    params.structSize = (uint32_t)sizeof(params);
    params.vmConfigJson = "{}";
    params.vmConfigJsonBytes = 1;
    params.com1PipeMode = (uint8_t)OpenVmmHyperVSerialPipeMode_Auto;
    CHECK(api.createWorker(context, &params, NULL) == E_POINTER);

    worker = (OpenVmmHyperVWorker*)(uintptr_t)1;
    CHECK(api.createWorker(NULL, &params, &worker) == E_POINTER);
    CHECK(worker == NULL);

    worker = (OpenVmmHyperVWorker*)(uintptr_t)1;
    CHECK(api.createWorker(context, &params, &worker) == E_INVALIDARG);
    CHECK(worker == NULL);

    // Unload only after every context is closed.
    CHECK(api.closeContext(context) == S_OK);
    CHECK(FreeLibrary(module));

    return 0;
}
