// SPDX-License-Identifier: BSD-2-Clause
#include <tee_internal_api.h>
#include <pta_system.h>
#include "core.h"
#ifdef EFW_LAB_IDENTITY
#include <trace.h>
#endif

/* Called only after authorization. The system PTA binds the derivation to
 * this TA's UUID. Changing either the UUID or label changes DeviceID. */
int derive_uds(uint8_t uds[32])
{
    const TEE_UUID uuid = PTA_SYSTEM_UUID;
    uint8_t label[] = "efw/dice/uds/v1";
    TEE_TASessionHandle session = TEE_HANDLE_NULL;
    TEE_Param p[4] = {0};
    uint32_t origin = 0;

    DiceClearMemory(NULL, 32, uds);
    if (TEE_OpenTASession(&uuid, TEE_TIMEOUT_INFINITE, 0, p, &session, &origin)
        != TEE_SUCCESS)
        return 0;
    p[0].memref.buffer = label;
    p[0].memref.size = sizeof(label) - 1;
    p[1].memref.buffer = uds;
    p[1].memref.size = 32;
    TEE_Result rc = TEE_InvokeTACommand(session, TEE_TIMEOUT_INFINITE,
        PTA_SYSTEM_DERIVE_TA_UNIQUE_KEY,
        TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_MEMREF_OUTPUT,
                        TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE), p, &origin);
    TEE_CloseTASession(session);
#ifdef EFW_LAB_IDENTITY
    if (rc != TEE_SUCCESS)
        EMSG("EFW system PTA derivation failed 0x%08x", rc);
#endif
    if (rc != TEE_SUCCESS || p[1].memref.size != 32 || !memcmp(uds, (uint8_t[32]){0}, 32)) {
        DiceClearMemory(NULL, 32, uds);
        return 0;
    }
    return 1;
}
