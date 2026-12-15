/* Host-only measurement PTA double. */
#include <assert.h>
#include <tee_internal_api.h>
#include "core.h"

extern TEE_Result fixture_status(TEE_Param *params);
static _Thread_local int opened;

TEE_Result TEE_OpenTASession(const TEE_UUID *uuid, uint32_t timeout, uint32_t types,
                             TEE_Param *p, TEE_TASessionHandle *handle, uint32_t *origin)
{
    const TEE_UUID expected = EFW_DICE_UUID;
    assert(!memcmp(uuid, &expected, sizeof(expected)) && !types && !opened);
    if (getenv("EFW_TEST_OPEN_FAIL"))
        return TEE_ERROR_ACCESS_DENIED;
    *handle = &opened;
    opened = 1;
    return TEE_SUCCESS;
}

TEE_Result TEE_InvokeTACommand(TEE_TASessionHandle handle, uint32_t timeout, uint32_t cmd,
                               uint32_t types, TEE_Param *p, uint32_t *origin)
{
    assert(opened && handle == &opened && cmd == EFW_DICE_BOUND_STATUS && types == 0x62);
    assert(p[1].memref.buffer && p[1].memref.size == EFW_RECORD + EFW_AUTH_SIZE);
    p[0].value.a = EFW_LOCKED;
    return fixture_status(p);
}

void TEE_CloseTASession(TEE_TASessionHandle handle)
{
    assert(opened && handle == &opened);
    opened = 0;
}
