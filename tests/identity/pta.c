/* Host-only measurement and system PTA doubles. */
#include <assert.h>
#include <stdio.h>
#include <pta_system.h>
#include <tee_internal_api.h>
#include "core.h"

extern TEE_Result fixture_status(TEE_Param *params);
static _Thread_local int opened;

TEE_Result TEE_OpenTASession(const TEE_UUID *uuid, uint32_t timeout, uint32_t types,
                             TEE_Param *p, TEE_TASessionHandle *handle, uint32_t *origin)
{
    const TEE_UUID expected = EFW_DICE_UUID;
    const TEE_UUID system = PTA_SYSTEM_UUID;
    assert(!types && !opened);
    if (!memcmp(uuid, &system, sizeof(system))) {
        const char *fault = getenv("EFW_TEST_UDS");
        assert(!fault || strcmp(fault, "forbidden"));
        if (fault && !strcmp(fault, "open"))
            return TEE_ERROR_ACCESS_DENIED;
        *handle = &opened;
        opened = 2;
        return TEE_SUCCESS;
    }
    assert(!memcmp(uuid, &expected, sizeof(expected)));
    if (getenv("EFW_TEST_OPEN_FAIL"))
        return TEE_ERROR_ACCESS_DENIED;
    *handle = &opened;
    opened = 1;
    return TEE_SUCCESS;
}

TEE_Result TEE_InvokeTACommand(TEE_TASessionHandle handle, uint32_t timeout, uint32_t cmd,
                               uint32_t types, TEE_Param *p, uint32_t *origin)
{
    if (opened == 2) {
        const char label[] = "efw/dice/uds/v1";
        assert(handle == &opened && cmd == PTA_SYSTEM_DERIVE_TA_UNIQUE_KEY && types == 0x65);
        assert(p[0].memref.size == sizeof(label) - 1 &&
               !memcmp(p[0].memref.buffer, label, sizeof(label) - 1));
        assert(p[1].memref.size == 32 && p[1].memref.buffer);
        const char *fault = getenv("EFW_TEST_UDS");
        if (fault) {
            memset(p[1].memref.buffer, 0xa5, 32);
            if (!strcmp(fault, "invoke"))
                return TEE_ERROR_ACCESS_DENIED;
            assert(!strcmp(fault, "short") || !strcmp(fault, "long"));
            p[1].memref.size = !strcmp(fault, "short") ? 31 : 33;
            return TEE_SUCCESS;
        }
        FILE *file = fopen("uds", "rb");
        if (!file)
            return TEE_ERROR_ITEM_NOT_FOUND;
        p[1].memref.size = fread(p[1].memref.buffer, 1, 32, file);
        int ok = fgetc(file) == EOF && !ferror(file);
        fclose(file);
        return ok ? TEE_SUCCESS : TEE_ERROR_BAD_PARAMETERS;
    }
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
