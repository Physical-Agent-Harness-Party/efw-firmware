// SPDX-License-Identifier: BSD-2-Clause
#include <tee_internal_api.h>
#include "core.h"

/* Only the measurement PTA supplies these public inputs. A locked record
 * alone cannot authorize a secret operation or authenticate the SMC sender. */
int read_locked_boot(struct inputs *in)
{
    const TEE_UUID uuid = EFW_DICE_UUID;
    TEE_TASessionHandle session = TEE_HANDLE_NULL;
    TEE_Param params[4] = {0};
    uint32_t origin = 0;
    uint8_t reply[EFW_RECORD + EFW_AUTH_SIZE] = {0};
    TEE_Result rc = TEE_OpenTASession(&uuid, TEE_TIMEOUT_INFINITE, 0,
                                      params, &session, &origin);
    if (rc != TEE_SUCCESS)
        return 0;
    params[1].memref.buffer = reply;
    params[1].memref.size = sizeof(reply);
    rc = TEE_InvokeTACommand(session, TEE_TIMEOUT_INFINITE, EFW_DICE_BOUND_STATUS,
        TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_OUTPUT, TEE_PARAM_TYPE_MEMREF_OUTPUT,
                        TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE), params, &origin);
    TEE_CloseTASession(session);
    if (rc != TEE_SUCCESS || params[0].value.a != EFW_LOCKED || params[0].value.b ||
        params[1].memref.size != sizeof(reply) ||
        !valid_boot_record(reply, reply + EFW_RECORD))
        return 0;
    memcpy(in->record, reply, sizeof(in->record));
    memcpy(in->authority, reply + EFW_RECORD, sizeof(in->authority));
    return 1;
}
