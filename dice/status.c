// SPDX-License-Identifier: BSD-2-Clause
#include <stdio.h>
#include <tee_client_api.h>
#include "measure.h"

#ifdef BOUND_STATUS
#define STATUS_CMD EFW_DICE_BOUND_STATUS
#define STATUS_SIZE (EFW_RECORD + EFW_AUTH_SIZE)
#else
#define STATUS_CMD EFW_DICE_STATUS
#define STATUS_SIZE EFW_RECORD
#endif

int main(void)
{
    TEEC_Context ctx;
    TEEC_Session session;
    TEEC_UUID uuid = EFW_DICE_UUID;
    unsigned char data[STATUS_SIZE] = {0};
    uint32_t origin = 0;
    TEEC_Result rc = TEEC_InitializeContext(NULL, &ctx);
    if (rc != TEEC_SUCCESS)
        goto fail;
    rc = TEEC_OpenSession(&ctx, &session, &uuid, TEEC_LOGIN_PUBLIC, NULL, NULL, &origin);
    if (rc != TEEC_SUCCESS) {
        TEEC_FinalizeContext(&ctx);
        goto fail;
    }
    for (unsigned i = 0; i < 2; ++i) {
        TEEC_Operation op = {0};
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_OUTPUT, TEEC_MEMREF_TEMP_OUTPUT,
                                         TEEC_NONE, TEEC_NONE);
        op.params[1].tmpref = (TEEC_TempMemoryReference){data, sizeof(data) - 1 + i};
        rc = TEEC_InvokeCommand(&session, STATUS_CMD, &op, &origin);
        if (rc != (i ? TEEC_SUCCESS : TEEC_ERROR_SHORT_BUFFER) ||
            op.params[1].tmpref.size != sizeof(data) ||
            (i && (op.params[0].value.a != EFW_LOCKED || op.params[0].value.b))) {
            fprintf(stderr, "status phase=%u length=%zu\n", op.params[0].value.a,
                    op.params[1].tmpref.size);
            TEEC_CloseSession(&session);
            TEEC_FinalizeContext(&ctx);
            goto fail;
        }
    }
    TEEC_CloseSession(&session);
    TEEC_FinalizeContext(&ctx);
    for (size_t i = 0; i < sizeof(data); ++i)
        printf("%02x", data[i]);
    puts("");
    return 0;
fail:
    fprintf(stderr, "status rc=%08x origin=%u\n", rc, origin);
    return 1;
}
