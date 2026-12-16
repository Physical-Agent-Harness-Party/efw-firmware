// SPDX-License-Identifier: BSD-2-Clause
#include <stdio.h>
#include <string.h>
#include <tee_client_api.h>
#include "pkcs11/identity.h"

/* Confirm the embedded TA itself denies all operations, as opposed to a
 * missing TA or driver. A failing command cannot supply a usable identity. */
int main(void)
{
    TEEC_Context ctx;
    TEEC_Session session;
    TEEC_UUID uuid = EFW_IDENTITY_UUID;
    uint32_t origin = 0;
    TEEC_Result rc = TEEC_InitializeContext(NULL, &ctx);
    if (rc != TEEC_SUCCESS)
        goto fail;
    rc = TEEC_OpenSession(&ctx, &session, &uuid, TEEC_LOGIN_PUBLIC, NULL, NULL, &origin);
    if (rc != TEEC_SUCCESS) {
        TEEC_FinalizeContext(&ctx);
        goto fail;
    }
    uint8_t der[EFW_CSR_MAX] = {0};
    TEEC_Operation csr = {0};
    csr.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
    csr.params[0].tmpref = (TEEC_TempMemoryReference){der, sizeof(der)};
    origin = 0;
    rc = TEEC_InvokeCommand(&session, EFW_GET_DEVICE_CSR, &csr, &origin);
    if (rc != TEEC_ERROR_ACCESS_DENIED || origin != TEEC_ORIGIN_TRUSTED_APP ||
        csr.params[0].tmpref.size != 0) {
        TEEC_CloseSession(&session);
        TEEC_FinalizeContext(&ctx);
        goto fail;
    }
    for (unsigned role = EFW_TLS; role <= EFW_CHALLENGE; ++role) {
        const unsigned commands[] = {EFW_GET_IDENTITY, EFW_SIGN_DIGEST, EFW_GET_EVIDENCE,
                                     EFW_GET_TLS_KEY, EFW_SIGN_TLS};
        for (size_t i = 0; i < sizeof(commands)/sizeof(commands[0]); ++i) {
            unsigned cmd = commands[i];
            if (role != EFW_TLS && (cmd == EFW_GET_TLS_KEY || cmd == EFW_SIGN_TLS))
                continue;
            uint8_t fp[32] = {0}, digest[32] = {0}, buf[sizeof(struct identity)] = {0};
            TEEC_Operation op = {0};
            int sign = cmd == EFW_SIGN_DIGEST || cmd == EFW_SIGN_TLS;
            op.params[0].value.a = role;
            op.paramTypes = sign ?
                TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_MEMREF_TEMP_INPUT,
                                 TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT) :
                TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_MEMREF_TEMP_OUTPUT,
                                 TEEC_NONE, TEEC_NONE);
            if (sign) {
                op.params[1].tmpref = (TEEC_TempMemoryReference){fp, sizeof(fp)};
                op.params[2].tmpref = (TEEC_TempMemoryReference){digest, sizeof(digest)};
            }
            int evidence = cmd == EFW_GET_EVIDENCE;
            if (evidence) {
                op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_MEMREF_TEMP_INPUT,
                                                 TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE);
                op.params[1].tmpref = (TEEC_TempMemoryReference){fp, sizeof(fp)};
            }
            TEEC_TempMemoryReference *dest = &op.params[sign ? 3 : evidence ? 2 : 1].tmpref;
            *dest = (TEEC_TempMemoryReference){buf, sign ? 64 : evidence ? EFW_EVIDENCE_MAX : sizeof(buf)};
            origin = 0;
            rc = TEEC_InvokeCommand(&session, cmd, &op, &origin);
            if (rc != TEEC_ERROR_ACCESS_DENIED || origin != TEEC_ORIGIN_TRUSTED_APP ||
                dest->size != 0) {
                TEEC_CloseSession(&session);
                TEEC_FinalizeContext(&ctx);
                goto fail;
            }
        }
    }
    TEEC_CloseSession(&session);
    TEEC_FinalizeContext(&ctx);
    puts("PASS identity TA denied enrollment, enrolled operations and TLS key access");
    return 0;
fail:
    fprintf(stderr, "Unexpected identity TA response rc=%08x origin=%u\n", rc, origin);
    return 1;
}
