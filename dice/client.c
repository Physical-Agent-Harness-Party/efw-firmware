#include <stdio.h>
#include <string.h>
#include <tee_client_api.h>
#include "ta/protocol.h"

int main(int argc, char **argv)
{
    TEEC_Context ctx;
    TEEC_Session session;
    TEEC_UUID uuid = PROBE_UUID;
    TEEC_Operation op = {0};
    unsigned char nonce[CHALLENGE_SIZE], reply[REPLY_SIZE] = {0};
    const char *digits = "0123456789abcdef";
    if (argc != 3 || (strcmp(argv[1], "A") && strcmp(argv[1], "B")) ||
        strlen(argv[2]) != 2*sizeof(nonce) || strspn(argv[2], digits) != 2*sizeof(nonce))
        return 2;
    for (size_t i = 0; i < sizeof(nonce); i++)
        sscanf(argv[2]+2*i, "%2hhx", &nonce[i]);
    TEEC_Result rc = TEEC_InitializeContext(NULL, &ctx);
    if (rc != TEEC_SUCCESS)
        goto fail;
    rc = TEEC_OpenSession(&ctx, &session, &uuid, TEEC_LOGIN_PUBLIC, NULL, NULL, NULL);
    if (rc == TEEC_SUCCESS) {
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_MEMREF_TEMP_INPUT,
                                         TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE);
        op.params[0].value.a = argv[1][0] - 'A';
        op.params[1].tmpref = (TEEC_TempMemoryReference){nonce, sizeof(nonce)};
        op.params[2].tmpref = (TEEC_TempMemoryReference){reply, sizeof(reply)};
        rc = TEEC_InvokeCommand(&session, PROVE, &op, NULL);
        TEEC_CloseSession(&session);
    }
    TEEC_FinalizeContext(&ctx);
    if (rc == TEEC_SUCCESS && op.params[2].tmpref.size == sizeof(reply)) {
        for (size_t i = 0; i < sizeof(reply); i++)
            printf("%02x", reply[i]);
        puts("");
        return 0;
    }
fail:
    fprintf(stderr, "Probe failed (TEE result %08x)\n", rc);
    return 1;
}
