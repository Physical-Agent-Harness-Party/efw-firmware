// SPDX-License-Identifier: BSD-2-Clause
#include <tee_client_api.h>
#include "device.h"

static int invoke(unsigned command, unsigned role, TEEC_Operation *op)
{
    TEEC_Context ctx;
    TEEC_Session session;
    TEEC_UUID uuid = EFW_IDENTITY_UUID;
    uint32_t origin = 0;
    TEEC_Operation open_op = {0};
    uint8_t der[EFW_DEVICE_MAX];
    size_t size = 0;
    if (command == EFW_GET_IDENTITY || command == EFW_SIGN_DIGEST || command == EFW_GET_EVIDENCE) {
        if (!read_device_cert("/userdata/efw/device.der", der, &size))
            return 0;
        if (size) {
            open_op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_NONE,
                                                  TEEC_NONE, TEEC_NONE);
            open_op.params[0].tmpref = (TEEC_TempMemoryReference){der, size};
        }
    }
    if (command != EFW_GET_DEVICE_CSR && command != EFW_GET_ENROLLMENT_ROOT) {
        if (role != EFW_TLS && role != EFW_CHALLENGE)
            return 0;
        op->params[0].value.a = role;
    }
    if (TEEC_InitializeContext(NULL, &ctx) != TEEC_SUCCESS)
        return 0;
    TEEC_Result rc = TEEC_OpenSession(&ctx, &session, &uuid, TEEC_LOGIN_PUBLIC,
                                      NULL, size ? &open_op : NULL, &origin);
    if (rc == TEEC_SUCCESS) {
        rc = TEEC_InvokeCommand(&session, command, op, &origin);
        TEEC_CloseSession(&session);
    }
    TEEC_FinalizeContext(&ctx);
    return rc == TEEC_SUCCESS;
}

static int get_public(unsigned command, unsigned role, struct identity *out, size_t *size)
{
    TEEC_Operation op = {0};
    size_t capacity = command == EFW_GET_TLS_KEY ? offsetof(struct identity, chain) : sizeof(*out);
    *size = 0;
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_MEMREF_TEMP_OUTPUT,
                                     TEEC_NONE, TEEC_NONE);
    op.params[1].tmpref = (TEEC_TempMemoryReference){out, capacity};
    if (!invoke(command, role, &op) || op.params[1].tmpref.size > capacity ||
        op.params[1].tmpref.size < offsetof(struct identity, chain))
        return 0;
    *size = op.params[1].tmpref.size;
    return 1;
}

int get_identity(unsigned role, struct identity *out, size_t *size)
{
    return get_public(EFW_GET_IDENTITY, role, out, size);
}

int get_tls_key(struct identity *out, size_t *size)
{
    return get_public(EFW_GET_TLS_KEY, EFW_TLS, out, size);
}

static int sign(unsigned command, unsigned role, const uint8_t fingerprint[32],
                const uint8_t digest[32], uint8_t raw[64])
{
    TEEC_Operation op = {0};
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_MEMREF_TEMP_INPUT,
                                     TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT);
    op.params[1].tmpref = (TEEC_TempMemoryReference){(void *)fingerprint, 32};
    op.params[2].tmpref = (TEEC_TempMemoryReference){(void *)digest, 32};
    op.params[3].tmpref = (TEEC_TempMemoryReference){raw, 64};
    return invoke(command, role, &op) && op.params[3].tmpref.size == 64;
}

int sign_digest(unsigned role, const uint8_t fingerprint[32],
                const uint8_t digest[32], uint8_t raw[64])
{
    return sign(EFW_SIGN_DIGEST, role, fingerprint, digest, raw);
}

int sign_tls(const uint8_t fingerprint[32], const uint8_t digest[32], uint8_t raw[64])
{
    return sign(EFW_SIGN_TLS, EFW_TLS, fingerprint, digest, raw);
}

int get_evidence(unsigned role, const uint8_t fingerprint[32],
                 uint8_t der[EFW_EVIDENCE_MAX], size_t *size)
{
    TEEC_Operation op = {0};
    *size = 0;
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_MEMREF_TEMP_INPUT,
                                     TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE);
    op.params[1].tmpref = (TEEC_TempMemoryReference){(void *)fingerprint, 32};
    op.params[2].tmpref = (TEEC_TempMemoryReference){der, EFW_EVIDENCE_MAX};
    if (!invoke(EFW_GET_EVIDENCE, role, &op) || !op.params[2].tmpref.size ||
        op.params[2].tmpref.size > EFW_EVIDENCE_MAX)
        return 0;
    *size = op.params[2].tmpref.size;
    return 1;
}

static int read_public(unsigned cmd, uint8_t *der, size_t capacity, size_t *size)
{
    TEEC_Operation op = {0};
    *size = 0;
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
    op.params[0].tmpref = (TEEC_TempMemoryReference){der, capacity};
    if (!invoke(cmd, 0, &op) || !op.params[0].tmpref.size ||
        op.params[0].tmpref.size > capacity)
        return 0;
    *size = op.params[0].tmpref.size;
    return 1;
}

int get_device_csr(uint8_t der[EFW_CSR_MAX], size_t *size)
{
    return read_public(EFW_GET_DEVICE_CSR, der, EFW_CSR_MAX, size);
}

int get_enrollment_root(uint8_t der[EFW_ROOT_MAX], size_t *size)
{
    return read_public(EFW_GET_ENROLLMENT_ROOT, der, EFW_ROOT_MAX, size);
}
