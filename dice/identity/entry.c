// SPDX-License-Identifier: BSD-2-Clause
#include <tee_internal_api.h>
#include "core.h"

int identity_random(void *ctx, unsigned char *buf, size_t len)
{
    (void)ctx;
    TEE_GenerateRandom(buf, len);
    return 0;
}

TEE_Result TA_CreateEntryPoint(void) { return TEE_SUCCESS; }
void TA_DestroyEntryPoint(void) {}

struct enrollment {
    size_t size;
    uint8_t der[];
};

void TA_CloseSessionEntryPoint(void *session)
{
    if (session)
        TEE_Free(session);
}

TEE_Result TA_OpenSessionEntryPoint(uint32_t types, TEE_Param p[4], void **session)
{
    *session = NULL;
    if (!types)
        return TEE_SUCCESS;
    if (types != TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_NONE,
                                 TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE) ||
        !p[0].memref.buffer || !p[0].memref.size || p[0].memref.size > EFW_DEVICE_MAX)
        return TEE_ERROR_BAD_PARAMETERS;
    size_t size = p[0].memref.size;
    struct enrollment *cert = TEE_Malloc(sizeof(*cert) + size, 0);
    if (!cert)
        return TEE_ERROR_OUT_OF_MEMORY;
    cert->size = size;
    memcpy(cert->der, p[0].memref.buffer, size);
    *session = cert;
    return TEE_SUCCESS;
}

/* Enrollment has no input parameters. Only the TA chooses the subject,
 * public key and bytes signed by DeviceID. */
static TEE_Result enrollment_request(uint32_t cmd, uint32_t types, TEE_Param p[4])
{
    if (types != TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT, TEE_PARAM_TYPE_NONE,
                                 TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE))
        return TEE_ERROR_BAD_PARAMETERS;
    struct inputs in = {0};
    uint8_t der[EFW_CSR_MAX];
    size_t capacity = p[0].memref.size, size = 0;
    TEE_Result rc = TEE_ERROR_ACCESS_DENIED;
    p[0].memref.size = 0;
    const uint8_t *data = der;
    if (!read_locked_boot(&in)) {
        rc = TEE_ERROR_BAD_STATE;
        goto done;
    }
    if (cmd == EFW_GET_ENROLLMENT_ROOT) {
        /* Public configuration only. Never consult caller storage or a UDS. */
        data = enrollment_root(&size);
        if (!data || !size || size > EFW_ROOT_MAX) {
            rc = TEE_ERROR_ITEM_NOT_FOUND;
            goto done;
        }
    } else if (!authorize_enrollment(&in) || !derive_uds(in.uds) ||
               !device_request(in.uds, der, &size) || !size || size > sizeof(der)) {
        goto done;
    }
    p[0].memref.size = size;
    if (capacity < size || !p[0].memref.buffer) {
        rc = TEE_ERROR_SHORT_BUFFER;
        goto done;
    }
    memcpy(p[0].memref.buffer, data, size);
    rc = TEE_SUCCESS;
done:
    DiceClearMemory(NULL, sizeof(in), &in);
    DiceClearMemory(NULL, sizeof(der), der);
    return rc;
}

TEE_Result TA_InvokeCommandEntryPoint(void *session, uint32_t cmd, uint32_t types,
                                      TEE_Param p[4])
{
    const struct enrollment *cert = session;
    if (cmd == EFW_GET_DEVICE_CSR || cmd == EFW_GET_ENROLLMENT_ROOT)
        return enrollment_request(cmd, types, p);
    int key_only = cmd == EFW_GET_TLS_KEY || cmd == EFW_SIGN_TLS;
    if (!key_only && cmd != EFW_GET_IDENTITY && cmd != EFW_SIGN_DIGEST && cmd != EFW_GET_EVIDENCE)
        return TEE_ERROR_NOT_SUPPORTED;
    int sign = cmd == EFW_SIGN_DIGEST || cmd == EFW_SIGN_TLS;
    int evidence = cmd == EFW_GET_EVIDENCE;
    uint32_t required = evidence ?
        TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT, TEE_PARAM_TYPE_MEMREF_INPUT,
                        TEE_PARAM_TYPE_MEMREF_OUTPUT, TEE_PARAM_TYPE_NONE) : sign ?
        TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT, TEE_PARAM_TYPE_MEMREF_INPUT,
                        TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_MEMREF_OUTPUT) :
        TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT, TEE_PARAM_TYPE_MEMREF_OUTPUT,
                        TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE);
    if (types != required || p[0].value.b || (key_only && (cert || p[0].value.a != EFW_TLS)) ||
        (p[0].value.a != EFW_TLS && p[0].value.a != EFW_CHALLENGE))
        return TEE_ERROR_BAD_PARAMETERS;
    TEE_Param *dest = &p[sign ? 3 : evidence ? 2 : 1];
    size_t capacity = dest->memref.size;
    dest->memref.size = 0;
    uint8_t fp[32], digest[32];
    if (sign || evidence) {
        if (p[1].memref.size != sizeof(fp) || !p[1].memref.buffer)
            return TEE_ERROR_BAD_PARAMETERS;
        memcpy(fp, p[1].memref.buffer, sizeof(fp));
    }
    if (sign) {
        if (p[2].memref.size != sizeof(digest) || !p[2].memref.buffer)
            return TEE_ERROR_BAD_PARAMETERS;
        memcpy(digest, p[2].memref.buffer, sizeof(digest));
    }
    TEE_Result rc = TEE_ERROR_ACCESS_DENIED;
    struct inputs in = {0};
    struct result *out = NULL;
    if (!read_locked_boot(&in)) {
        rc = TEE_ERROR_BAD_STATE;
        goto done;
    }
    if (key_only) {
        if (!authorize_tls_key(&in))
            goto done;
    } else {
        if (!authorize_identity(&in) || !cert)
            goto done;
        in.device = cert->der;
        in.device_len = cert->size;
    }
    if (!derive_uds(in.uds))
        goto done;
    out = TEE_Malloc(sizeof(*out), 0);
    if (!out) {
        rc = TEE_ERROR_OUT_OF_MEMORY;
        goto done;
    }
    if (key_only) {
        if (!tls_key_run(&in, out, sign ? fp : NULL, sign ? digest : NULL))
            goto done;
    } else if (!identity_run(&in, p[0].value.a, out, sign ? fp : NULL, sign ? digest : NULL)) {
        goto done;
    }
    size_t n = sign ? sizeof(out->signature) : out->size;
    const void *data = sign ? (void *)out->signature : (void *)&out->id;
    if (evidence) {
        if (memcmp(fp, out->id.fingerprint, sizeof(fp)) || !out->evidence_len ||
            out->evidence_len > sizeof(out->evidence))
            goto done;
        data = out->evidence;
        n = out->evidence_len;
    }
    if (capacity < n || !dest->memref.buffer) {
        dest->memref.size = n;
        rc = TEE_ERROR_SHORT_BUFFER;
        goto done;
    }
    memcpy(dest->memref.buffer, data, n);
    dest->memref.size = n;
    rc = TEE_SUCCESS;
done:
    DiceClearMemory(NULL, sizeof(in), &in);
    if (out) {
        DiceClearMemory(NULL, sizeof(*out), out);
        TEE_Free(out);
    }
    return rc;
}
