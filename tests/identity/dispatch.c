/* Exercise the real command dispatcher with only the offline enrollment. */
#define _GNU_SOURCE
#include <assert.h>
#include "device.h"
#define identity_random unused_tee_random
#include "entry.c"
#undef identity_random

static TEE_Result invoke_with_cert(uint32_t cmd, uint32_t types, TEE_Param p[4])
{
    uint8_t buf[EFW_DEVICE_MAX];
    size_t size = 0;
    if (!read_device_cert("device.der", buf, &size))
        return TEE_ERROR_ACCESS_DENIED;
    TEE_Param open[4] = {0};
    open[0].memref.buffer = buf;
    open[0].memref.size = size;
    void *session = NULL;
    TEE_Result rc = TA_OpenSessionEntryPoint(size ? 5 : 0, open, &session);
    assert(rc == TEE_SUCCESS);
    memset(buf, 0, sizeof(buf)); /* Shared input can change after OpenSession. */
    rc = TA_InvokeCommandEntryPoint(session, cmd, types, p);
    TA_CloseSessionEntryPoint(session);
    return rc;
}

/* Key-only operations never attach a DeviceID to the session. */
int get_tls_key(struct identity *out, size_t *size)
{
    TEE_Param p[4] = {0};
    p[0].value.a = EFW_TLS;
    p[1].memref.buffer = out;
    p[1].memref.size = sizeof(*out);
    TEE_Result rc = TA_InvokeCommandEntryPoint(NULL, EFW_GET_TLS_KEY, 0x61, p);
    *size = p[1].memref.size;
    return rc == TEE_SUCCESS && *size == offsetof(struct identity, chain);
}

int sign_tls(const uint8_t fingerprint[32], const uint8_t digest[32], uint8_t raw[64])
{
    TEE_Param p[4] = {0};
    uint8_t wrong[32];
    memcpy(wrong, fingerprint, 32);
    wrong[0] ^= 1;
    p[0].value.a = EFW_TLS;
    p[1].memref.buffer = wrong;
    p[2].memref.buffer = (void *)digest;
    p[1].memref.size = p[2].memref.size = 32;
    p[3].memref.buffer = raw;
    p[3].memref.size = 64;
    assert(TA_InvokeCommandEntryPoint(NULL, EFW_SIGN_TLS, 0x6551, p) == TEE_ERROR_ACCESS_DENIED);
    assert(!p[3].memref.size);
    p[1].memref.buffer = (void *)fingerprint;
    p[3].memref.size = 64;
    return TA_InvokeCommandEntryPoint(NULL, EFW_SIGN_TLS, 0x6551, p) == TEE_SUCCESS &&
           p[3].memref.size == 64;
}

int get_identity(unsigned role, struct identity *out, size_t *size)
{
    TEE_Param p[4] = {0};
    p[0].value.a = role;
    p[1].memref.buffer = out;
    p[1].memref.size = sizeof(*out);
    TEE_Result rc = invoke_with_cert(EFW_GET_IDENTITY, 0x61, p);
    *size = p[1].memref.size;
    return rc == TEE_SUCCESS && *size <= sizeof(*out);
}

int sign_digest(unsigned role, const uint8_t fingerprint[32],
                const uint8_t digest[32], uint8_t raw[64])
{
    TEE_Param p[4] = {0};
    p[0].value.a = role;
    p[1].memref.buffer = (void *)fingerprint;
    p[2].memref.buffer = (void *)digest;
    p[1].memref.size = p[2].memref.size = 32;
    p[3].memref.buffer = raw;
    p[3].memref.size = 64;
    return invoke_with_cert(EFW_SIGN_DIGEST, 0x6551, p) == TEE_SUCCESS &&
           p[3].memref.size == 64;
}

int get_evidence(unsigned role, const uint8_t fingerprint[32],
                 uint8_t der[EFW_EVIDENCE_MAX], size_t *size)
{
    TEE_Param p[4] = {0};
    uint8_t fp[32];
    uint32_t types = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT, TEE_PARAM_TYPE_MEMREF_INPUT,
                                    TEE_PARAM_TYPE_MEMREF_OUTPUT, TEE_PARAM_TYPE_NONE);
    p[0].value.a = role;
    p[1].memref.buffer = fp;
    p[2].memref.buffer = der;
    memset(der, 0xa5, EFW_EVIDENCE_MAX);
    memcpy(fp, fingerprint, sizeof(fp));
    p[1].memref.size = 31;
    p[2].memref.size = EFW_EVIDENCE_MAX;
    assert(invoke_with_cert(EFW_GET_EVIDENCE, types, p) == TEE_ERROR_BAD_PARAMETERS);
    assert(!p[2].memref.size);
    p[1].memref.size = sizeof(fp);
    fp[0] ^= 1;
    p[2].memref.size = EFW_EVIDENCE_MAX;
    assert(invoke_with_cert(EFW_GET_EVIDENCE, types, p) == TEE_ERROR_ACCESS_DENIED);
    assert(!p[2].memref.size);
    fp[0] ^= 1;
    p[0].value.a = role == EFW_TLS ? EFW_CHALLENGE : EFW_TLS;
    p[2].memref.size = EFW_EVIDENCE_MAX;
    assert(invoke_with_cert(EFW_GET_EVIDENCE, types, p) == TEE_ERROR_ACCESS_DENIED);
    assert(!p[2].memref.size);
    p[0].value.a = role;
    p[2].memref.size = 1;
    assert(invoke_with_cert(EFW_GET_EVIDENCE, types, p) == TEE_ERROR_SHORT_BUFFER);
    size_t required = p[2].memref.size;
    assert(required > 1 && required <= EFW_EVIDENCE_MAX);
    for (size_t i = 0; i < EFW_EVIDENCE_MAX; i++)
        assert(der[i] == 0xa5);
    assert(invoke_with_cert(EFW_GET_EVIDENCE, types, p) == TEE_SUCCESS);
    assert(p[2].memref.size == required);
    *size = required;
    return 1;
}

int get_device_csr(uint8_t der[EFW_CSR_MAX], size_t *size)
{
    TEE_Param p[4] = {0};
    memset(der, 0xa5, EFW_CSR_MAX);
    p[0].memref.buffer = der;
    p[0].memref.size = EFW_CSR_MAX;
    p[1].value.a = EFW_TLS;
    assert(TA_InvokeCommandEntryPoint(NULL, EFW_GET_DEVICE_CSR, 0x16, p) == TEE_ERROR_BAD_PARAMETERS);
    p[0].memref.size = 1;
    TEE_Result rc = TA_InvokeCommandEntryPoint(NULL, EFW_GET_DEVICE_CSR, 6, p);
    for (size_t i = 0; i < EFW_CSR_MAX; ++i)
        assert(der[i] == 0xa5);
    if (rc == TEE_ERROR_ACCESS_DENIED || rc == TEE_ERROR_BAD_STATE) {
        assert(!p[0].memref.size);
        *size = 0;
        return 0;
    }
    assert(rc == TEE_ERROR_SHORT_BUFFER && p[0].memref.size > 1 && p[0].memref.size <= EFW_CSR_MAX);
    p[0].memref.size = EFW_CSR_MAX;
    assert(TA_InvokeCommandEntryPoint(NULL, EFW_GET_DEVICE_CSR, 6, p) == TEE_SUCCESS);
    *size = p[0].memref.size;
    return 1;
}

int get_enrollment_root(uint8_t der[EFW_ROOT_MAX], size_t *size)
{
    TEE_Param p[4] = {0};
    *size = 0;
    memset(der, 0xa5, EFW_ROOT_MAX);
    p[0].memref.buffer = der;
    p[0].memref.size = 1;
    assert(TA_InvokeCommandEntryPoint(NULL, EFW_GET_ENROLLMENT_ROOT, 0x16, p) == TEE_ERROR_BAD_PARAMETERS);
    TEE_Result rc = TA_InvokeCommandEntryPoint(NULL, EFW_GET_ENROLLMENT_ROOT, 6, p);
    for (size_t i = 0; i < EFW_ROOT_MAX; i++)
        assert(der[i] == 0xa5);
    if (rc != TEE_ERROR_SHORT_BUFFER) {
        assert(!p[0].memref.size);
        assert(rc == ((getenv("EFW_TEST_OPEN_FAIL") || getenv("EFW_TEST_STATUS")) ?
                      TEE_ERROR_BAD_STATE : TEE_ERROR_ITEM_NOT_FOUND));
        return 0;
    }
    assert(p[0].memref.size > 1 && p[0].memref.size <= EFW_ROOT_MAX);
    size_t expected = p[0].memref.size;
    assert(TA_InvokeCommandEntryPoint(NULL, EFW_GET_ENROLLMENT_ROOT, 6, p) == TEE_SUCCESS);
    assert(p[0].memref.size == expected);
    *size = expected;
    return 1;
}
