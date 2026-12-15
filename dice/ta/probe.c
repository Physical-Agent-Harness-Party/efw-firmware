#include <tee_internal_api.h>
#include <mbedtls/ecp.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/sha256.h>
#include <pta_system.h>
#include "protocol.h"

static int random_bytes(void *unused, unsigned char *out, size_t n)
{
    (void)unused;
    TEE_GenerateRandom(out, n);
    return 0;
}

static void wipe(void *buf, size_t n)
{
    volatile uint8_t *p = buf;
    while (n--)
        *p++ = 0;
}

static TEE_Result derive(uint8_t *label, size_t len, uint8_t secret[32])
{
    const TEE_UUID uuid = PTA_SYSTEM_UUID;
    TEE_TASessionHandle session = TEE_HANDLE_NULL;
    TEE_Param params[4] = {0};
    uint32_t origin = 0;
    TEE_Result rc = TEE_OpenTASession(&uuid, TEE_TIMEOUT_INFINITE, 0,
                                      params, &session, &origin);
    if (rc != TEE_SUCCESS)
        return rc;
    params[0].memref.buffer = label;
    params[0].memref.size = len;
    params[1].memref.buffer = secret;
    params[1].memref.size = 32;
    rc = TEE_InvokeTACommand(session, TEE_TIMEOUT_INFINITE,
        PTA_SYSTEM_DERIVE_TA_UNIQUE_KEY,
        TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_MEMREF_OUTPUT,
                        TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE), params, &origin);
    TEE_CloseTASession(session);
    if (rc == TEE_SUCCESS && params[1].memref.size != 32)
        return TEE_ERROR_GENERIC;
    return rc;
}

static TEE_Result prove(uint32_t context, const void *nonce, void *out)
{
    /* A dedicated test UUID and fixed labels separate this from any future UDS. */
    uint8_t label[] = "efw/lab/probe/v1/A";
    uint8_t input[sizeof(label) + CHALLENGE_SIZE];
    uint8_t secret[32] = {0}, hash[32], reply[REPLY_SIZE];
    size_t n = 0;
    mbedtls_ecp_group group;
    mbedtls_ecp_point pub;
    mbedtls_mpi d, r, s;
    TEE_Result rc;

    label[sizeof(label)-2] += context;
    TEE_MemMove(input, label, sizeof(label)); /* includes separator NUL */
    TEE_MemMove(input + sizeof(label), nonce, CHALLENGE_SIZE);
    mbedtls_ecp_group_init(&group);
    mbedtls_ecp_point_init(&pub);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);

    rc = derive(label, sizeof(label)-1, secret);
    if (rc != TEE_SUCCESS)
        goto done;
    /* Reject out-of-range scalars. Never substitute random or software keys. */
    rc = TEE_ERROR_GENERIC;
    if (mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1) ||
        mbedtls_mpi_read_binary(&d, secret, sizeof(secret)) ||
        mbedtls_ecp_check_privkey(&group, &d) ||
        mbedtls_ecp_mul(&group, &pub, &d, &group.G, random_bytes, NULL) ||
        mbedtls_ecp_point_write_binary(&group, &pub, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                       &n, reply, 65) || n != 65 ||
        mbedtls_sha256(input, sizeof(input), hash, 0) ||
        mbedtls_ecdsa_sign(&group, &r, &s, &d, hash, sizeof(hash), random_bytes, NULL) ||
        mbedtls_mpi_write_binary(&r, reply+65, 32) ||
        mbedtls_mpi_write_binary(&s, reply+97, 32))
        goto done;
    TEE_MemMove(out, reply, sizeof(reply));
    rc = TEE_SUCCESS;
done:
    wipe(secret, sizeof(secret));
    mbedtls_mpi_free(&d);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    mbedtls_ecp_point_free(&pub);
    mbedtls_ecp_group_free(&group);
    return rc;
}

TEE_Result TA_CreateEntryPoint(void) { return TEE_SUCCESS; }
void TA_DestroyEntryPoint(void) {}
void TA_CloseSessionEntryPoint(void *session) { (void)session; }

TEE_Result TA_OpenSessionEntryPoint(uint32_t types, TEE_Param p[4], void **session)
{
    (void)p;
    (void)session;
    return types == 0 ? TEE_SUCCESS : TEE_ERROR_BAD_PARAMETERS;
}

TEE_Result TA_InvokeCommandEntryPoint(void *session, uint32_t cmd, uint32_t types,
                                      TEE_Param p[4])
{
    (void)session;
    if (cmd != PROVE || types != TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
        TEE_PARAM_TYPE_MEMREF_INPUT, TEE_PARAM_TYPE_MEMREF_OUTPUT, TEE_PARAM_TYPE_NONE)
        || p[0].value.a > 1 || p[0].value.b || !p[1].memref.buffer ||
        !p[2].memref.buffer || p[1].memref.size != CHALLENGE_SIZE ||
        p[2].memref.size != REPLY_SIZE)
        return TEE_ERROR_BAD_PARAMETERS;
    return prove(p[0].value.a, p[1].memref.buffer, p[2].memref.buffer);
}
