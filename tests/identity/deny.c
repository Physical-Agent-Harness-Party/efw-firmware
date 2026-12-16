#include <assert.h>
#include <stdio.h>
#include "entry.c"

TEE_Result fixture_status(TEE_Param *p)
{
    uint8_t *reply = p[1].memref.buffer;
    reply[0] = reply[4] = reply[EFW_RECORD] = 1;
    return TEE_SUCCESS;
}

static void test_sessions(void)
{
    TEE_Param p[4] = {0};
    uint8_t buf[EFW_DEVICE_MAX];
    void *first = NULL, *second = NULL;
    assert(TA_OpenSessionEntryPoint(5, p, &first) == TEE_ERROR_BAD_PARAMETERS);
    p[0].memref.buffer = buf;
    assert(TA_OpenSessionEntryPoint(5, p, &first) == TEE_ERROR_BAD_PARAMETERS);
    p[0].memref.size = sizeof(buf) + 1;
    assert(TA_OpenSessionEntryPoint(5, p, &first) == TEE_ERROR_BAD_PARAMETERS);
    p[0].memref.size = sizeof(buf);
    assert(TA_OpenSessionEntryPoint(0x55, p, &first) == TEE_ERROR_BAD_PARAMETERS);
    memset(buf, 1, sizeof(buf));
    assert(TA_OpenSessionEntryPoint(5, p, &first) == TEE_SUCCESS);
    memset(buf, 2, sizeof(buf));
    assert(TA_OpenSessionEntryPoint(5, p, &second) == TEE_SUCCESS);
    memset(buf, 0, sizeof(buf));
    const struct enrollment *a = first, *b = second;
    assert(a != b && a->size == sizeof(buf) && b->size == sizeof(buf));
    for (size_t i = 0; i < sizeof(buf); ++i)
        assert(a->der[i] == 1 && b->der[i] == 2);
    TA_CloseSessionEntryPoint(first);
    assert(b->der[0] == 2);
    TA_CloseSessionEntryPoint(second);
    puts("PASS bounded per-session DeviceID snapshots and invalid open parameters");
}

int main(void)
{
    if (getenv("EFW_TEST_UDS") && strcmp(getenv("EFW_TEST_UDS"), "forbidden")) {
        uint8_t secret[32];
        memset(secret, 0xa5, sizeof(secret));
        assert(!derive_uds(secret) && !memcmp(secret, (uint8_t[32]){0}, sizeof(secret)));
        return 0;
    }
    test_sessions();
    mbedtls_x509write_cert crt;
    mbedtls_x509write_crt_init(&crt);
    uint8_t zero[DICE_ID_SIZE] = {0};
    assert(set_dice_serial(&crt, zero, sizeof(zero)) != 0);
    mbedtls_x509write_crt_free(&crt);
    struct inputs in = {0};
    assert(read_locked_boot(&in) && in.authority[0] == 1);
    uint8_t der[EFW_CSR_MAX];
    memset(der, 0xa5, sizeof(der));
    TEE_Param csr[4] = {0};
    csr[0].memref.buffer = der;
    csr[0].memref.size = sizeof(der);
    assert(TA_InvokeCommandEntryPoint(NULL, EFW_GET_DEVICE_CSR, 6, csr) == TEE_ERROR_ACCESS_DENIED);
    assert(!csr[0].memref.size);
    for (size_t i = 0; i < sizeof(der); ++i)
        assert(der[i] == 0xa5);
    puts("PASS target enrollment gate denies DeviceID CSR without output");
    void *session = NULL;
    csr[0].memref.size = 1;
    assert(TA_OpenSessionEntryPoint(5, csr, &session) == TEE_SUCCESS);
    for (unsigned cmd = 1; cmd <= EFW_GET_EVIDENCE; ++cmd) {
        for (unsigned role = 1; role <= 2; ++role) {
            uint8_t buf[sizeof(struct identity)], digest[32] = {0};
            memset(buf, 0xa5, sizeof(buf));
            TEE_Param p[4] = {0};
            p[0].value.a = role;
            p[1].memref.buffer = p[2].memref.buffer = digest;
            p[1].memref.size = p[2].memref.size = 32;
            TEE_Param *out = &p[cmd == 1 ? 1 : cmd == 2 ? 3 : 2];
            out->memref.buffer = buf;
            out->memref.size = cmd == 1 ? sizeof(buf) : cmd == 2 ? 64 : EFW_EVIDENCE_MAX;
            uint32_t types = cmd == 1 ? 0x61 : cmd == 2 ? 0x6551 : 0x651;
            assert(TA_InvokeCommandEntryPoint(session, cmd, types, p) == TEE_ERROR_ACCESS_DENIED);
            assert(!out->memref.size);
            for (size_t i = 0; i < sizeof(buf); ++i)
                assert(buf[i] == 0xa5);
        }
    }
    for (unsigned cmd = EFW_GET_TLS_KEY; cmd <= EFW_SIGN_TLS; ++cmd) {
        uint8_t buf[sizeof(struct identity)], digest[32] = {0};
        TEE_Param p[4] = {0};
        int sign = cmd == EFW_SIGN_TLS;
        p[0].value.a = EFW_TLS;
        p[1].memref.buffer = p[2].memref.buffer = digest;
        p[1].memref.size = p[2].memref.size = 32;
        TEE_Param *out = &p[sign ? 3 : 1];
        out->memref.buffer = buf;
        out->memref.size = sizeof(buf);
        assert(TA_InvokeCommandEntryPoint(NULL, cmd, sign ? 0x6551 : 0x61, p) == TEE_ERROR_ACCESS_DENIED);
        assert(!out->memref.size);
    }
    TA_CloseSessionEntryPoint(session);
    puts("PASS target authorization denies both roles and key-only commands without output");
}
