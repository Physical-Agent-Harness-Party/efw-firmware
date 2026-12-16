/* Run the actual TEEC client against a test session in container RAM. */
#include <assert.h>
#include <string.h>
#include <tee_client_api.h>
#include "device.h"

static uint32_t expected;
static int opened, invoked, reads;

static int fixture_read(const char *path, uint8_t *buf, size_t *size)
{
    assert(!strcmp(path, "/userdata/efw/device.der"));
    ++reads;
    memcpy(buf, "DER", 3);
    *size = 3;
    return 1;
}

#define read_device_cert fixture_read
#include "tee.c"

TEEC_Result TEEC_InitializeContext(const char *name, TEEC_Context *ctx)
{
    return TEEC_SUCCESS;
}

TEEC_Result TEEC_OpenSession(TEEC_Context *ctx, TEEC_Session *session, const TEEC_UUID *uuid,
                             uint32_t login, const void *data, TEEC_Operation *op, uint32_t *origin)
{
    const TEEC_UUID id = EFW_IDENTITY_UUID;
    assert(!memcmp(uuid, &id, sizeof(id)) && login == TEEC_LOGIN_PUBLIC && !data);
    if (expected == EFW_GET_DEVICE_CSR || expected == EFW_GET_ENROLLMENT_ROOT ||
        expected == EFW_GET_TLS_KEY || expected == EFW_SIGN_TLS) {
        assert(!op);
    } else {
        assert(op && op->paramTypes == TEEC_MEMREF_TEMP_INPUT);
        assert(op->params[0].tmpref.size == 3 && !memcmp(op->params[0].tmpref.buffer, "DER", 3));
    }
    ++opened;
    return TEEC_SUCCESS;
}

TEEC_Result TEEC_InvokeCommand(TEEC_Session *session, uint32_t cmd, TEEC_Operation *op,
                               uint32_t *origin)
{
    assert(cmd == expected);
    if (cmd == EFW_GET_TLS_KEY || cmd == EFW_SIGN_TLS)
        assert(op->params[0].value.a == EFW_TLS && !op->params[0].value.b);
    if (cmd == EFW_GET_TLS_KEY)
        assert(op->params[1].tmpref.size == offsetof(struct identity, chain));
    ++invoked;
    return TEEC_ERROR_ACCESS_DENIED;
}

void TEEC_CloseSession(TEEC_Session *session) {}
void TEEC_FinalizeContext(TEEC_Context *ctx) {}

int main(void)
{
    uint8_t der[EFW_CSR_MAX], evidence[EFW_EVIDENCE_MAX], fp[32] = {0}, sig[64];
    struct identity id;
    size_t size = 0;
    expected = EFW_GET_IDENTITY;
    assert(!get_identity(EFW_TLS, &id, &size));
    expected = EFW_SIGN_DIGEST;
    assert(!sign_digest(EFW_CHALLENGE, fp, fp, sig));
    expected = EFW_GET_EVIDENCE;
    assert(!get_evidence(EFW_TLS, fp, evidence, &size));
    expected = EFW_GET_DEVICE_CSR;
    assert(!get_device_csr(der, &size));
    expected = EFW_GET_ENROLLMENT_ROOT;
    uint8_t ca[EFW_ROOT_MAX];
    assert(!get_enrollment_root(ca, &size));
    expected = EFW_GET_TLS_KEY;
    assert(!get_tls_key(&id, &size));
    expected = EFW_SIGN_TLS;
    assert(!sign_tls(fp, fp, sig));
    assert(reads == 3 && opened == 7 && invoked == 7);
    return 0;
}
