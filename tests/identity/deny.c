#include <assert.h>
#include <stdio.h>
#include "entry.c"

TEE_Result fixture_status(TEE_Param *p)
{
    uint8_t *reply = p[1].memref.buffer;
    reply[0] = reply[4] = reply[EFW_RECORD] = 1;
    return TEE_SUCCESS;
}

int main(void)
{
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
            assert(TA_InvokeCommandEntryPoint(NULL, cmd, types, p) == TEE_ERROR_ACCESS_DENIED);
            assert(!out->memref.size);
            for (size_t i = 0; i < sizeof(buf); ++i)
                assert(buf[i] == 0xa5);
        }
    }
    puts("PASS target authorization denies both roles and all three commands without output");
}
