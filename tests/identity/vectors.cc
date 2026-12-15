#include <cassert>
#include <cstdio>
#include <cstring>
#include "dice/known_test_values.h"
extern "C" {
#include "core.h"
}
using namespace dice::test;

static void fill(const char *label, uint8_t *out, size_t n)
{
    uint8_t a[64], b[64];
    assert(DiceHash(nullptr, (const uint8_t *)label, strlen(label), a) == kDiceResultOk);
    while (n) {
        assert(DiceHash(nullptr, a, sizeof(a), b) == kDiceResultOk);
        size_t chunk = n > 64 ? 64 : n;
        memcpy(out, b, chunk);
        n -= chunk;
        out += chunk;
        for (int i = 0; i < 8 && !++a[i]; ++i) {}
    }
}

static void check(int index, const uint8_t *attest, const uint8_t *seal)
{
    uint8_t a[32] = {}, s[32] = {}, next_a[32], next_s[32], der[CERT_MAX];
    uint8_t code[100], config[40], authority[65];
    size_t len = 0;
    DiceInputValues v = {};
    if (index) {
        fill("cdi_attest", a, 32);
        fill("cdi_seal", s, 32);
        fill("code_hash", v.code_hash, 64);
        fill("authority_hash", v.authority_hash, 64);
        if (index == 1)
            fill("inline_config", v.config_value, 64);
        else {
            fill("code_desc", code, sizeof(code));
            fill("config_desc", config, sizeof(config));
            fill("authority_desc", authority, sizeof(authority));
            v.config_type = kDiceConfigTypeDescriptor;
            v.code_descriptor = code;
            v.code_descriptor_size = sizeof(code);
            v.config_descriptor = config;
            v.config_descriptor_size = sizeof(config);
            v.authority_descriptor = authority;
            v.authority_descriptor_size = sizeof(authority);
        }
    }
    assert(DiceMainFlow(nullptr, a, s, &v, sizeof(der), der, &len, next_a, next_s) == kDiceResultOk);
    assert(len && !memcmp(attest, next_a, 32) && !memcmp(seal, next_s, 32));
}

int main()
{
    check(0, kExpectedCdiAttest_ZeroInput, kExpectedCdiSeal_ZeroInput);
    check(1, kExpectedCdiAttest_HashOnlyInput, kExpectedCdiSeal_HashOnlyInput);
    check(2, kExpectedCdiAttest_DescriptorInput, kExpectedCdiSeal_DescriptorInput);
    puts("PASS upstream zero, hash-only and descriptor CDI vectors");
}
