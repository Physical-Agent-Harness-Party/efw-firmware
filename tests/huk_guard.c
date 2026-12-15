// SPDX-License-Identifier: BSD-2-Clause
/* Exercise the patched OP-TEE HUK path with a memory-only OTP model. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define ROCKCHIP_OTP_HUK_INDEX 0x104
#define ROCKCHIP_OTP_HUK_SIZE 4
#define HW_UNIQUE_KEY_LENGTH 16
#define mutex_lock(x) ((void)0)
#define mutex_unlock(x) ((void)0)
#define free_wipe free
#define memzero_explicit(p,n) memset(p,0,n)
typedef int TEE_Result;
enum { TEE_SUCCESS, TEE_ERROR_BAD_PARAMETERS, TEE_ERROR_SECURITY,
       TEE_ERROR_NO_DATA, TEE_ERROR_ACCESS_DENIED, TEE_ERROR_OUT_OF_MEMORY };
struct tee_hw_unique_key { uint8_t data[16]; };
static struct tee_hw_unique_key *huk;
static uint32_t otp[4];
static unsigned int reads, writes, fault_read, fail_word, zero_word;
static bool changed, corrupt, rng_error;

static int rockchip_otp_read_secure(uint32_t *out, unsigned index, unsigned count)
{
    assert(index == 0x104 && count == 4);
    if (++reads == fault_read)
        return TEE_ERROR_NO_DATA;
    if (changed && reads == 2)
        otp[3] = 1;
    memcpy(out, otp, 16);
    return 0;
}

static int hw_get_random_bytes(void *out, size_t len)
{
    assert(len == 16);
    memset(out, 0x5a, len);
    if (zero_word)
        ((uint32_t *)out)[zero_word - 1] = 0;
    return rng_error ? TEE_ERROR_SECURITY : 0;
}

static int rockchip_otp_write_secure(const uint32_t *in, unsigned index, unsigned count)
{
    assert(index == 0x104 && count == 4 && reads == 2);
    assert(!memcmp(otp, (uint32_t[4]){0}, 16));
    writes++;
    for (unsigned i = 0; i < count; i++) {
        if (fail_word == i + 1)
            return TEE_ERROR_SECURITY;
        otp[i] = in[i];
    }
    if (corrupt)
        otp[3] ^= 1;
    return 0;
}

#ifdef FACTORY_TEST
#include "factory_uart.h"
#endif
#include "patched.h"

static void reset(void)
{
    free(huk);
    huk = NULL;
    memset(otp, 0, 16);
    reads = writes = fault_read = fail_word = zero_word = 0;
    changed = corrupt = rng_error = false;
#ifdef EFW_HUK_ONLY
    huk_attempted = false;
#endif
}

static void reject(unsigned attempts)
{
    struct tee_hw_unique_key key = {0};
    assert(tee_otp_get_hw_unique_key(&key) != TEE_SUCCESS);
    assert(!huk && writes == attempts && !memcmp(key.data, (uint8_t[16]){0}, 16));
}

int main(void)
{
    struct tee_hw_unique_key key = {0};
#ifdef FACTORY_TEST
    memset(stream, 'a', sizeof(stream));
    SHA256(stream, 64, factory_pin);
    reject(0);
    assert(!reads && !writes);
    for (unsigned i = 0; i <= 65; ++i) {
        if (i == 64)
            continue;
        reset();
        cursor = ticks = 0;
        available = i;
        efw_factory_boot();
        assert(!writes && !huk_attempted);
    }
    available = 64;
    for (unsigned i = 0; i < 6; ++i) {
        reset();
        cursor = ticks = 0;
        pending = i == 0;
        stream[20] = i == 1 ? 'b' : i == 2 ? 'Z' : 'a';
        rng_error = i == 3;
        if (i == 4) otp[2] = 1;
        if (i == 5) fault_read = 1;
        efw_factory_boot();
        assert(!writes && !huk_attempted);
    }
    reset();
    cursor = ticks = 0;
    efw_factory_boot();
    assert(writes == 1 && reads == 3 && huk_attempted);
    efw_factory_boot();
    reject(1);
    return 0;
#else
    for (unsigned mask = 1; mask < 15; mask++) {
        reset();
        for (unsigned i = 0; i < 4; i++)
            otp[i] = mask & (1u << i);
        reject(0);
    }
    reset();
    fault_read = 1;
    reject(0);
    reset();
    memset(otp, 0x37, 16);
    assert(!tee_otp_get_hw_unique_key(&key) && !writes && !memcmp(otp, key.data, 16));
    reset();
#ifdef EFW_HUK_ONLY
    for (unsigned i = 1; i <= 4; i++) {
        reset();
        fail_word = i;
        reject(1);
        reject(1);
        reset();
        zero_word = i;
        reject(0);
        reject(0);
    }
    reset();
    changed = true;
    reject(0);
    reject(0);
    reset();
    rng_error = true;
    reject(0);
    reset();
    fault_read = 2;
    reject(0);
    reset();
    fault_read = 3;
    reject(1);
    reject(1);
    reset();
    corrupt = true;
    reject(1);
    reject(1);
    reset();
    assert(!tee_otp_get_hw_unique_key(&key) && writes == 1 && reads == 3);
    assert(!memcmp(otp, key.data, 16));
    assert(!tee_otp_get_hw_unique_key(&key) && writes == 1 && reads == 3);
#else
    reject(0);
#endif
    reset();
#endif
}
