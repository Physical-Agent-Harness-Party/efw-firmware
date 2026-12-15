// SPDX-License-Identifier: BSD-2-Clause
#include <assert.h>
#include "identity/tee_internal_api.h"

#define __unused
#define TEE_NUM_PARAMS 4
#define TEE_PARAM_TYPE_VALUE_OUTPUT 2
#define SPINLOCK_UNLOCK 0
#define pseudo_ta_register(...)
struct thread_smc_args { uint64_t a0,a1,a2,a3,a4,a5,a6,a7; };
static uint32_t cpu_spin_lock_xsave(unsigned *lock) { return *lock; }
static void cpu_spin_unlock_xrestore(unsigned *lock, uint32_t saved) { *lock = saved; }
#include "../dice/measure.c"

int main(void)
{
    uint8_t copy[280], untouched[280];
    memset(untouched, 0x55, sizeof(untouched));
    TEE_Param params[4] = {0};
    params[1].memref.buffer = copy;
    for (unsigned phase = EFW_PENDING; phase <= EFW_DISABLED; ++phase) {
        state.phase = phase;
        for (unsigned cmd = 0; cmd <= 1; ++cmd) {
            memcpy(copy, untouched, sizeof(copy));
            params[1].memref.size = sizeof(copy);
            TEE_Result rc = invoke(NULL, cmd, 0x62, params);
            if (cmd && !EFW_BOUND) {
                assert(rc == TEE_ERROR_NOT_SUPPORTED);
                assert(!memcmp(copy, untouched, sizeof(copy)));
                continue;
            }
            assert(rc == TEE_SUCCESS && params[0].value.a == phase);
            if (phase != EFW_LOCKED) {
                assert(!params[1].memref.size && !memcmp(copy, untouched, sizeof(copy)));
                continue;
            }
            size_t n = cmd ? 280 : 216;
            assert(params[1].memref.size == n);
            for (size_t i = 0; i < n; ++i)
                assert(copy[i] == (uint8_t)i);
            assert(!memcmp(copy + n, untouched + n, sizeof(copy) - n));
            params[1].memref.size = n - 1;
            memcpy(copy, untouched, sizeof(copy));
            assert(invoke(NULL, cmd, 0x62, params) == TEE_ERROR_SHORT_BUFFER);
            assert(params[1].memref.size == n && !memcmp(copy, untouched, sizeof(copy)));
        }
    }
}
