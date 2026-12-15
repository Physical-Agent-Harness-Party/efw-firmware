// SPDX-License-Identifier: GPL-2.0+
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "../dice/measure.h"

typedef uint32_t u32;
typedef uint8_t u8;
typedef struct { u32 Arg0, Arg1, Arg2, Arg3, Arg4, Arg5, Arg6, Arg7; } ARM_SMC_ARGS;
static struct efw_state state;
static u8 ref[EFW_RECORD];
static const u8 zero[16];

static void tee_smc_call(ARM_SMC_ARGS *a)
{
	assert(a->Arg0 == EFW_SMC && !a->Arg6 && !a->Arg7);
	a->Arg0 = efw_accept(&state, ref, a->Arg1, (u8 *)a + 8);
}
#define panic(msg) abort()
#include "../dice/uboot_measure.h"

int main(void)
{
	int fit, other;
	u8 *payload = ref + EFW_PREFIX;
	for (unsigned i = 0; i < sizeof(efw_boot.digest); ++i)
		payload[i] = i + 1;
	memcpy(efw_boot.digest, payload, sizeof(efw_boot.digest));
	efw_boot.verified = &fit;
	efw_seal_boot(&fit); /* recovery */
	assert(state.phase == EFW_DISABLED);
	assert(efw_accept(&state, ref, 0, payload));
	efw_boot.normal = true;
	state = (struct efw_state){0};
	efw_seal_boot(&other);
	assert(state.phase == EFW_DISABLED);
	state = (struct efw_state){0};
	efw_seal_boot(NULL);
	assert(state.phase == EFW_DISABLED);
	state = (struct efw_state){0};
	efw_seal_boot(&fit);
	assert(state.phase == EFW_LOCKED);
	assert(efw_accept(&state, ref, EFW_DISABLE, zero));
	assert(efw_accept(&state, ref, EFW_CHUNKS, zero));
	assert(state.phase == EFW_LOCKED);

	for (unsigned i = 0; i <= sizeof(efw_boot.digest); ++i) {
		state = (struct efw_state){0};
		for (unsigned j = 0; j < i / 16; ++j)
			assert(!efw_accept(&state, ref, j, payload + j * 16));
		u8 bad[16];
		memcpy(bad, i / 16 == EFW_CHUNKS ? zero : payload + i / 16 * 16, 16);
		bad[i % 16] ^= 1;
		assert(efw_accept(&state, ref, i / 16, bad));
		assert(state.phase == EFW_DISABLED);
		assert(efw_accept(&state, ref, 0, payload));
	}
	unsigned invalid[] = {1, EFW_CHUNKS, EFW_CHUNKS + 1, EFW_DISABLE};
	for (unsigned i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
		state = (struct efw_state){0};
		assert(efw_accept(&state, ref, invalid[i], payload));
		assert(state.phase == EFW_DISABLED);
	}
	state = (struct efw_state){0};
	assert(!efw_accept(&state, ref, 0, payload));
	assert(efw_accept(&state, ref, 0, payload));
	assert(state.phase == EFW_DISABLED);
}
