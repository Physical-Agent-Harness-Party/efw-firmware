// SPDX-License-Identifier: BSD-2-Clause
#include <kernel/pseudo_ta.h>
#include <kernel/spinlock.h>
#include <string.h>
#include <tee/entry_fast.h>
#include "measure.h"
#include "expected.h"

#define expected (reference + (EFW_BOUND ? 16 : 0))
_Static_assert(sizeof(reference) == EFW_RECORD + EFW_BOUND * (32 + EFW_AUTH_SIZE),
               "Bad measurement reference");
static unsigned int lock = SPINLOCK_UNLOCK;
static struct efw_state state;

void efw_measure_smc(struct thread_smc_args *args);
void efw_measure_smc(struct thread_smc_args *args)
{
	uint32_t words[4] = { args->a2, args->a3, args->a4, args->a5 };
	uint32_t saved = cpu_spin_lock_xsave(&lock);
	int rc = -1;

	if (args->a6 || args->a7 ||
	    ((args->a1 | args->a2 | args->a3 | args->a4 | args->a5) >> 32)) {
		if (state.phase == EFW_PENDING)
			state.phase = EFW_DISABLED;
	} else {
		rc = efw_accept(&state, expected, args->a1, (uint8_t *)words);
	}
	cpu_spin_unlock_xrestore(&lock, saved);
	args->a0 = rc ? TEE_ERROR_ACCESS_DENIED : TEE_SUCCESS;
	args->a1 = args->a2 = args->a3 = 0;
}

static TEE_Result invoke(void *session __unused, uint32_t cmd, uint32_t types,
			 TEE_Param p[TEE_NUM_PARAMS])
{
	uint32_t saved = 0;
	unsigned int phase = 0;

	size_t size = EFW_RECORD;

	if (cmd == EFW_DICE_BOUND_STATUS && EFW_BOUND)
		size += EFW_AUTH_SIZE;
	else if (cmd != EFW_DICE_STATUS)
		return TEE_ERROR_NOT_SUPPORTED;
	if (types != TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_OUTPUT,
				    TEE_PARAM_TYPE_MEMREF_OUTPUT,
				    TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE))
		return TEE_ERROR_BAD_PARAMETERS;
	saved = cpu_spin_lock_xsave(&lock);
	phase = state.phase;
	cpu_spin_unlock_xrestore(&lock, saved);
	p[0].value.a = phase;
	p[0].value.b = 0;
	if (phase != EFW_LOCKED) {
		p[1].memref.size = 0;
		return TEE_SUCCESS;
	}
	if (p[1].memref.size < size) {
		p[1].memref.size = size;
		return TEE_ERROR_SHORT_BUFFER;
	}
	if (!p[1].memref.buffer)
		return TEE_ERROR_BAD_PARAMETERS;
	memcpy(p[1].memref.buffer, expected, size);
	p[1].memref.size = size;
	return TEE_SUCCESS;
}

pseudo_ta_register(.uuid = EFW_DICE_UUID, .name = "efw.dice",
		   .flags = PTA_DEFAULT_FLAGS, .invoke_command_entry_point = invoke);
