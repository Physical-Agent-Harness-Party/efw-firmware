// SPDX-License-Identifier: GPL-2.0+
#ifdef CONFIG_OPTEE_CLIENT
#include <optee_include/OpteeClientRPC.h>
#include <optee_include/teesmc.h>
#include <optee_include/teesmc_v2.h>

static void efw_check_optee(void)
{
	ARM_SMC_ARGS rev = { .Arg0 = OPTEE_SMC_CALLS_REVISION };
	ARM_SMC_ARGS shm = { .Arg0 = OPTEE_SMC_GET_SHM_CONFIG_V2 };

	tee_smc_call(&rev);
	if (rev.Arg0 != 2)
		panic("EFW: incompatible OP-TEE API");
	tee_smc_call(&shm);
	if (shm.Arg0 || shm.Arg1 != 0x09200000 ||
	    shm.Arg2 != 0x00200000 || shm.Arg3 != 1)
		panic("EFW: unexpected OP-TEE shared memory");
	puts("EFW: OP-TEE API v2, cached shared memory verified\n");
}
#endif
