/* Exercise the actual U-Boot startup check with a scripted SMC response. */
#include <assert.h>
#include <setjmp.h>
#include <stdio.h>
#define CONFIG_OPTEE_CLIENT 1
#define OPTEE_SMC_CALLS_REVISION 0xbf00ff03
#define OPTEE_SMC_GET_SHM_CONFIG_V2 0xb2000007

typedef struct { unsigned Arg0, Arg1, Arg2, Arg3; } ARM_SMC_ARGS;
static ARM_SMC_ARGS rev, shm;
static unsigned calls;
static jmp_buf fatal;

static void panic(const char *msg)
{
	(void)msg;
	longjmp(fatal, 1);
}

static void tee_smc_call(ARM_SMC_ARGS *args)
{
	assert(args->Arg0 == (calls ? OPTEE_SMC_GET_SHM_CONFIG_V2 : OPTEE_SMC_CALLS_REVISION));
	assert(!args->Arg1 && !args->Arg2 && !args->Arg3);
	*args = calls++ ? shm : rev;
}

#include "../dice/uboot_shm.h"

static void check(unsigned expected_calls, int fail)
{
	calls = 0;
	if (setjmp(fatal)) {
		assert(fail);
	} else {
		efw_check_optee();
		assert(!fail);
	}
	assert(calls == expected_calls);
}

int main(void)
{
	rev.Arg0 = 2;
	shm = (ARM_SMC_ARGS){0, 0x09200000, 0x00200000, 1};
	check(2, 0);
	rev.Arg0 = 1;
	check(1, 1);
	rev.Arg0 = 2;
	shm.Arg0 = ~0U;
	check(2, 1);
	shm.Arg0 = 0;
	shm.Arg1--;
	check(2, 1);
	shm.Arg1++;
	shm.Arg2++;
	check(2, 1);
	shm.Arg2--;
	shm.Arg3 = 0;
	check(2, 1);
	return 0;
}
