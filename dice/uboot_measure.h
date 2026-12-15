// SPDX-License-Identifier: GPL-2.0+
#include <u-boot/sha256.h>
#include <optee_include/OpteeClientRPC.h>
#include <optee_include/teesmc.h>

/* The RK3588 SMC wrapper carries 32-bit registers. No shared pointers. */
static struct {
	const void *loaded;
	const void *verified;
	bool normal;
	u8 digest[5][32];
} efw_boot;

static void efw_transfer(u32 index, const u8 *data)
{
	ARM_SMC_ARGS call = { .Arg0 = 0xb200ef01, .Arg1 = index };

	if (data)
		memcpy(&call.Arg2, data, 16);
	tee_smc_call(&call);
	if (call.Arg0)
		panic("EFW: secure measurement handoff failed");
}

/* Independent of the FIT selection state, which is reset on every load. */
static bool efw_alternate_boot;

void efw_disable_boot(void)
{
	efw_transfer(0xffffffff, NULL);
	efw_alternate_boot = true;
	puts("EFW: measurements disabled for this boot\n");
}

void efw_seal_boot(const void *fit)
{
	unsigned int i;

	if (efw_alternate_boot || !fit || fit != efw_boot.verified || !efw_boot.normal) {
		efw_disable_boot();
		return;
	}
	for (i = 0; i < 10; ++i)
		efw_transfer(i, &efw_boot.digest[i / 2][16 * (i % 2)]);
	efw_transfer(10, NULL);
	puts("EFW: normal boot measurements locked\n");
}
