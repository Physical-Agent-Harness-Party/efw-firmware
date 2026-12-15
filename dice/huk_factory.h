/* SPDX-License-Identifier: BSD-2-Clause */
/* Temporary factory BL32 only. No command is exposed to the normal world. */
#include <drivers/serial8250_uart.h>
#include <initcall.h>
#include <kernel/delay.h>
#include "factory_pin.h"

static bool factory_authorized(void)
{
	struct serial8250_uart_data uart = { };
	struct serial_chip *chip = &uart.chip;
	uint8_t input[64] = { };
	uint8_t digest[32] = { };
	uint64_t deadline = 0;
	bool ok = false;

	serial8250_uart_init(&uart, CFG_EARLY_CONSOLE_BASE,
			     CFG_EARLY_CONSOLE_CLK_IN_HZ,
			     CFG_EARLY_CONSOLE_BAUDRATE);
	if (chip->ops->have_rx_data(chip))
		goto out;
	IMSG("EFW HUK WAIT " FACTORY_ID);
	deadline = timeout_init_us(12000000);
	for (size_t i = 0; i < sizeof(input); i++) {
		while (!chip->ops->have_rx_data(chip)) {
			if (timeout_elapsed(deadline))
				goto out;
		}
		if (timeout_elapsed(deadline))
			goto out;
		input[i] = chip->ops->getchar(chip);
		if (!(input[i] >= '0' && input[i] <= '9') &&
		    !(input[i] >= 'a' && input[i] <= 'f'))
			goto out;
	}
	if (tee_hash_createdigest(TEE_ALG_SHA256, input, sizeof(input),
				  digest, sizeof(digest)) ||
	    timeout_elapsed(deadline) || chip->ops->have_rx_data(chip))
		goto out;
	ok = !consttime_memcmp(digest, factory_pin, sizeof(digest));
out:
	memzero_explicit(input, sizeof(input));
	memzero_explicit(digest, sizeof(digest));
	return ok;
}

static TEE_Result efw_factory_boot(void)
{
	struct tee_hw_unique_key key = { };
	TEE_Result rc = TEE_ERROR_SECURITY;

	mutex_lock(&huk_mutex);
	if (huk || huk_attempted || read_huk(&key) != TEE_ERROR_NO_DATA) {
		EMSG("EFW HUK STOP nonblank or read failure");
		goto out;
	}
	/* Exercise the hardware RNG before the operator can arm a write. */
	if (hw_get_random_bytes(key.data, sizeof(key.data))) {
		EMSG("EFW HUK STOP RNG");
		goto out;
	}
	memzero_explicit(&key, sizeof(key));
	if (!factory_authorized()) {
		IMSG("EFW HUK SKIP");
		goto out;
	}
	IMSG("EFW HUK ATTEMPT " FACTORY_ID);
	rc = provision_blank_huk(&key);
	if (!rc)
		IMSG("EFW HUK READBACK OK " FACTORY_ID);
	else
		EMSG("EFW HUK STOP 0x%08x", rc);
out:
	memzero_explicit(&key, sizeof(key));
	mutex_unlock(&huk_mutex);
	return TEE_SUCCESS;
}
boot_final(efw_factory_boot);
