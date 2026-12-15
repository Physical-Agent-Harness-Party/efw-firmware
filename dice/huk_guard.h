/* SPDX-License-Identifier: BSD-2-Clause */
/* Included by the RK3588 platform, under huk_mutex. */
_Static_assert(ROCKCHIP_OTP_HUK_INDEX == 0x104 &&
               ROCKCHIP_OTP_HUK_SIZE == 4 && HW_UNIQUE_KEY_LENGTH == 16,
               "Unexpected RK3588 HUK layout");

static TEE_Result read_huk(struct tee_hw_unique_key *key)
{
	uint32_t words[4] = { };
	unsigned int present = 0;
	TEE_Result rc = rockchip_otp_read_secure(words, ROCKCHIP_OTP_HUK_INDEX, 4);

	if (!rc) {
		for (size_t n = 0; n < 4; n++)
			present += words[n] != 0;
		if (!present)
			rc = TEE_ERROR_NO_DATA;
		else if (present != 4)
			rc = TEE_ERROR_SECURITY;
		else
			memcpy(key->data, words, sizeof(words));
	} else if (rc == TEE_ERROR_NO_DATA) {
		/* Only a successful all-zero read indicates an empty field. */
		rc = TEE_ERROR_SECURITY;
	}
	memzero_explicit(words, sizeof(words));
	return rc;
}

#ifdef EFW_HUK_ONLY
static bool huk_attempted;

static TEE_Result provision_blank_huk(struct tee_hw_unique_key *key)
{
	struct tee_hw_unique_key check = { };
	uint32_t words[4] = { };
	TEE_Result rc = TEE_ERROR_SECURITY;
	uint32_t diff = 0;

	/* Never repeat a failed attempt or adopt a failed write this boot. */
	huk_attempted = true;
	rc = hw_get_random_bytes(words, sizeof(words));
	if (rc)
		goto out;
	for (size_t n = 0; n < 4; n++) {
		if (!words[n]) {
			rc = TEE_ERROR_SECURITY;
			goto out;
		}
	}
	rc = read_huk(&check);
	if (rc != TEE_ERROR_NO_DATA) {
		rc = TEE_ERROR_SECURITY;
		goto out;
	}
	rc = rockchip_otp_write_secure(words, ROCKCHIP_OTP_HUK_INDEX, 4);
	if (rc)
		goto out;
	rc = read_huk(&check);
	if (rc)
		goto out;
	for (size_t n = 0; n < sizeof(words); n++)
		diff |= check.data[n] ^ ((uint8_t *)words)[n];
	if (diff)
		rc = TEE_ERROR_SECURITY;
	else
		memcpy(key->data, words, sizeof(words));
out:
	memzero_explicit(&check, sizeof(check));
	memzero_explicit(words, sizeof(words));
	return rc;
}
#endif
