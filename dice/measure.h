/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef EFW_MEASURE_H
#define EFW_MEASURE_H
#include <string.h>

#define EFW_DICE_UUID { 0x324f78c7, 0x72eb, 0x4bb1, \
	{ 0x82, 0x27, 0x90, 0x94, 0x52, 0xdb, 0x67, 0x11 } }
#define EFW_DICE_STATUS 0
#define EFW_DICE_BOUND_STATUS 1
#define EFW_AUTH_SIZE 64
#define EFW_SMC 0xb200ef01U
#define EFW_DISABLE 0xffffffffU
#define EFW_PENDING 0
#define EFW_LOCKED 1
#define EFW_DISABLED 2
#define EFW_PREFIX 56
#define EFW_CHUNKS 10
#define EFW_RECORD (EFW_PREFIX + EFW_CHUNKS * 16)

struct efw_state {
	unsigned int phase;
	unsigned int next;
};

/* Caller serializes transitions. Only exact matches can advance. The reference
 * itself becomes the immutable status record once every chunk was checked. */
static inline int efw_accept(struct efw_state *s, const unsigned char *reference,
			     unsigned int index, const unsigned char data[16])
{
	static const unsigned char zeros[16] = { 0 };

	/* The download handler may call RockUSB and then fall back to ROM. */
	if (s->phase == EFW_DISABLED && index == EFW_DISABLE &&
	    !memcmp(data, zeros, sizeof(zeros)))
		return 0;
	if (s->phase != EFW_PENDING)
		return -1;
	if (index == EFW_DISABLE && !memcmp(data, zeros, 16)) {
		s->phase = EFW_DISABLED;
		return 0;
	}
	if (index != s->next || index > EFW_CHUNKS ||
	    memcmp(data, index == EFW_CHUNKS ? zeros :
		   reference + EFW_PREFIX + index * 16, 16)) {
		s->phase = EFW_DISABLED;
		return -1;
	}
	if (index == EFW_CHUNKS)
		s->phase = EFW_LOCKED;
	else
		s->next++;
	return 0;
}
#endif
