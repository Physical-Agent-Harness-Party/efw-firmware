/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef EFW_CORE_H
#define EFW_CORE_H
#include "dice/dice.h"
#include "dice/ops.h"
#include "identity.h"
#include "measure.h"
#include <mbedtls/pk.h>

int identity_random(void *, unsigned char *, size_t);
DiceResult SetupKeyPair(const uint8_t seed[DICE_PRIVATE_KEY_SEED_SIZE], mbedtls_pk_context *key);
DiceResult GetIdFromKey(void *, const mbedtls_pk_context *key, uint8_t id[DICE_ID_SIZE]);
void GetNameFromId(const uint8_t id[DICE_ID_SIZE], char name[54]);

struct inputs {
    uint8_t uds[32];
    uint8_t authority[64];
    uint8_t record[EFW_RECORD];
    const uint8_t *root, *device;
    size_t root_len, device_len;
};
#define CERT_MAX 2048
struct result {
    struct identity id;
    size_t size;
    uint8_t evidence[EFW_EVIDENCE_MAX];
    size_t evidence_len;
    uint8_t signature[64];
};
int authorize_identity(struct inputs *in);
int device_request(const uint8_t uds[32], uint8_t csr[CERT_MAX], size_t *n);
int identity_run(const struct inputs *in, unsigned role, struct result *out,
                 const uint8_t *fingerprint, const uint8_t *digest);
#endif
