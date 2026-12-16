/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef EFW_CORE_H
#define EFW_CORE_H
#include "dice/dice.h"
#include "dice/ops.h"
#include "identity.h"
#include "measure.h"
#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>

int set_dice_serial(mbedtls_x509write_cert *crt, uint8_t *id, size_t size);
int identity_random(void *, unsigned char *, size_t);
DiceResult SetupKeyPair(const uint8_t seed[DICE_PRIVATE_KEY_SEED_SIZE], mbedtls_pk_context *key);
DiceResult GetIdFromKey(void *, const mbedtls_pk_context *key, uint8_t id[DICE_ID_SIZE]);
void GetNameFromId(const uint8_t id[DICE_ID_SIZE], char name[54]);

struct inputs {
    uint8_t uds[32];
    uint8_t authority[EFW_AUTH_SIZE];
    uint8_t record[EFW_RECORD];
    const uint8_t *device;
    size_t device_len;
};
#define CERT_MAX 2048
struct result {
    struct identity id;
    size_t size;
    uint8_t evidence[EFW_EVIDENCE_MAX];
    size_t evidence_len;
    uint8_t signature[64];
};
int valid_boot_record(const uint8_t *record, const uint8_t *authority);
int read_locked_boot(struct inputs *in);
int derive_uds(uint8_t uds[32]);
int authorize_tls_key(const struct inputs *in);
int authorize_enrollment(const struct inputs *in);
const uint8_t *enrollment_root(size_t *size);
int authorize_identity(const struct inputs *in);
int device_request(const uint8_t uds[32], uint8_t csr[EFW_CSR_MAX], size_t *n);
int tls_key_run(const struct inputs *in, struct result *out,
                const uint8_t *fingerprint, const uint8_t *digest);
int identity_run(const struct inputs *in, unsigned role, struct result *out,
                 const uint8_t *fingerprint, const uint8_t *digest);
#endif
