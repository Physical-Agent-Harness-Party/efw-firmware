/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef EFW_IDENTITY_H
#define EFW_IDENTITY_H
#include <stddef.h>
#include <stdint.h>

#define EFW_IDENTITY_UUID { 0x2cd310e8, 0x1841, 0x4915, \
    { 0xb9, 0x8c, 0xa8, 0x7e, 0x47, 0x94, 0xa2, 0xdd } }
enum { EFW_GET_IDENTITY = 1, EFW_SIGN_DIGEST = 2, EFW_GET_EVIDENCE = 3, EFW_GET_DEVICE_CSR = 4,
       EFW_GET_ENROLLMENT_ROOT = 5, EFW_GET_TLS_KEY = 6, EFW_SIGN_TLS = 7 };
enum { EFW_TLS = 1, EFW_CHALLENGE = 2 };
/* V1 wire format, no native integers or pointers. Fingerprint is SHA-256
 * of leaf DER. Then SEC1 uncompressed point and a sequence of big-endian
 * uint16 length + DER, leaf first, excluding the trust anchor. */
#define EFW_CHAIN_MAX 16384
struct identity {
    uint8_t fingerprint[32];
    uint8_t point[65];
    uint8_t chain[EFW_CHAIN_MAX];
};
/* TLS key commands use only the prefix ending before chain, with SHA-256
 * of the uncompressed point in place of the certificate fingerprint. */
int get_tls_key(struct identity *out, size_t *size);
int sign_tls(const uint8_t fingerprint[32], const uint8_t digest[32], uint8_t raw[64]);
#define EFW_DEVICE_MAX 2048
#define EFW_ROOT_MAX 2048
int get_enrollment_root(uint8_t der[EFW_ROOT_MAX], size_t *size);
#define EFW_CSR_MAX 2048
int get_device_csr(uint8_t der[EFW_CSR_MAX], size_t *size);
int get_identity(unsigned role, struct identity *out, size_t *size);
#define EFW_EVIDENCE_MAX 2048
int get_evidence(unsigned role, const uint8_t fingerprint[32],
                 uint8_t der[EFW_EVIDENCE_MAX], size_t *size);
int sign_digest(unsigned role, const uint8_t fingerprint[32],
                const uint8_t digest[32], uint8_t raw[64]);

static inline size_t chain_entry_size(const uint8_t *p)
{
    return ((size_t)p[0] << 8) | p[1];
}
#endif
