// Test executable and host test module only. No provisioned key material.
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include "identity.h"

static const char *name(unsigned role)
{
    return role == EFW_TLS ? "tls" : "challenge";
}

static EVP_PKEY *read_key(OSSL_LIB_CTX *ctx, unsigned role)
{
    char path[40];
    snprintf(path, sizeof(path), "%s.key", name(role));
    FILE *in = fopen(path, "r");
    if (!in)
        return NULL;
    EVP_PKEY *key = PEM_read_PrivateKey_ex(in, NULL, NULL, NULL, ctx, NULL);
    fclose(in);
    return key;
}

static size_t entry(uint8_t *out, const char *label)
{
    char path[40];
    snprintf(path, sizeof(path), "%s.der", label);
    FILE *in = fopen(path, "rb");
    if (!in)
        return 0;
    size_t n = fread(out + 2, 1, 4096, in);
    int ok = feof(in);
    fclose(in);
    if (!ok || !n)
        return 0;
    out[0] = n >> 8;
    out[1] = n;
    return n + 2;
}

static int public_point(unsigned role, struct identity *id, const uint8_t *der, size_t len)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    if (!ctx)
        return 0;
    EVP_PKEY *key = read_key(ctx, role);
    size_t n = 0;
    int ok = key && EVP_PKEY_get_octet_string_param(key, "pub", id->point, 65, &n) &&
             n == 65 && EVP_Q_digest(ctx, "SHA256", NULL, der ? der : id->point,
                                     der ? len : n, id->fingerprint, NULL);
    EVP_PKEY_free(key);
    OSSL_LIB_CTX_free(ctx);
    return ok;
}

int get_tls_key(struct identity *id, size_t *size)
{
    *size = offsetof(struct identity, chain);
    return public_point(EFW_TLS, id, NULL, 0);
}

int mismatched_point;

int get_identity(unsigned role, struct identity *id, size_t *size)
{
    if (role != EFW_TLS && role != EFW_CHALLENGE)
        return 0;
    size_t a = entry(id->chain, name(role));
    size_t b = entry(id->chain + a, "issuer");
    if (!a || !b || !public_point(role, id, id->chain + 2, a - 2))
        return 0;
    if (mismatched_point && role == EFW_TLS)
        id->point[1] ^= 1;
    *size = offsetof(struct identity, chain) + a + b;
    return 1;
}

unsigned signatures;

static int fixture_sign(unsigned role, const uint8_t digest[32], uint8_t raw[64])
{
    ++signatures;
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    if (!ctx)
        return 0;
    EVP_PKEY *key = read_key(ctx, role);
    EVP_PKEY_CTX *sign = key ? EVP_PKEY_CTX_new_from_pkey(ctx, key, NULL) : NULL;
    unsigned char der[80];
    const unsigned char *p = der;
    size_t n = sizeof(der);
    int ok = sign && EVP_PKEY_sign_init(sign) > 0 &&
             EVP_PKEY_sign(sign, der, &n, digest, 32) > 0;
    ECDSA_SIG *sig = ok ? d2i_ECDSA_SIG(NULL, &p, n) : NULL;
    ok = sig && BN_bn2binpad(ECDSA_SIG_get0_r(sig), raw, 32) == 32 &&
         BN_bn2binpad(ECDSA_SIG_get0_s(sig), raw + 32, 32) == 32;
    ECDSA_SIG_free(sig);
    EVP_PKEY_CTX_free(sign);
    EVP_PKEY_free(key);
    OSSL_LIB_CTX_free(ctx);
    return ok;
}

int sign_tls(const uint8_t fingerprint[32], const uint8_t digest[32], uint8_t raw[64])
{
    struct identity id;
    size_t size;
    return get_tls_key(&id, &size) && !memcmp(id.fingerprint, fingerprint, 32) &&
           fixture_sign(EFW_TLS, digest, raw);
}

int sign_digest(unsigned role, const uint8_t fingerprint[32],
                const uint8_t digest[32], uint8_t raw[64])
{
    struct identity id;
    size_t size;
    return get_identity(role, &id, &size) && !memcmp(id.fingerprint, fingerprint, 32) &&
           fixture_sign(role, digest, raw);
}

/* The generic PKCS#11 fixture has no DICE attestation. */
int get_evidence(unsigned role, const uint8_t fingerprint[32],
                 uint8_t der[EFW_EVIDENCE_MAX], size_t *size)
{
    (void)role;
    (void)fingerprint;
    (void)der;
    *size = 0;
    return 0;
}

int get_device_csr(uint8_t der[EFW_CSR_MAX], size_t *size)
{
    (void)der;
    *size = 0;
    return 0;
}

int get_enrollment_root(uint8_t der[EFW_ROOT_MAX], size_t *size)
{
    (void)der;
    *size = 0;
    return 0;
}
