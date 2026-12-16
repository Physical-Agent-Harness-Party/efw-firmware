// SPDX-License-Identifier: BSD-2-Clause
#include "core.h"
#include <mbedtls/ecdsa.h>
#include <mbedtls/oid.h>
#include <mbedtls/sha256.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/x509_csr.h>

/* UUID-derived OID 2.25.59581949358681074320932904467845915357. */
#define EFW_OID "\x69\xd9\xd3\x88\xba\x83\x84\x8a\xa4\xab\xb9\xc6\xaa\x8f\xe4\xbc\xd2\xc5\x5d"
#define BINDING EFW_OID "\x01"
#define REQUIRE(condition) do { if (!(condition)) goto done; } while (0)
_Static_assert(DICE_ID_SIZE == 20 && DICE_CDI_SIZE == 32 && DICE_HASH_SIZE == 64,
               "Unexpected Open-DICE profile");

static int key_from_cdi(const uint8_t cdi[32], mbedtls_pk_context *key)
{
    uint8_t seed[32] = {0};
    int ok = DiceDeriveCdiPrivateKeySeed(NULL, cdi, seed) == kDiceResultOk &&
             SetupKeyPair(seed, key) == kDiceResultOk;
    DiceClearMemory(NULL, sizeof(seed), seed);
    return ok;
}

static int key_name(mbedtls_pk_context *key, char name[54])
{
    uint8_t id[20];
    if (GetIdFromKey(NULL, key, id) != kDiceResultOk)
        return 0;
    GetNameFromId(id, name);
    return 1;
}

int device_request(const uint8_t uds[32], uint8_t csr[EFW_CSR_MAX], size_t *n)
{
    mbedtls_x509write_csr req;
    mbedtls_pk_context key;
    char name[54];
    int ok = 0;
    *n = 0;
    mbedtls_pk_init(&key);
    mbedtls_x509write_csr_init(&req);
    REQUIRE(memcmp(uds, (uint8_t[32]){0}, 32) && key_from_cdi(uds, &key));
    REQUIRE(key_name(&key, name));
    REQUIRE(!mbedtls_x509write_csr_set_subject_name(&req, name));
    mbedtls_x509write_csr_set_key(&req, &key);
    mbedtls_x509write_csr_set_md_alg(&req, MBEDTLS_MD_SHA256);
    int len = mbedtls_x509write_csr_der(&req, csr, EFW_CSR_MAX, identity_random, NULL);
    REQUIRE(len > 0 && len <= EFW_CSR_MAX);
    memmove(csr, csr + EFW_CSR_MAX - len, len);
    *n = len;
    ok = 1;
done:
    mbedtls_x509write_csr_free(&req);
    mbedtls_pk_free(&key);
    return ok;
}

/* Only the root compiled into this TA can authorize enrollment.
 * A device certificate may come from untrusted storage. */
static int enrolled(const struct inputs *in, mbedtls_pk_context *key, const char name[54])
{
    size_t root_len = 0;
    const uint8_t *trusted = enrollment_root(&root_len);
    mbedtls_x509_crt root, device;
    uint32_t flags = 0;
    int ok = 0;
    mbedtls_x509_crt_init(&root);
    mbedtls_x509_crt_init(&device);
    REQUIRE(trusted && in->device && in->device_len && in->device_len <= CERT_MAX &&
            root_len && root_len <= CERT_MAX);
    REQUIRE(!mbedtls_x509_crt_parse_der(&root, trusted, root_len));
    REQUIRE(!mbedtls_x509_crt_parse_der(&device, in->device, in->device_len));
    REQUIRE(root.raw.len == root_len && device.raw.len == in->device_len);
    REQUIRE(root.ca_istrue && device.ca_istrue && device.max_pathlen == 2 &&
            device.key_usage == MBEDTLS_X509_KU_KEY_CERT_SIGN);
    REQUIRE(!device.subject.next && !MBEDTLS_OID_CMP(MBEDTLS_OID_AT_SERIAL_NUMBER,
                                                     &device.subject.oid));
    REQUIRE(device.subject.val.len == 40 && !memcmp(device.subject.val.p, name + 13, 40));
    REQUIRE(!mbedtls_pk_check_pair(&device.pk, key, identity_random, NULL));
    REQUIRE(!mbedtls_x509_crt_verify(&device, &root, NULL, NULL, &flags, NULL, NULL) && !flags);
    ok = 1;
done:
    mbedtls_x509_crt_free(&device);
    mbedtls_x509_crt_free(&root);
    return ok;
}

static int append(struct result *out, const uint8_t *der, size_t len)
{
    if (!len || len > CERT_MAX || out->size > sizeof(out->id) - len - 2)
        return 0;
    uint8_t *p = (uint8_t *)&out->id + out->size;
    p[0] = len >> 8;
    p[1] = len;
    memcpy(p + 2, der, len);
    out->size += len + 2;
    return 1;
}

/* The serial is a positive DER INTEGER. Keep ID bytes unchanged for the
 * subject and key identifiers. mbedTLS adds any necessary sign padding. */
int set_dice_serial(mbedtls_x509write_cert *crt, uint8_t *id, size_t size)
{
    while (size && !*id) {
        id++;
        size--;
    }
    if (!size || size > DICE_ID_SIZE || (size == DICE_ID_SIZE && (*id & 0x80)))
        return MBEDTLS_ERR_X509_BAD_INPUT_DATA;
    return mbedtls_x509write_crt_set_serial_raw(crt, id, size);
}

static int issue(struct result *out, mbedtls_pk_context *signer, const char *issuer,
                 mbedtls_pk_context *key, const char *subject, unsigned role)
{
    mbedtls_x509write_cert crt;
    uint8_t serial[20], buf[CERT_MAX];
    int ok = 0;
    mbedtls_x509write_crt_init(&crt);
    mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_issuer_key(&crt, signer);
    mbedtls_x509write_crt_set_subject_key(&crt, key);
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
    REQUIRE(GetIdFromKey(NULL, key, serial) == kDiceResultOk);
    if (!role)
        serial[0] ^= 0x40; /* separate from the canonical attestation cert */
    REQUIRE(!set_dice_serial(&crt, serial, sizeof(serial)));
    REQUIRE(!mbedtls_x509write_crt_set_issuer_name(&crt, issuer));
    REQUIRE(!mbedtls_x509write_crt_set_subject_name(&crt, subject));
    REQUIRE(!mbedtls_x509write_crt_set_validity(&crt, "20180322235959", "99991231235959"));
    REQUIRE(!mbedtls_x509write_crt_set_basic_constraints(&crt, !role, role ? -1 : 0));
    REQUIRE(!mbedtls_x509write_crt_set_key_usage(&crt, role ? MBEDTLS_X509_KU_DIGITAL_SIGNATURE :
                                                            MBEDTLS_X509_KU_KEY_CERT_SIGN));
    if (role) {
        static const uint8_t tls[] = "\x30\x0a\x06\x08" MBEDTLS_OID_CLIENT_AUTH;
        static const uint8_t challenge[] = "\x30\x16\x06\x14" EFW_OID "\x02";
        REQUIRE(!mbedtls_x509write_crt_set_extension(&crt, MBEDTLS_OID_EXTENDED_KEY_USAGE,
            MBEDTLS_OID_SIZE(MBEDTLS_OID_EXTENDED_KEY_USAGE), 0,
            role == EFW_TLS ? tls : challenge,
            role == EFW_TLS ? sizeof(tls)-1 : sizeof(challenge)-1));
    } else {
        uint8_t binding[34] = {4, 32};
        REQUIRE(!mbedtls_sha256(out->evidence, out->evidence_len, binding + 2, 0));
        REQUIRE(!mbedtls_x509write_crt_set_extension(&crt, BINDING,
                  sizeof(BINDING)-1, 0, binding, sizeof(binding)));
    }
    int len = mbedtls_x509write_crt_der(&crt, buf, sizeof(buf), identity_random, NULL);
    REQUIRE(len > 0 && len <= CERT_MAX);
    const uint8_t *der = buf + sizeof(buf) - len;
    REQUIRE(append(out, der, len));
    if (role)
        REQUIRE(!mbedtls_sha256(der, len, out->id.fingerprint, 0));
    ok = 1;
done:
    mbedtls_x509write_crt_free(&crt);
    return ok;
}

static int leaf_sign(mbedtls_ecp_keypair *key, const uint8_t *digest, uint8_t *raw)
{
    mbedtls_mpi r, s;
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    int ok = !mbedtls_ecdsa_sign_det_ext(&key->grp, &r, &s, &key->d, digest, 32,
                                         MBEDTLS_MD_SHA256, identity_random, NULL) &&
             !mbedtls_mpi_write_binary(&r, raw, 32) &&
             !mbedtls_mpi_write_binary(&s, raw + 32, 32);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    return ok;
}

int valid_boot_record(const uint8_t *record, const uint8_t *authority)
{
    static const uint8_t version_and_mode[8] = {1,0,0,0,1,0,0,0};
    return !memcmp(record, version_and_mode, sizeof(version_and_mode)) &&
           !memcmp(record + 12, (uint8_t[4]){0}, 4) &&
           memcmp(authority, (uint8_t[EFW_AUTH_SIZE]){0}, EFW_AUTH_SIZE);
}

static int inputs_for_boot(const struct inputs *in, DiceInputValues *values)
{
    static const char domain[] = "efw/dice/boot/v1";
    uint8_t code[sizeof(domain) + EFW_RECORD - EFW_PREFIX];
    if (!valid_boot_record(in->record, in->authority) || !memcmp(in->uds, (uint8_t[32]){0}, 32))
        return 0;
    memcpy(code, domain, sizeof(domain));
    memcpy(code + sizeof(domain), in->record + EFW_PREFIX, EFW_RECORD - EFW_PREFIX);
    memcpy(values->authority_hash, in->authority, 64);
    values->config_type = kDiceConfigTypeDescriptor;
    values->config_descriptor = in->record;
    values->config_descriptor_size = EFW_PREFIX;
    values->mode = kDiceModeNormal;
    return DiceHash(NULL, code, sizeof(code), values->code_hash) == kDiceResultOk;
}

static int run_leaf(const struct inputs *in, unsigned role, int key_only, struct result *out,
                    const uint8_t *fingerprint, const uint8_t *digest)
{
    static const char tls[] = "efw/dice/leaf/v1/tls";
    static const char challenge[] = "efw/dice/leaf/v1/challenge";
    const char *label = role == EFW_TLS ? tls : challenge;
    DiceInputValues v = {0};
    uint8_t attest[32] = {0}, seal[32] = {0}, seed[32] = {0};
    char device_dn[54], issuer_dn[54];
    mbedtls_pk_context device, issuer, leaf;
    int ok = 0;
    memset(out, 0, sizeof(*out));
    mbedtls_pk_init(&device);
    mbedtls_pk_init(&issuer);
    mbedtls_pk_init(&leaf);
    REQUIRE(role == EFW_TLS || role == EFW_CHALLENGE);
    REQUIRE(!!fingerprint == !!digest && inputs_for_boot(in, &v));
    if (key_only) {
        /* Identical CDIs without generating a DeviceID or any certificate. */
        REQUIRE(role == EFW_TLS);
        REQUIRE(DiceMainFlow(NULL, in->uds, in->uds, &v, 0, NULL, NULL,
                             attest, seal) == kDiceResultOk);
    } else {
        REQUIRE(key_from_cdi(in->uds, &device) && key_name(&device, device_dn));
        REQUIRE(enrolled(in, &device, device_dn));
        REQUIRE(DiceMainFlow(NULL, in->uds, in->uds, &v, sizeof(out->evidence),
            out->evidence, &out->evidence_len, attest, seal) == kDiceResultOk);
        REQUIRE(key_from_cdi(attest, &issuer) && key_name(&issuer, issuer_dn));
    }
    REQUIRE(DiceKdf(NULL, sizeof(seed), attest, sizeof(attest), v.authority_hash,
        sizeof(v.authority_hash), (const uint8_t *)label, strlen(label), seed) == kDiceResultOk);
    REQUIRE(SetupKeyPair(seed, &leaf) == kDiceResultOk);
    mbedtls_ecp_keypair *ec = mbedtls_pk_ec(leaf);
    size_t n = 0;
    REQUIRE(!mbedtls_ecp_point_write_binary(&ec->grp, &ec->Q, MBEDTLS_ECP_PF_UNCOMPRESSED,
        &n, out->id.point, sizeof(out->id.point)) && n == sizeof(out->id.point));
    out->size = offsetof(struct identity, chain);
    if (key_only) {
        REQUIRE(!mbedtls_sha256(out->id.point, n, out->id.fingerprint, 0));
    } else {
        REQUIRE(issue(out, &issuer, issuer_dn, &leaf,
                      role == EFW_TLS ? "CN=tls" : "CN=challenge", role));
        REQUIRE(issue(out, &device, device_dn, &issuer, issuer_dn, 0));
        REQUIRE(append(out, in->device, in->device_len));
    }
    if (digest) {
        REQUIRE(!memcmp(fingerprint, out->id.fingerprint, 32));
        REQUIRE(leaf_sign(ec, digest, out->signature));
    }
    ok = 1;
done:
    mbedtls_pk_free(&leaf);
    mbedtls_pk_free(&issuer);
    mbedtls_pk_free(&device);
    DiceClearMemory(NULL, sizeof(seed), seed);
    DiceClearMemory(NULL, sizeof(attest), attest);
    DiceClearMemory(NULL, sizeof(seal), seal);
    if (!ok)
        memset(out, 0, sizeof(*out));
    return ok;
}

int tls_key_run(const struct inputs *in, struct result *out,
                const uint8_t *fingerprint, const uint8_t *digest)
{
    return run_leaf(in, EFW_TLS, 1, out, fingerprint, digest);
}

int identity_run(const struct inputs *in, unsigned role, struct result *out,
                 const uint8_t *fingerprint, const uint8_t *digest)
{
    return run_leaf(in, role, 0, out, fingerprint, digest);
}
