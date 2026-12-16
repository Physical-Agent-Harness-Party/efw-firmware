/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef EFW_CHAIN_H
#define EFW_CHAIN_H
#include "identity.h"

/* Read a definite-length DER field within its enclosing object. */
static inline const uint8_t *der_field(const uint8_t *p, const uint8_t *end,
                                       uint8_t tag, const uint8_t **next)
{
    if (end - p < 2 || *p++ != tag)
        return NULL;
    size_t n = *p++;
    if (n == 0x81) {
        if (p == end || *p < 128)
            return NULL;
        n = *p++;
    } else if (n == 0x82) {
        if (end - p < 2 || !*p)
            return NULL;
        n = chain_entry_size(p);
        p += 2;
    } else if (n >= 128) {
        return NULL;
    }
    if (n > (size_t)(end - p))
        return NULL;
    *next = p + n;
    return p;
}

/* CKA_SUBJECT is the encoded Name, including its SEQUENCE header. */
static inline const uint8_t *cert_subject(const uint8_t *entry, size_t *size)
{
    const uint8_t *p = entry + 2, *end = p + chain_entry_size(entry);
    const uint8_t *next;
    p = der_field(p, end, 0x30, &next);
    if (!p || next != end || !(p = der_field(p, end, 0x30, &end)))
        return NULL;
    if (p < end && *p == 0xa0 && !der_field(p, end, 0xa0, &p))
        return NULL;
    /* Serial number, signature algorithm, issuer and validity. */
    if (!der_field(p, end, 0x02, &p))
        return NULL;
    for (unsigned i = 0; i < 3; i++)
        if (!der_field(p, end, 0x30, &p))
            return NULL;
    if (!der_field(p, end, 0x30, &next))
        return NULL;
    *size = next - p;
    return p;
}

/* Check the framing, including the outer DER SEQUENCE lengths. X.509 trust
 * and certificate policy must be checked by the relying party. */
static inline int valid_chain(const struct identity *id, size_t size)
{
    size_t pos = offsetof(struct identity, chain);
    if (size > sizeof(*id) || size <= pos || id->point[0] != 4)
        return 0;
    unsigned count = 0;
    while (pos < size) {
        if (size - pos < 5 || ++count > 8)
            return 0;
        const uint8_t *entry = (const uint8_t *)id + pos;
        size_t n = chain_entry_size(entry);
        const uint8_t *next;
        if (n < 3 || n > size - pos - 2 ||
            !der_field(entry + 2, entry + 2 + n, 0x30, &next) ||
            next != entry + 2 + n)
            return 0;
        pos += n + 2;
    }
    return count >= 2;
}
#endif
