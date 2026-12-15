/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef EFW_CHAIN_H
#define EFW_CHAIN_H
#include "identity.h"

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
        if (n < 3 || n > size - pos - 2 || entry[2] != 0x30)
            return 0;
        size_t len = entry[3], header = 2;
        if (len == 0x81) {
            len = entry[4];
            if (len < 128)
                return 0;
            header++;
        } else if (len == 0x82 && n >= 5) {
            len = chain_entry_size(entry + 4);
            if (len < 256)
                return 0;
            header += 2;
        } else if (len >= 128) {
            return 0;
        }
        if (header + len != n)
            return 0;
        pos += n + 2;
    }
    return count >= 2;
}
#endif
