// SPDX-License-Identifier: BSD-2-Clause
#include <stdio.h>
#include <string.h>
#include "chain.h"

static void pem(const uint8_t *der, size_t n)
{
    const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    puts("-----BEGIN CERTIFICATE-----");
    for (size_t i = 0; i < n; i += 3) {
        unsigned bits = der[i] << 16;
        if (i + 1 < n)
            bits |= der[i + 1] << 8;
        if (i + 2 < n)
            bits |= der[i + 2];
        putchar(alphabet[bits >> 18]);
        putchar(alphabet[(bits >> 12) & 63]);
        putchar(i + 1 < n ? alphabet[(bits >> 6) & 63] : '=');
        putchar(i + 2 < n ? alphabet[bits & 63] : '=');
        if ((i + 3) % 48 == 0 || i + 3 >= n)
            putchar('\n');
    }
    puts("-----END CERTIFICATE-----");
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "device") && !strcmp(argv[2], "root")) {
        uint8_t der[EFW_ROOT_MAX];
        size_t len = 0;
        if (!get_enrollment_root(der, &len) || !len || len > sizeof(der)) {
            fputs("DICE enrollment root unavailable\n", stderr);
            return 1;
        }
        return fwrite(der, 1, len, stdout) != len || fflush(stdout) || ferror(stdout);
    }
    if (argc == 3 && !strcmp(argv[1], "device") && !strcmp(argv[2], "csr")) {
        uint8_t der[EFW_CSR_MAX];
        size_t len = 0;
        if (!get_device_csr(der, &len) || !len || len > sizeof(der)) {
            fputs("DICE enrollment request unavailable\n", stderr);
            return 1;
        }
        return fwrite(der, 1, len, stdout) != len || fflush(stdout) || ferror(stdout);
    }
    if (argc != 3 || (strcmp(argv[1], "tls") && strcmp(argv[1], "challenge")) ||
        (strcmp(argv[2], "leaf") && strcmp(argv[2], "intermediates") && strcmp(argv[2], "evidence"))) {
        fputs("Usage: efw-dice-certs device csr|root\n       efw-dice-certs tls|challenge leaf|intermediates|evidence\n", stderr);
        return 2;
    }
    struct identity id;
    unsigned role = !strcmp(argv[1], "tls") ? EFW_TLS : EFW_CHALLENGE;
    size_t size = 0;
    if (!get_identity(role, &id, &size) || !valid_chain(&id, size)) {
        fputs("DICE identity unavailable or malformed\n", stderr);
        return 1;
    }
    if (!strcmp(argv[2], "evidence")) {
        uint8_t der[EFW_EVIDENCE_MAX];
        if (!get_evidence(role, id.fingerprint, der, &size) || !size || size > sizeof(der)) {
            fputs("DICE evidence unavailable\n", stderr);
            return 1;
        }
        return fwrite(der, 1, size, stdout) != size || fflush(stdout) || ferror(stdout);
    }
    int leaf = !strcmp(argv[2], "leaf");
    size -= offsetof(struct identity, chain);
    for (size_t i = 0; i < size;) {
        size_t n = chain_entry_size(id.chain + i);
        if ((i == 0) == leaf)
            pem(id.chain + i + 2, n);
        i += n + 2;
    }
    return fflush(stdout) || ferror(stdout);
}
