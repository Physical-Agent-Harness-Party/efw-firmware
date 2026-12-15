// Offline tests only. The test UDS, authority and enrollment are in tmpfs.
#include <stdio.h>
#include <sys/random.h>
#include "core.h"

int identity_random(void *ctx, unsigned char *buf, size_t len)
{
    return getrandom(buf, len, 0) == (ssize_t)len ? 0 : -1;
}

static size_t read_file(const char *name, void *buf, size_t max)
{
    FILE *file = fopen(name, "rb");
    if (!file)
        return 0;
    size_t n = fread(buf, 1, max, file);
    int ok = fgetc(file) == EOF && !ferror(file);
    fclose(file);
    return ok ? n : 0;
}

int authorize_identity(struct inputs *in)
{
    static _Thread_local uint8_t device[CERT_MAX], root[CERT_MAX];
    in->root = root;
    in->device = device;
    in->root_len = read_file("root.der", root, sizeof(root));
    in->device_len = read_file("device.der", device, sizeof(device));
    return read_file("uds", in->uds, 32) == 32 &&
           read_file("record", in->record, EFW_RECORD) == EFW_RECORD &&
           read_file("authority", in->authority, 64) == 64;
}

static int execute(unsigned role, struct result *out, const uint8_t *fp, const uint8_t *digest)
{
    struct inputs in = {0};
    int rc = authorize_identity(&in) && identity_run(&in, role, out, fp, digest);
    DiceClearMemory(NULL, sizeof(in), &in);
    return rc;
}

int get_identity(unsigned role, struct identity *out, size_t *size)
{
    struct result r;
    if (!execute(role, &r, NULL, NULL))
        return 0;
    *out = r.id;
    *size = r.size;
    return 1;
}

int sign_digest(unsigned role, const uint8_t fingerprint[32],
                const uint8_t digest[32], uint8_t raw[64])
{
    struct result r;
    if (!execute(role, &r, fingerprint, digest))
        return 0;
    memcpy(raw, r.signature, 64);
    return 1;
}

#ifdef HOST_TOOL
int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    if (!strcmp(argv[1], "csr")) {
        uint8_t uds[32], csr[CERT_MAX];
        size_t n = 0;
        int ok = read_file("uds", uds, sizeof(uds)) == 32 && device_request(uds, csr, &n);
        DiceClearMemory(NULL, sizeof(uds), uds);
        return !ok || fwrite(csr, 1, n, stdout) != n;
    }
    struct result r;
    if (!execute(EFW_TLS, &r, NULL, NULL))
        return 1;
    if (!strcmp(argv[1], "stale")) {
        uint8_t wrong[32], digest[32] = {0};
        memcpy(wrong, r.id.fingerprint, 32);
        wrong[0] ^= 1;
        return execute(EFW_TLS, &r, wrong, digest) || r.size || r.evidence_len ||
            memcmp(r.signature, (uint8_t[64]){0}, 64);
    }
    return fwrite(r.evidence, 1, r.evidence_len, stdout) != r.evidence_len;
}
#endif
