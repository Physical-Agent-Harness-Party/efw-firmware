// Offline tests only. The test UDS, authority and enrollment are in tmpfs.
#include <stdio.h>
#include <tee_internal_api.h>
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
    return read_file("uds", in->uds, 32) == 32;
}

TEE_Result fixture_status(TEE_Param *p)
{
    uint8_t *reply = p[1].memref.buffer;
    if (read_file("record", reply, EFW_RECORD) != EFW_RECORD ||
        read_file("authority", reply + EFW_RECORD, EFW_AUTH_SIZE) != EFW_AUTH_SIZE)
        return TEE_ERROR_ACCESS_DENIED;
    const char *fault = getenv("EFW_TEST_STATUS");
    if (!fault)
        return TEE_SUCCESS;
    if (!strcmp(fault, "invoke"))
        return TEE_ERROR_NOT_SUPPORTED;
    if (!strcmp(fault, "pending"))
        p[0].value.a = EFW_PENDING;
    if (!strcmp(fault, "disabled"))
        p[0].value.a = EFW_DISABLED;
    if (!strcmp(fault, "reserved"))
        p[0].value.b = 1;
    if (!strcmp(fault, "unbound"))
        p[1].memref.size = EFW_RECORD;
    if (!strcmp(fault, "oversize"))
        p[1].memref.size++;
    return TEE_SUCCESS;
}

#ifdef HOST_TOOL
static int execute(unsigned role, struct result *out, const uint8_t *fp, const uint8_t *digest)
{
    struct inputs in = {0};
    int rc = read_locked_boot(&in) && authorize_identity(&in) &&
             identity_run(&in, role, out, fp, digest);
    DiceClearMemory(NULL, sizeof(in), &in);
    return rc;
}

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
