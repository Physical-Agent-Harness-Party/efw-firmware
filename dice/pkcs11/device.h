/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef EFW_DEVICE_H
#define EFW_DEVICE_H
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "identity.h"

/* Public, untrusted DER only. The TA validates the snapshot against its
 * own trust anchor and the derived DeviceID key for enrolled operations. */
static inline int read_device_cert(const char *path, uint8_t der[EFW_DEVICE_MAX], size_t *size)
{
    struct stat st;
    *size = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW | O_NOCTTY);
    if (fd < 0)
        return errno == ENOENT;
    int ok = 0;
    size_t used = 0;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > EFW_DEVICE_MAX)
        goto done;
    while (used < (size_t)st.st_size) {
        ssize_t n = read(fd, der + used, (size_t)st.st_size - used);
        if (n <= 0)
            goto done;
        used += (size_t)n;
    }
    uint8_t extra;
    if (read(fd, &extra, 1) == 0) {
        *size = used;
        ok = 1;
    }
done:
    close(fd);
    return ok;
}
#endif
