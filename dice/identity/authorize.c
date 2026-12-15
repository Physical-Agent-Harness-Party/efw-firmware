// SPDX-License-Identifier: BSD-2-Clause
#include "core.h"

/* For a physically controlled lab boot only. The dispatcher first fetches
 * the locked record from the measurement PTA. This cannot authenticate
 * replacement boot firmware while the BootROM trust anchor is absent. */
static int permitted(const struct inputs *in)
{
#ifdef EFW_LAB_IDENTITY
    size_t n = 0;
    return enrollment_root(&n) && n && valid_boot_record(in->record, in->authority);
#else
    (void)in;
    return 0;
#endif
}

int authorize_identity(const struct inputs *in)
{
    return permitted(in);
}

int authorize_enrollment(const struct inputs *in)
{
    return permitted(in);
}
