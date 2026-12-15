// SPDX-License-Identifier: BSD-2-Clause
#include "core.h"

/* No HUK-backed enrollment or authenticated boot-phase boundary yet.
 * The offline TA has no provisioning, development seed or bypass command. */
int authorize_identity(struct inputs *in)
{
    (void)in;
    return 0;
}

/* A valid boot record alone never authorizes a DeviceID request. */
int authorize_enrollment(struct inputs *in)
{
    (void)in;
    return 0;
}
