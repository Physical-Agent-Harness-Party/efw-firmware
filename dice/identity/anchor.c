// SPDX-License-Identifier: BSD-2-Clause
#include "core.h"
#include "anchor.h"

const uint8_t *enrollment_root(size_t *size)
{
    *size = sizeof(anchor) - ROOT_OFFSET;
    return *size ? anchor + ROOT_OFFSET : NULL;
}
