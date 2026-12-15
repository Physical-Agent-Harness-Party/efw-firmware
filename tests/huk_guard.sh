#!/bin/bash
set -euo pipefail
cd "$TMPDIR"
os=/work/cache/optee-os-4.11.0.tar.gz
echo "654e430edd7d231fb673a4f2984449af45bc54b16c4652d49137c735b34eaa56  $os" | sha256sum -c -
platform=core/arch/arm/plat-rockchip/platform_rk3588.c
for policy in readonly huk-only factory; do
    tar xzf "$os" --strip-components=1 --wildcards "*/$platform" \
        '*/core/drivers/rockchip_otp.c' '*/core/arch/arm/tee/entry_fast.c'
    python3 -I /src/dice/upstream.py "$policy"
    sed -n '/^#define EFW_HUK_ONLY/p; /^_Static_assert(ROCKCHIP_OTP_HUK_INDEX/,/^#ifdef CFG_WITH_SOFTWARE_PRNG/{ /^#ifdef CFG_WITH_SOFTWARE_PRNG/!p; }' "$platform" >patched.h
    flags=()
    if [[ $policy == factory ]]; then
        sed -i '/^#include/d' patched.h
        flags=(-DFACTORY_TEST -lcrypto)
    fi
    gcc -std=c11 -O2 -I. /src/tests/huk_guard.c "${flags[@]}" -o model
    ./model
    echo "PASS patched OP-TEE HUK handling ($policy)"
done
