#!/bin/bash
set -euo pipefail
work=$(mktemp -d "$TMPDIR/probe.XXXXXXXX")
sdk=/work/sdk/development
vendor=$sdk/external/security/rk_tee_user/v2
cross=$sdk/prebuilts/gcc/linux-x86/aarch64/gcc-arm-10.3-2021.07-x86_64-aarch64-none-linux-gnu/bin/aarch64-none-linux-gnu-
out=$1
mkdir -p "$out/optee_armtz"
cp -r /probe/ta "$work/"
cp "$vendor"/ta/rk_public_api/rk_derive_key_api.{c,h} "$work/ta/"
make -C "$work/ta" O="$work/obj" CROSS_COMPILE="$cross" \
    TA_DEV_KIT_DIR="$vendor/export-ta_arm64"
cp "$work"/obj/*.ta "$out/optee_armtz/"

archive=/work/cache/optee-client-4.0.0.tar.gz
echo "bcdac9c3a9f2e93c64d114667cc6d1feddf9f978992cdc2d59745885f9bd8fbe  $archive" | sha256sum -c -
tar xzf "$archive" -C "$work"
cd "$work/optee_client-4.0.0"
# Only TA loading and shared-memory RPCs. Never compile storage or RPMB handlers.
sed -i '/^static uint32_t process_rpmb(/,/^}/d
    /case OPTEE_MSG_RPC_CMD_FS:/,/case OPTEE_MSG_RPC_CMD_SHM_ALLOC:/{ /SHM_ALLOC/!d; }
    /case OPTEE_MSG_RPC_CMD_GPROF:/,/default:/{ /default:/!d; }' tee-supplicant/src/tee_supplicant.c
common=(-O2 -static -pthread -Ilibteec/include -Ilibteec/src -DDEBUGLEVEL_0
        '-DBINARY_PREFIX="probe"' libteec/src/{tee_client_api,teec_trace}.c)
"${cross}gcc" "${common[@]}" -D_GNU_SOURCE /probe/client.c -o "$out/probe"
"${cross}gcc" "${common[@]}" -D_GNU_SOURCE -Itee-supplicant/src '-DTEEC_LOAD_PATH="."' \
    '-DTEE_FS_PARENT_PATH="."' tee-supplicant/src/{tee_supplicant,teec_ta_load}.c -o "$out/supplicant"
