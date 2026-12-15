#!/bin/bash
set -euo pipefail
work=$(mktemp -d "$TMPDIR/probe.XXXXXXXX")
sdk=/work/sdk/development

cross=$sdk/prebuilts/gcc/linux-x86/aarch64/gcc-arm-10.3-2021.07-x86_64-aarch64-none-linux-gnu/bin/aarch64-none-linux-gnu-
out=$1
mkdir -p "$out/optee_armtz"
os=/work/cache/optee-os-4.9.0.tar.gz
echo "745d166b6ac45e862c4a179c613d73a0b7c81270cb175dcbdfee6ae711515a56  $os" | sha256sum -c -
mkdir "$work/os"
tar xzf "$os" --strip-components=1 -C "$work/os"
cd "$work/os"
policy=$2
options=()
symbol=rockchip_otp_write_secure
if [[ $policy == readonly ]]; then
    options=(CFG_CORE_DYN_SHM=n CFG_EXTERNAL_DT=n)
    symbol=tee_otp_get_hw_unique_key
fi
python3 /probe/upstream.py "$policy"
# Per-build lab signing identity. Only the public component enters BL32.
keydir=$(mktemp -d /dev/shm/ta.XXXXXXXX)
trap 'rm -rf -- "$keydir"' EXIT
openssl genrsa -out "$keydir/ta.pem" 2048
openssl rsa -in "$keydir/ta.pem" -pubout -out "$keydir/public.pem"
make -s -j8 TA_PUBLIC_KEY="$keydir/public.pem" PLATFORM=rockchip-rk3588 CROSS_COMPILE64="$cross" CFG_ARM64_core=y \
    CFG_TZDRAM_START=0x08400000 CFG_TZDRAM_SIZE=0x00e00000 \
    CFG_SHMEM_START=0x09200000 CFG_SHMEM_SIZE=0x00200000 \
    CFG_USER_TA_TARGETS=ta_arm64 CFG_RK_SECURE_BOOT=n CFG_RPMB_FS=n \
    CFG_RPMB_ANNOUNCE_PROBE_CAP=n CFG_RPMB_WRITE_KEY=n CFG_REE_FS_INTEGRITY_RPMB=n CFG_REE_FS=n \
    CFG_SYSTEM_PTA=y "${options[@]}" O="$work/bl32"
"${cross}nm" "$work/bl32/core/tee.elf" >"$work/symbols"
"${cross}objdump" -d --disassemble="$symbol" "$work/bl32/core/tee.elf" >"$out/otp-policy.asm"
LC_ALL=C "${cross}readelf" -lW "$work/bl32/core/tee.elf" >"$out/segments.txt"
python3 /probe/check.py "$work/bl32/conf.mk" "$work/symbols" "$work/bl32/core/tee.map" \
    "$out/segments.txt" "$work/bl32/core/tee-raw.bin" "$policy"
printf '%s\n' "$policy" >"$out/otp-policy"
cp "$work/bl32/core/tee-raw.bin" "$work/bl32/conf.mk" "$out/"
cp -r /probe/ta "$work/"
make -C "$work/ta" TA_SIGN_KEY="$keydir/ta.pem" O="$work/obj" CROSS_COMPILE="$cross" \
    TA_DEV_KIT_DIR="$work/bl32/export-ta_arm64"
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
