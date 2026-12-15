#!/bin/bash
set -euo pipefail
work=$(mktemp -d "$TMPDIR/probe.XXXXXXXX")
sdk=/work/sdk/development

cross=$sdk/prebuilts/gcc/linux-x86/aarch64/gcc-arm-10.3-2021.07-x86_64-aarch64-none-linux-gnu/bin/aarch64-none-linux-gnu-
out=$1
mkdir -p "$out/optee_armtz"
os=/work/cache/optee-os-4.11.0.tar.gz
echo "654e430edd7d231fb673a4f2984449af45bc54b16c4652d49137c735b34eaa56  $os" | sha256sum -c -
mkdir "$work/os"
tar xzf "$os" --strip-components=1 -C "$work/os"
cd "$work/os"
policy=$2
options=()
symbol=rockchip_otp_write_secure
if [[ $policy == readonly || $policy == factory ]]; then
    options=(CFG_CORE_DYN_SHM=n CFG_EXTERNAL_DT=n)
    if [[ ${5:-} == early ]]; then
        [[ -n $4 ]]
        options+=(EARLY_TA_PATHS=/early/2cd310e8-1841-4915-b98c-a87e4794a2dd.stripped.elf CFG_EARLY_TA_COMPRESS=n)
    fi
    if [[ $policy == readonly ]]; then symbol=tee_otp_get_hw_unique_key; fi
    platform=core/arch/arm/plat-rockchip
    if [[ $policy == factory ]]; then
        [[ -n $4 && -z ${5:-} && ${6:-} =~ ^[a-f0-9]{64}$ ]]
        python3 -I /probe/factory_pin.py "$6" "$platform/factory_pin.h"
    fi
    python3 -I /probe/measure.py "$3" "$out" "$4"
    cp "$out/expected.h" /probe/measure.{c,h} "$platform/"
    echo 'srcs-y += measure.c' >>"$platform/sub.mk"
fi
python3 /probe/upstream.py "$policy"
# Per-build lab signing identity. Only the public component enters BL32.
keydir=$(mktemp -d /dev/shm/ta.XXXXXXXX)
trap 'rm -rf -- "$keydir"' EXIT
openssl genrsa -out "$keydir/ta.pem" 2048
openssl rsa -in "$keydir/ta.pem" -pubout -out "$keydir/public.pem"
make -s -j8 TA_PUBLIC_KEY="$keydir/public.pem" PLATFORM=rockchip-rk3588 CROSS_COMPILE64="$cross" CFG_ARM64_core=y CFG_EARLY_CONSOLE=y \
    CFG_TZDRAM_START=0x08400000 CFG_TZDRAM_SIZE=0x00e00000 \
    CFG_SHMEM_START=0x09200000 CFG_SHMEM_SIZE=0x00200000 \
    CFG_USER_TA_TARGETS=ta_arm64 CFG_RK_SECURE_BOOT=n CFG_RPMB_FS=n \
    CFG_RPMB_ANNOUNCE_PROBE_CAP=n CFG_RPMB_WRITE_KEY=n CFG_REE_FS_INTEGRITY_RPMB=n CFG_REE_FS=n \
    CFG_SYSTEM_PTA=y "${options[@]}" O="$work/bl32"
"${cross}nm" "$work/bl32/core/tee.elf" >"$work/symbols"
"${cross}objdump" -d --disassemble="$symbol" "$work/bl32/core/tee.elf" >"$out/otp-policy.asm"
for fn in plat_init_soft_prng platform_secure_ddr_region efw_factory_boot tee_otp_get_hw_unique_key; do
    "${cross}objdump" -d --disassemble="$fn" "$work/bl32/core/tee.elf"
done >"$out/platform.asm"
LC_ALL=C "${cross}readelf" -lW "$work/bl32/core/tee.elf" >"$out/segments.txt"
python3 /probe/check.py "$work/bl32/conf.mk" "$work/symbols" "$work/bl32/core/tee.map" \
    "$out/segments.txt" "$work/bl32/core/tee-raw.bin" "$policy"
printf '%s\n' "$policy" >"$out/otp-policy"
cp "$work/bl32/core/tee-raw.bin" "$work/bl32/conf.mk" "$out/"
cp -r /probe/ta "$work/"
make -C "$work/ta" TA_SIGN_KEY="$keydir/ta.pem" O="$work/obj" CROSS_COMPILE="$cross" \
    TA_DEV_KIT_DIR="$work/bl32/export-ta_arm64"
cp "$work"/obj/*.ta "$out/optee_armtz/"

/bin/bash /probe/build-client.sh "$out"
