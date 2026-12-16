#!/bin/bash
set -euo pipefail
if [[ ${3:-} == --configured ]]; then
    cat >"$TMPDIR/root.der"
fi
source /src/dice/identity/prepare.sh
if [[ ${3:-} == --configured ]]; then
    python3 -I /src/dice/identity/anchor.py --configured <root.der
else
    python3 -I /src/dice/identity/anchor.py
fi
if [[ ${4:-} == --lab-identity ]]; then
    [[ $2 == early && ( $3 == --unconfigured || ( $3 == --configured && -s root.der ) ) ]]
    echo 'cflags-authorize.c-y += -DEFW_LAB_IDENTITY' >>identity/sub.mk
    echo 'cflags-uds.c-y += -DEFW_LAB_IDENTITY' >>identity/sub.mk
    echo 'WARNING lab identity assumes trusted early firmware'
fi
cross=/work/sdk/development/prebuilts/gcc/linux-x86/aarch64/gcc-arm-10.3-2021.07-x86_64-aarch64-none-linux-gnu/bin/aarch64-none-linux-gnu-
openssl genrsa -out ta.key 2048
openssl rsa -in ta.key -pubout -out ta.pub
make -s -j8 -C os ta_dev_kit TA_PUBLIC_KEY="$PWD/ta.pub" PLATFORM=rockchip-rk3588 \
    CROSS_COMPILE64="$cross" CFG_ARM64_core=y CFG_USER_TA_TARGETS=ta_arm64 \
    CFG_RK_SECURE_BOOT=n CFG_RPMB_FS=n CFG_RPMB_WRITE_KEY=n CFG_REE_FS=n O="$PWD/kit"
make -s -C identity TA_SIGN_KEY="$PWD/ta.key" O="$PWD/obj" CROSS_COMPILE="$cross" \
    TA_DEV_KIT_DIR="$PWD/kit/export-ta_arm64"
elf=obj/2cd310e8-1841-4915-b98c-a87e4794a2dd.elf
"${cross}nm" "$elf" >symbols
for symbol in DiceMainFlow identity_run read_locked_boot derive_uds enrollment_root device_request authorize_enrollment authorize_identity authorize_tls_key TA_InvokeCommandEntryPoint; do
    grep " T $symbol$" symbols
done
if grep -E 'fixture|host_inputs|rockchip_otp_write|rpmb' symbols; then exit 1; fi
for gate in identity enrollment tls_key; do
    "${cross}objdump" -d --disassemble="authorize_$gate" "$elf" >"$gate.asm"
    cat "$gate.asm"
    if [[ ${4:-} == --lab-identity ]]; then
        grep -Eq '(^|[[:space:]])(b|bl)[[:space:]]' "$gate.asm"
        continue
    fi
    test "$(awk '/^[[:space:]]*[0-9a-f]+:/ {print $2}' "$gate.asm" | xargs)" = "52800000 d65f03c0"
done
cp identity.asm "$1/gate.asm"
cp obj/*.ta symbols enrollment.asm tls_key.asm "$1/"
if [[ ${2:-} == early ]]; then
    cp obj/*.stripped.elf "$1/"
fi
