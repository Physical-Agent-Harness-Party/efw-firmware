#!/bin/bash
set -euo pipefail
src=/src/dice/pkcs11
test=/src/tests/pkcs11
work=$(mktemp -d "$TMPDIR/bridge.XXXXXXXX")
cd "$work"
archive=/work/cache/optee-client-4.0.0.tar.gz
echo "bcdac9c3a9f2e93c64d114667cc6d1feddf9f978992cdc2d59745885f9bd8fbe  $archive" | sha256sum -c -
tar xzf "$archive"
client=$work/optee_client-4.0.0
p11=$client/libckteec/include
python3 "$src/dispatch.py" "$p11/pkcs11.h" >dispatch.inc
opts=(-std=c11 -O2 -Wall -Werror -fPIC -fvisibility=hidden -pthread -I"$p11" -I. -I"$src")
tee=(-I"$client/libteec/include" -I"$client/libteec/src" -D_GNU_SOURCE -DDEBUGLEVEL_0
     '-DBINARY_PREFIX="dice"' "$client"/libteec/src/{tee_client_api,teec_trace}.c "$src/tee.c")
module=(-shared -Wl,-z,defs,-z,relro,-z,now "$src/module.c")
cross=/work/sdk/development/prebuilts/gcc/linux-x86/aarch64/gcc-arm-10.3-2021.07-x86_64-aarch64-none-linux-gnu/bin/aarch64-none-linux-gnu-
"${cross}gcc" "${opts[@]}" "${module[@]}" "${tee[@]}" -Wl,-Map=target.map -o efw-dice.so
"${cross}gcc" "${opts[@]}" "$src/certs.c" "${tee[@]}" -Wl,-Map=certs.map -o efw-dice-certs
for artifact in efw-dice.so efw-dice-certs; do
    "${cross}readelf" -h "$artifact" | grep AArch64
    "${cross}nm" "$artifact" >"$artifact.symbols"
    grep ' [tT] TEEC_InvokeCommand$' "$artifact.symbols"
done
"${cross}nm" -D --defined-only efw-dice.so | grep ' T C_GetFunctionList$'
if grep -E 'fixture|signatures|EVP_|PEM_|libcrypto' target.map certs.map *.symbols; then exit 1; fi
if [[ ${1:-} == runtime ]]; then
    cp efw-dice.so "$2/lib/"
    cp efw-dice-certs "$2/bin/"
    cp "$client/LICENSE" "$2/licenses/optee-client.txt"
    "${cross}gcc" "${opts[@]}" -I/src/dice -DBOUND_STATUS /src/dice/status.c "${tee[@]}" -o "$2/bin/efw-dice-status"
    "${cross}gcc" "${opts[@]}" -I/src/dice /src/dice/runtime/check.c "${tee[@]}" -o "$2/bin/efw-dice-denial"
    exit
fi
if [[ ${1:-} == target ]]; then
    cp efw-dice.so efw-dice-certs target.map certs.map "$2/"
    exit
fi
cc "${opts[@]}" -D_GNU_SOURCE -I"$client/libteec/include" "$test/session.c" -o session
./session
echo 'PASS TEEC client skips DeviceID for TLS key access, signing and enrollment requests'
cc "${opts[@]}" "${module[@]}" "${tee[@]}" -o absent.so
host=(-I/opt/ssl/include -L/opt/ssl/lib "$test/fixture.c" -lcrypto)
cc "${opts[@]}" "${module[@]}" "${host[@]}" -o fixture.so
cc "${opts[@]}" "$src/module.c" "$test/check.c" "${host[@]}" -o check
cc "${opts[@]}" "$src/certs.c" "${host[@]}" -o certs
cc "${opts[@]}" "$src/certs.c" "${tee[@]}" -o absent-certs
python3 "$test/interop.py"
