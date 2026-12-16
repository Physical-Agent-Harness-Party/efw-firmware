#!/bin/bash
set -euo pipefail
source /src/dice/identity/prepare.sh
archive=/work/cache/optee-client-4.0.0.tar.gz
echo "bcdac9c3a9f2e93c64d114667cc6d1feddf9f978992cdc2d59745885f9bd8fbe  $archive" | sha256sum -c -
tar xzf "$archive"
python3 /src/dice/pkcs11/dispatch.py optee_client-4.0.0/libckteec/include/pkcs11.h >dispatch.inc
PYTHONPATH=/src/tests/pkcs11 python3 /src/tests/identity/roots.py
python3 -I /src/dice/identity/anchor.py --configured <root.der
make -s -j8 -f /src/tests/identity/host.mk
./vectors
EFW_TEST_UDS=forbidden ./deny
for fault in open invoke short long; do EFW_TEST_UDS="$fault" ./deny; done
echo "PASS rejected system PTA results cleared"
PYTHONPATH=/src/tests/pkcs11:/src/dice python3 /src/tests/identity/enroll.py
python3 /src/tests/identity/issuer.py
# Reuse valid enrollment inputs but link without a configured trust anchor.
./core-certs tls leaf | openssl x509 -noout -pubkey >expected.pub
python3 -I /src/dice/identity/anchor.py
make -s -f /src/tests/identity/host.mk -W identity/anchor.c core-certs core.so
rc=0
./core-certs tls leaf >unexpected.pem || rc=$?
test "$rc" -eq 1 && test ! -s unexpected.pem || exit 1
echo 'PASS no DICE certificate without an embedded enrollment root'
rc=0
./core-certs device root >unexpected.der || rc=$?
test "$rc" -eq 1 && test ! -s unexpected.der || exit 1
echo 'PASS unconfigured root returns item-not-found without output'
mv device.der previous.der
PYTHONPATH=/src/tests/pkcs11 python3 /src/tests/identity/key_only.py
