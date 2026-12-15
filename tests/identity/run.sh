#!/bin/bash
set -euo pipefail
source /src/dice/identity/prepare.sh
archive=/work/cache/optee-client-4.0.0.tar.gz
echo "bcdac9c3a9f2e93c64d114667cc6d1feddf9f978992cdc2d59745885f9bd8fbe  $archive" | sha256sum -c -
tar xzf "$archive"
python3 /src/dice/pkcs11/dispatch.py optee_client-4.0.0/libckteec/include/pkcs11.h >dispatch.inc
make -s -j8 -f /src/tests/identity/host.mk
./vectors
./deny
PYTHONPATH=/src/tests/pkcs11 python3 /src/tests/identity/enroll.py
