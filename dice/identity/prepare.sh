#!/bin/bash
set -euo pipefail
cd "$TMPDIR"
mkdir os upstream
cache=/work/cache
os=$cache/optee-os-4.11.0.tar.gz
od=$cache/open-dice-80f45039f6a788fb979f8fb9791119bf390308d2.tar.gz
echo "654e430edd7d231fb673a4f2984449af45bc54b16c4652d49137c735b34eaa56  $os" | sha256sum -c -
echo "1efcccc688bd15303e002524911f021bbfb190b73736b59023f5e6ad7640e257  $od" | sha256sum -c -
tar xzf "$os" --strip-components=1 -C os
tar xzf "$od" --strip-components=1 -C upstream
python3 /src/dice/identity/prepare.py
