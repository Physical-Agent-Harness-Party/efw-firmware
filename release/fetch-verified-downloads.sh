#!/bin/bash
# Populate only the four profile-06 downloads missing from the vendor archive.
set -eu -o pipefail
repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
dest=${1:?usage: fetch-verified-downloads.sh NEW_CACHE_DIRECTORY}
umask 077
mkdir -- "$dest"
cd -- "$dest"
while read -r digest path; do
    rel=${path#buildroot/dl/}
    [[ $path == buildroot/dl/* && $rel =~ ^[a-zA-Z0-9_-]+/[a-zA-Z0-9_.-]+$ ]]
    mkdir -p -- "${rel%/*}"
    curl --proto '=https' --proto-redir '=https' --fail --location \
        --show-error --silent "https://sources.buildroot.net/$rel" -o "$rel.partial"
    printf '%s  %s\n' "$digest" "$rel.partial" | sha256sum -c -
    mv -- "$rel.partial" "$rel"
done < "$repo/manifest/working-only-downloads.sha256"
