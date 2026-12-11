# Offline validation scope

Test host: Linux x86-64 (WSL2), Python 3.10.12, OpenSSL 3.0.2,
device-tree-compiler 1.6.1 and veritysetup 2.4.3. The signer consumed a
private, standalone bundle assembled from the existing profile-06 build:
`output/security/{boot,recovery}.img`, its `security_system.img`, the matching
SPL/config, the keyless output of `neutralize` on the built U-Boot FIT/control
DTBs, stock parameter, and the six native tools. No original SDK key was
read. These tests do not attest a fresh SDK reconstruction or hardware boot.

## Quality recheck: scratch isolation and shipped addresses

**PASS.** [Actual runner stdout](evidence/quality-recheck.txt) includes both
fresh owners' SPKI and final package hashes. Each image passed independent
post-unpack verification; cross-key, payload/verity tamper and signed
wrong-address negatives rejected as required. The transcript contains no
private material. The identities below under “Earlier integration run” are
from a separate run.

The recheck uses the existing neutral bundle, not newly compiled firmware.
The reviewed signer and acceptance runner were copied to `reviewed/` in a
new private work directory **outside the SDK checkout**; the distribution
and its manifest were copied to `distribution/`. These are the SHA-256s of
the source files run from that directory:

```
de7923980278b8b8b53922c00da88192a1ca1cda055090f8adc1676968beaaaa  reviewed/owner.py
c61f1ec037b646a9aec6d0b6a7f0443b330606e965a432e728d322675542f18c  reviewed/acceptance.py
da31305092eed520cb0b76cbfacaaba9aa19ecc32d1b0dfa5d2d942e33fce1db  reviewed/test_packaged_address.py
71bd14d94d64c40da796756dfa1f05b58cd20598d8e5499e41e237ced1c311f0  distribution/SHA256SUMS
```

The exact distribution manifest is published as
[`evidence/sanitized-bundle.sha256`](evidence/sanitized-bundle.sha256).
No absolute workspace/key paths or opaque binaries are needed to review it.
The runner recursively checks the distribution against the exact file and
directory allowlist, rejects links and extras, verifies the manifest/digests
and scans all files for serialized PEM private-key blocks. It checks for
absent signature values on input FITs and absent control keys on both input
DTBs. A and B identities are generated **after** this inspection and never
inside the distribution. This is a test of this identified bundle, not a
general claim that opaque vendor code is trustworthy or cannot conceal data.

Invocation (private work/scratch paths represented by variables):

```sh
cd "$EXTERNAL_REVIEW_WORKDIR"
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME="$PWD" TMPDIR="$PRIVATE_0700_SCRATCH" \
  LC_ALL=C PYTHONDONTWRITEBYTECODE=1 python3 -u reviewed/acceptance.py distribution
```

Additional CLI scratch check (actual stdout):

```text
PASS absent/missing/permissive/symlink/non-directory scratch all rejected
PASS explicit unusable --scratch overrides valid TMPDIR and rejects without publishing
```

The package-level wrong-entry regression uses `test_packaged_address.py
BUNDLE GOOD_TEST_UPDATE DISPOSABLE_KEY TEST_CERT`, from the same external
review directory. It uses only a **disposable test identity**, validates
the signature on the altered FIT, creates a valid RKFW/RKAF with that FIT,
and invokes the standalone `verify` CLI on the new complete package.

Actual stdout (exit 0 for the test; exit 1 required for the verifier):

```text
PASS wrong kernel entry fixture has valid owner signature and all four payload hashes
PASS full RKFW verify rejects validly signed wrong-address package after unpack: ERROR: unexpected kernel entry
```

## Earlier integration run

Test identifiers (SHA-256; package files are not part of this repository):

| Owner | DER SubjectPublicKeyInfo | Complete RKFW test image (769,788,490 bytes) |
|--|--|--|
| A | `22ea2a75a6ac3603c1e51c308d527ed609e8110b3606fba6d01c502dc3dad92d` | `ae4ffe92d734cc21e8e2a28f87cb05ec86d7bdfc46d423963667c8a2370e3c7e` |
| B | `5c36544cc31ef9ea0fb0f47d2d0e143d653c1631f5475f9f951ba52a7d8edcfe` | `dfdf48e3946882fad5820475eacd00827857e720d76da35caa764025170d6e14` |

Separate ephemeral OpenSSL RSA-2048 certificates A/B were used. Confirmed:

- Each identified RKFW independently passed complete post-unpack verification
  against its own certificate and the neutral bundle. On the actual unpacked
  bytes, both cross-key directions were rejected for U-Boot by the SPL
  verifier and for boot and recovery by the U-Boot verifier (six negatives).
  All 16 Linux FIT one-bit mutations were rejected: four selected payloads
  × two boot modes × two owners.
- A changed no-OTP configuration and a mismatched certificate/private key
  each made `sign` exit nonzero without creating an output directory.
  An incorrect external manifest SHA-256 was also rejected.
- A packaged FlashHead fails OpenSSL RSA-PSS verification after a one-bit
  change in its member digest; supplying the other certificate rejects the
  loader's embedded public key. The unmodified FlashHead and UsbHead pass.
- The signer-generated FIT coverage lists include each selected image and
  its hash node, including the `multi` resources; rollback index and version
  are zero. Both copies of the actual U-Boot FIT in the unpacked package
  are compared, not just the first one.
- One-bit corruption of each of the six U-Boot FIT payloads from each owner
  failed its signed hash check (12 cases). Corrupting one bit in a disposable
  copy of the rootfs failed verity verification using the signed init
  extracted from the unpacked A package.

`acceptance.py` is the repeatable, key-free test entry point for another
trusted bundle. Random keys, RKFW metadata and randomized PSS signatures make
the hashes of separate good runs different. Never treat a hash of a previous
signed image as an output reproducibility requirement.
