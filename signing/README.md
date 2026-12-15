# Offline owner signing (ATK-DLRK3588, profile 06 only)

Use this tool to sign an unsigned profile 06 bundle with your own OpenSSL
key. It produces a verified `update.img`. The signing machine needs no SDK,
compiler, Git checkout, board or connection to the developer’s machine.
A previously packed `update.img` cannot replace the unsigned bundle.

## Receiving an exported signing package

If the developer ran `./efw export-signing`, the directory already contains
the launcher, Docker image and `owner/`. Use a trusted channel to obtain both
printed digests independently. Verify the package manifest itself first,
then verify its members before loading or running anything. Use only a
trusted producer because the bundled executables will access the signing key.

```sh
# Set PACKAGE_SHA256 and MANIFEST_SHA256 from the authenticated channel.
printf '%s  SHA256SUMS\n' "${PACKAGE_SHA256:?}" | sha256sum -c - &&
    sha256sum -c SHA256SUMS &&
    docker load -i efw-sign-image.tar
export BUNDLE="$PWD/owner"
```

Stop on any error. Continue at [Sign with your own key](#sign-with-your-own-key).
The `MANIFEST_SHA256` value is the digest of `owner/SHA256SUMS`.

## Standalone installation

Build on a trusted x86-64 Linux host with Docker from the `signing/`
directory. Only `Dockerfile`, `.dockerignore` and `owner.py` are needed to
build the image. The Docker context excludes keys, bundles and images.
Keep keys outside this directory.

```sh
docker build --build-arg http_proxy --build-arg https_proxy \
    --build-arg no_proxy --build-arg all_proxy -t efw-sign:1 .
docker save -o "${TMPDIR:?}/efw-sign-image.tar" efw-sign:1
```

Transfer the image archive and executable `efw-sign` launcher to the trusted
offline signing host. Authenticate both before use. The host needs local
Docker, Python 3 and OpenSSL. Run the next command once on that host, or
skip it if the image is already installed.

```sh
docker load -i efw-sign-image.tar
./efw-sign --help
```

## Sign with your own key

Work in a private directory on the signing host alongside the launcher.
Keep the unencrypted private key under your control. The following commands
create a new identity and must be run only once in a fresh directory.
If you already have an RSA-2048 private key with exponent 65537, skip key
generation and create a matching certificate only if needed.

```sh
umask 077
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out owner.key
openssl req -new -x509 -sha256 -key owner.key -out owner.crt \
    -days 3650 -subj /CN=firmware-owner
```

### Bind the firmware owner for DICE

The firmware owner signs the image. A separate [enrollment CA](../dice/README.md#issue-a-deviceid-certificate-offline)
certifies the board's DeviceID. Keep each private key with its respective
signer. The builder receives the public enrollment root for an enabled
identity build.

For a DICE firmware build, first send the builder only the authenticated
public digest printed by these commands. Keep the private key on the
signing machine. Reissuing a certificate for the same public key preserves
this digest.

```sh
set -eo pipefail
openssl x509 -in owner.crt -noout -pubkey |
    openssl pkey -pubin -outform DER |
    openssl dgst -sha512 -r | cut -d' ' -f1
```

The builder passes that 128-digit hex string to
`./efw dice firmware --owner-spki-sha512`. The resulting manifest includes
`inputs/dice-authority.bin`. It contains a 16-byte start marker, a 216-byte
boot reference, the 64-byte digest and a 16-byte end marker. Signing checks
this file against the compressed FIT's BL32 payload before using the
private key. Verification repeats the check on the shipped BL32. An absent
or different file fails for a bound image. The current launcher rejects
older images that lack this check. Use the launcher and image from the
same trusted release. The normal profile 06 bundle has no authority file.

Set `BUNDLE` to the directory containing `inputs/`, `tools/` and `SHA256SUMS`.
Obtain `MANIFEST_SHA256` from the producer’s authenticated release channel.
The producer prints it as `SHA256(SHA256SUMS)`. A checksum supplied alongside
an untrusted bundle cannot authenticate it. The signer executes native tools
from this bundle with access to your signing key.

```sh
: "${TMPDIR:?set TMPDIR to a local directory for staging the signed image}"
: "${BUNDLE:?set BUNDLE to the authenticated profile 06 owner bundle}"
: "${MANIFEST_SHA256:?set MANIFEST_SHA256 to the trusted 64-digit lowercase hex digest}"
./efw-sign sign --bundle "$BUNDLE" --manifest-sha256 "$MANIFEST_SHA256" \
    --key owner.key --cert owner.crt --out signed
./efw-sign verify --bundle "$BUNDLE" --manifest-sha256 "$MANIFEST_SHA256" \
    --cert owner.crt --image signed/update.img
```

Choose a new output directory for each signature. Verification needs only
the public certificate, bundle, manifest digest and signed image. The launcher
disables networking and image pulls, runs under your UID, mounts individual
inputs read-only and uses an executable tmpfs capped at 8 GiB for signer
scratch. Allow space under host `$TMPDIR` for a private staging directory
containing the signed output. Protect scratch and swap according to your
key-handling policy.

## Bundle contents

The bundle root passed to `--bundle` contains regular files:

```
inputs/boot.img          inputs/recovery.img   # unsigned build output (external FIT)
inputs/uboot.itb         inputs/spl.dtb        # unsigned, keyless control DTBs
inputs/spl-nodtb.bin     inputs/config         # same no-OTP build as uboot.itb
inputs/rootfs.img        inputs/parameter.txt  # verity system, original stock parameter
inputs/ddr.bin           inputs/usbplug.bin    # RK3588 LP4/LP5 v1.21 and USB v1.11
inputs/MINIALL.ini       inputs/setting.ini    # baseline rkbin configuration
tools/mkimage            tools/fit_check_sign  # profile 06 tools, -R checker required
tools/boot_merger        tools/rk_sign_tool
tools/afptool            tools/rkImageMaker
```

All tools and inputs must come from an independently authenticated, trusted,
immutable release; never sign an untrusted bundle. Bundle-local checksums
alone do not establish provenance of executable code, firmware, init or rootfs.
There is no key-generation, board, build, or flashing mode. A software key in
a private local workspace is required. Do not use a shared or backed-up scratch
directory. For direct use of `owner.py` outside Docker, install Python 3, OpenSSL 3 CLI,
`dtc`, `fdtget`, `fdtput`, `cpio`, `veritysetup`, runtime libraries for the
six packaged ELF tools on x86-64 Linux. Allow 6 GiB temporary storage. Every native mode requires
`--scratch DIRECTORY` or an explicitly set `TMPDIR`. The directory must
already exist, belong to the current user, have mode `0700`, be accessible,
and have a plain absolute path with no symlinks, `..`, spaces or shell
metacharacters. Do not use a shared path. A missing or unusable choice fails
before private-key conversion; there is no `/tmp` or SDK fallback.

## Preparation interface

The only SDK-facing operation is run **by the producer**: use
`python3 owner.py neutralize --uboot BUILT_SINGLE_UBOOT.itb --spl BUILT_SPL.dtb
--mkimage PROFILE_MKIMAGE --out NEW_DIRECTORY` and put its two files into
`inputs/`. This reconstructs the U-Boot FIT from its six hashed members,
strips the old public signature subtree from both control DTBs, and emits
an unsigned FIT. It does not open an SDK `keys/` directory. Use the *same
build’s* SPL nodtb binary and config. The signer normalizes the profile's
unsigned boot/recovery load address placeholders to the board addresses.
Supply the normal boot FIT containing the already prepared verified-root
initramfs, **not** a kernel-only FIT. The verifier requires the known init
program, accepting different valid `HASH` and `OFFSET` substitution values.

An already keyless single U-Boot FIT + SPL DTB from the generator can instead
be copied directly (no `neutralize` step required). `parameter.txt` is the
original `.chips/rk3588/parameter.txt`, **not** the
`parameter-atk-verified.txt` variant. This retains the full partition table
while providing no payload for userdata, misc, oem or backup. Run with the
release's exact `inputs/config`, `setting.ini`, `MINIALL.ini`, chipset blobs and
packers (pinned in `PINS`). The native `mkimage` and `fit_check_sign` build
outputs are trusted through release provenance; do not replace them with
distro binaries. No executable ITS, shell fragment, loader path or packaging
manifest is accepted from the bundle. All template references are fixed.

## Native interface without Docker

```sh
umask 077
scratch=$(mktemp -d "${TMPDIR:?}/owner.XXXXXXXX")
python3 owner.py sign --scratch "$scratch" --bundle "$BUNDLE" \
    --manifest-sha256 "$MANIFEST_SHA256" --key owner.key --cert owner.crt --out signed
python3 owner.py verify --scratch "$scratch" --bundle "$BUNDLE" \
    --manifest-sha256 "$MANIFEST_SHA256" --cert owner.crt --image signed/update.img
rmdir "$scratch"
```

For a generator bundle with `SHA256SUMS`, pass `--manifest-sha256 HEX` to
both commands, using the digest from a separately authenticated release
channel. This validates every consumed bundle input and tool before use.
Without this option the caller must establish equivalent provenance and
integrity independently. Do not derive the expected digest from the same
untrusted bundle.

RSA-2048, exponent 65537, unencrypted PEM private key and matching PEM X.509
certificate; identity is the public key, **not** X.509 PKI. New output
directory only; the sole deliverable is `update.img`. The fixed internal name
`dev` is an alias, not a development key. Both `verify` and the automatic
post-sign gate read the RKFW/RKAF and enforce member names, partition LBAs,
capacities, byte ranges and outer checksum before vendor unpack. They verify:

- Identical outer/inner loader, two SHA256-RSA2048-PSS RKSS headers against
  the supplied certificate, their member hashes and exact supplied chipset
  binaries, compiled SPL prefix and the verifier in its actual FlashBoot DTB.
  Persistent loader members are decoded with the pinned `boot_merger` after
  checking the exact entry table and loader CRC. The private `rk_sign_tool`
  settings copy must retain an empty `sign_flag`; its container signing marker
  is not an OTP command.
- Identical 2 MiB U-Boot slots, required single owner key and all six hashed
  firmware payloads, equality to the bundle code and neutral controls.
  SPL stores only the hardware RSA parameters; the software host checker
  gets an extracted copy with only `R² mod N` reconstructed from that key.
- Both signed payload configurations and the kernel, board FDT, initramfs and
  `multi` resource, strict `fit_check_sign -R`, and verity verification of the
  **unpacked** rootfs with parameters from the signed normal initramfs.
  Placeholders are permitted only in unsigned inputs. On readback the FDT
  load must be `0x08300000`, the kernel load **and entry** `0x00400000`,
  and the ramdisk load `0x0a200000`, even for a valid owner signature.

No burning, hardware key provisioning, hardware anti-rollback or ROM
enforcement is requested or implied. An attacker who can replace the whole
loader can replace its trust root on an unprovisioned board. Offline
verification does not establish board bootability or authorize flashing.

## Acceptance

`TMPDIR=... python3 acceptance.py /path/to/bundle` uses a sanitized stock profile 06 manifest
bundle with exactly the 18 inputs/tools above plus `SHA256SUMS` (no producer
evidence/extras) and two fresh disposable
OpenSSL identities and temporary packages, independently verifies both,
then tests cross-key rejection for SPL and both Linux FITs, one-byte mutations
of each FIT payload, signed wrong-address negatives, unsafe scratch rejection,
and corrupt rootfs data against the signed initramfs.
Allow 10 GiB scratch.
No user keys are accepted by the acceptance runner. Kill -9/power loss can
leave a private temporary directory; use encrypted scratch or tmpfs as
appropriate. No binaries, test keys or generated package belong in source.
