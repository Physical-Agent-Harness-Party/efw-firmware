# Offline owner signing (ATK-DLRK3588, profile 06 only)

The bundle root passed to `owner.py --bundle` contains regular files:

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
directory. Host dependencies: x86-64 Linux, Python 3, OpenSSL 3 CLI, system
`dtc`, `fdtget`, `fdtput`, `cpio`, `veritysetup`, runtime libraries for the
six packaged ELF tools; allow 6 GiB temporary storage. Every mode requires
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

## Owner interface

```sh
umask 077
# Optional disposable owner identity for a lab run; supply your own key in production.
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=firmware-owner \
    -keyout owner.key -out owner.crt
export TMPDIR="$(mktemp -d /path/to/trusted/local/storage/owner.XXXXXXXX)"
python3 owner.py sign --bundle /path/to/bundle --key owner.key --cert owner.crt --out new-result
python3 owner.py verify --bundle /path/to/bundle --cert owner.crt --image new-result/update.img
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

`TMPDIR=... python3 acceptance.py /path/to/bundle` uses a sanitized manifest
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
