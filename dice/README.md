# RK3588 upstream OP-TEE lab build

Run `./efw setup` followed by `./efw dice probe-build` on the Linux builder.
This downloads and checks the pinned [OP-TEE OS 4.11.0 source](https://github.com/OP-TEE/optee_os/tree/f54190f22611dd5ad5d22546fd4209aa100f56bd)
and OP-TEE client 4.0.0. The container builds BL32, its matching TA devkit,
the diagnostic TA, a static client and a restricted supplicant. Each build
generates a temporary TA signing key in container RAM. Keep the matching
TA and BL32 together. Rebuilding creates a different TA signing identity.

The ignored `output/dice-probe-*/` contains `tee-raw.bin`, `conf.mk`,
`segments.txt`, `otp-policy`, `otp-policy.asm`, `optee_armtz/`, `probe` and `supplicant`. None is
automatically included in profile 06 or the signing handoff. Building does
not invoke any device command.

## Read-only OTP boot test

After a normal `./efw build`, run `./efw dice firmware`. To use a specific
trusted profile 06 build, pass `--bundle PATH --manifest-sha256 SHA256`.
The command copies the authenticated signing inputs and rebuilds U-Boot
through the SDK's `build.sh` in the development container. It also builds a
fresh upstream BL32 and matching TA. Only the U-Boot code and stock v1.20
OP-TEE payload are replaced. The lab build must match the original U-Boot
configuration and control DTB. The command checks the repacked FIT and
prints a separate lab owner directory and manifest pin.
The default signing selection and latest standalone probe stay unchanged.

For offline testing only, use those two printed values with the usual
[owner signing workflow](../signing/README.md).

```sh
./efw sign --bundle "$LAB" --manifest-sha256 "$PIN" --key owner.key --cert owner.crt --out "$OUT"
./efw verify --bundle "$LAB" --manifest-sha256 "$PIN" --cert owner.crt --image "$OUT/update.img"
```

Only use a verified, signed image built with the `readonly` policy for
initial board testing. This build removes the Rockchip OTP writer and HUK
generation code. An empty HUK returns an error. The build checks the link
map and symbols and saves disassembly of the HUK getter. It disables
external DT parsing and dynamic shared memory to avoid relying on an
unconfirmed BL31 device tree argument. Linux can use reserved shared memory.
Check the board serial, UART and recovery image before entering Loader.
A failure before U-Boot may require physical Maskrom recovery.

The boot-test image retains the existing SPL, BL31, recovery and
Linux payloads. The matching probe and TA stay beside the lab bundle in
`output/dice-firmware-*/`. See `boot/build.log` and `boot/uboot.asm` there.
The lab build uses the existing U-Boot output tree. Both lab and regular
profile 06 builds clean U-Boot before compilation. The five lab source
overrides exist only on temporary container mounts.

The upstream port does not publish the vendor TOS memory record. The lab
U-Boot therefore reserves the entire 16 MiB in its DRAM bank map. It
checks the OP-TEE API major version and requires the exact cached shared
memory range before continuing. This replaces vendor TA startup calls.
The lab OP-TEE RPC handler rejects RPMB requests. These checks do not
establish hardware DDR protection or authenticate the running BL32.

This exercises packaging and signatures only. No DICE identity is issued.

## Standalone probe only — irreversible first-use behavior

Running the separate `probe-build` BL32 can permanently provision an empty HUK field, including
during initialization before a test command. The upstream RK3588 code
uses a random 128-bit HUK if all four HUK words are blank. It reuses a
nonblank value. Do not assume a partially programmed field is valid.
The development build carries no simulated seed. The upstream HUK path
differs from the vendor factory Hard HUK API. Neither the previous vendor
identity nor full Open-DICE UDS entropy is guaranteed.

The standalone probe patch restricts the Rockchip OTP writer to the full HUK field.
Partial, shifted, oversized and all other requests are denied. The
secure-boot provisioning PTA is omitted, including public-key hash and
enable programming. RPMB storage, key writing and RPMB capability
announcement are disabled. The build checks the generated configuration,
link map and strong HUK symbols, and exports disassembly of the writer.
These checks cover the standalone probe BL32 only. SPL, U-Boot, BL31, recovery and
other firmware still require separate review before board integration.

## First upstream boot on 2026-12-15

Board `49bb4dccb88f6d4d` booted the signed read-only OTP lab image from
commit `703e73d`. These SHA-256 digests identify that build.

| Artifact | SHA-256 |
| --- | --- |
| Owner manifest | `ba47d6295eb792c90f975f88cbbd88b570af4007e44e0514cea4266f05ebb420` |
| Signed update.img | `029798a8b48d3a2a32095c7e812c4fa7f813a7660f73db2cc80df9a81418d7d0` |
| Uncompressed BL32 | `550c77e18a6fb5b2623a2b9737a27d13144ce3b0b0488877eb4db92ef3ae9794` |

The updater reported `verified: false`. Independent SHA-256 readback of
the packaged lengths of U-Boot, boot, recovery and rootfs matched the
unpacked signed image. The mapped vroot digest also matched the known-good
profile 06 root. UART showed upstream OP-TEE 4.9, API v2 and cached shared
memory acceptance. Linux 6.1.141 initialized the driver and exposed both
`/dev/tee0` and `/dev/teepriv0`. The RAM banks exclude 0x08400000–0x09400000,
consistent with 14 MiB secure RAM and 2 MiB shared memory. A UART restart
of the USB gadget service restored ADB after a busy-controller error.

U-Boot still asks for a vendor verified-boot flag TA. It was absent
(`0xffff0008`), so `fit_board_verify_required_sigs()` returned 1 and
required signature support. The selected FIT RSA check passed. OP-TEE
printed a development configuration warning. This boot does not establish
production security, DDR isolation, or HUK availability. Verify the OTP
field mapping before programming.

Local logs are `logs/dice-boot-uart.log`, `logs/dice-uf.log` and
`logs/dice-readback.log`. The previous vendor BL32 v1.20 digest was
`76eeb0b48d3dbbbbac7988355de4d07a6d0bc71fbbe880333fffba9afb7b7e6b`.
The [known-good profile 06 image](../docs/local-development.md#profile-06-board-test-on-2026-12-14)
remains available for recovery.

## Read-only derivation test

Run `./efw dice probe-test` against the board and retained artifacts from
the verified first boot above. The harness compares the U-Boot partition,
mapped root, BL32, restricted supplicant and TA against reviewed digests.
These pins apply only to that build. Every new TA signer requires a fresh
firmware review and corresponding pins. The diagnostic client is rebuilt
in the existing offline container with pinned libteec. The test stages a
hash-checked archive in private board tmpfs and removes it on exit.

On the first upstream boot all four sessions opened the signed TA and
received `TEEC_ERROR_BAD_PARAMETERS` from the TA on a deliberately empty
request. Every valid proof request then returned `TEE_ERROR_NO_DATA`
with trusted-application origin. The harness exits unsuccessfully in this
case. The upstream read-only derivation path cannot provide a HUK on this
board. This is consistent with an empty field, but establishes neither
the physical OTP contents nor the vendor Device Root Key status.

## Protocol and acceptance

Inside the TA, two fixed contexts derive test-only P-256 scalars. Invalid
scalars fail closed. Each response contains an uncompressed public point
and a signature over the context, NUL separator and a fresh 32-byte nonce.
The host verifies with OpenSSL, including a negative challenge, and compares
SHA-256 fingerprints of the public SubjectPublicKeyInfo. No raw key, CDI,
general-purpose digest signing or storage command is exposed.

After the safety gate is resolved, run A/B/A/B in separate processes on
the same boot, then repeat the same build after warm and cold restarts.
The harness compares each run with first.json in the build directory.
Record how each restart was performed separately. Boot IDs distinguish
boots but cannot identify reset type. Require stable A and B, different
A versus B, and valid signatures only for the correct challenge.
A second board with identical firmware is required for cross-chip comparison.
Neither repeatability nor 32 output bytes prove provenance or entropy.

## Offline measurement experiment

The 4.11 build includes upstream fixes for [DDR region programming](https://github.com/OP-TEE/optee_os/commit/95106bfaf88f441fb293a14637cd78b78a0b6c83)
and [hardware seeding of the software PRNG](https://github.com/OP-TEE/optee_os/commit/5c938a17a671f3d2803b0117c7c460124e0595c9).
Inspect `platform.asm` for both routines. The earlier board results above
apply only to the 4.9 image.

For the read-only firmware build, `measure.py` checks the pinned owner
bundle and verifies the root filesystem against the initramfs. It embeds
the following 216-byte reference in BL32 and saves it as `expected.bin`.
The owner signature covers BL32 in the signed firmware.

| Byte offset | Content |
| --- | --- |
| 0 | Four little-endian 32-bit integers for format 1, normal mode 1, lab SVN 0 and reserved 0 |
| 16 | Little-endian 64-bit verity hash offset in bytes |
| 24 | 32-byte verity root |
| 56 | SHA-256 digests of kernel, FIT FDT, ramdisk, resource and selected panel DTB in that order |

U-Boot hashes the verified FIT payloads and the selected resource DTB
through its FDT total size, before runtime fixups. The reference pins the
800×1280 panel entry with SARADC channel 7 value 2880. A different panel
requires a new build. The ramdisk digest binds the verity parameters.
At the real ARM64 Linux jump, the verified normal boot sends ten ordered
16-byte chunks and a final zero block via SMC `0xb200ef01`. Recovery,
an unverified FIT or an unknown mode on this path sends a disable request.
U-Boot halts on rejection or return from the committed kernel.

The OP-TEE core serializes updates and rejects changes once locked or
disabled. A malformed pending request disables the record. The read-only
PTA `324f78c7-72eb-4bb1-8227-909452db6711` accepts command 0 with a value
output and a memory output. The first value is 0 pending, 1 locked or 2
disabled. Only locked returns the reference bytes.

This experiment has no signing command. Matching public digests alone
cannot establish who sent them. Before authorizing keys, verify all paths
to untrusted execution, including alternate boot and fastboot, prevent
late initialization after a secure-world restart, and validate the
hardware isolation and entropy source. The lab SVN provides no rollback
protection. A signed security version and verifier policy are still needed.

Only after those gates should the lab CA certify a DeviceID, with a measured
Open-DICE issuer and separate non-CA TLS and challenge keys. The future
PKCS#11 module will expose leaf handles to OpenSSL. The verifier trusts the
installed SPL and evaluates boot identity only. Linux root may still use
the live signing service. No production or hardware-binding claim is made.

## Read-only measurement test on 2026-12-15

Board `49bb4dccb88f6d4d` booted the signed 4.11 lab build from `ba5c088`.
These SHA-256 values identify the exact build tested.

| Artifact | SHA-256 |
| --- | --- |
| Owner manifest | `eadad0dc03bb169a65d4be48962a0c3d6c9cb82789e25a91851441e62771f367` |
| Signed update.img | `388e522c65372ca11c87cbf84f62a8e71ecbd98be09a7be02c4dfb8d985dca31` |
| Uncompressed BL32 | `de48d6bcc6bf958cfbc1b1f2d8b2706d9fc3233c0c64b6c5d82b9a8385df6324` |
| U-Boot partition | `c9dea2a82afd3abb70e70ac01de2034d57e37e3fb75196be15d9b8b2677c9dfd` |
| Locked record | `f2eb2a91d3aa1291cbb93932d57da8ef36924a7fe3465d5e69679801354ef821` |

The updater reported `verified: false`. Separate readback of the packaged
lengths of U-Boot, boot, recovery and rootfs matched the signed image.
UART reported normal boot and a locked record before kernel startup.
Linux 6.1.141 initialized OP-TEE 4.11. The mapped vroot digest matched
the previous profile 06 build.

Run `./efw dice status-test` from the builder with this image running.
It checks the serial, model, kernel, OP-TEE revision, U-Boot and mapped
root, then stages a static client in board tmpfs and checks its digest.
Two independent processes each check the short-buffer response and read
the locked record through libteec. Both records must match the reviewed
reference on one boot. The client requires no supplicant or TA file.
The host removes its temporary board files after the test. The default
`probe-test` remains pinned to the separate 4.9 HUK diagnostic image.

The status check passed on the initial normal boot. It does not verify
the sender's identity or exercise cold reset, recovery, provisioning or
credential issuance. No OTP or RPMB programming was requested.

Run `./efw dice probe-test --measurement-build` to repeat the read-only HUK
diagnostic on this specific 4.11 image. It requires the locked status test
on the same boot and checks the matching BL32 and signed TA digests before
loading the TA. The 4.11 TA SHA-256 is
`0464e5a6040ad4f01198e14fa88b70b1577a875f6a3bcc38a57cc99055815686`.
On this board all four control calls reached the TA. All four valid
requests returned `TEE_ERROR_NO_DATA`. The command exited unsuccessfully.
No HUK-derived identity was available. This result does not establish the
physical OTP contents or the location of a writable HUK field.
