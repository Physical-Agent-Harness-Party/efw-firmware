# Hardware-backed DICE and OpenSSL on RK3588

The lab firmware derives a stable DeviceID from the board's hardware
unique key (HUK). Applications use separate TLS and challenge keys through
OpenSSL and PKCS#11. Private keys stay inside OP-TEE.

**Board `49bb4dccb88f6d4d` is already provisioned.** Leave its HUK intact.
The installed lab image has no OTP writer. It assumes trusted early boot
firmware. BootROM enforcement and hardware isolation remain unverified.

## Choose a workflow

| Goal | Start here |
| --- | --- |
| Use an application that expects PEM files | [Generate cert.pem and key.pem](#generate-certpem-and-keypem) |
| Use the enrolled board | [OpenSSL commands](#application-usage-on-the-enrolled-board) and [TLS peer verification](#verify-a-connected-tls-client) |
| Repeat the hardware test | [Pinned build, results and limitations](#physical-dice-test-on-2026-12-15) |
| Build lab firmware | [Prepare a profile 06 bundle](../README.md#build-your-first-image), then [build read-only firmware](#read-only-otp-boot-test) |
| Enable identity in a controlled lab | [Bind the owner and CA](#include-the-read-only-identity-runtime), [issue a DeviceID certificate](#issue-a-deviceid-certificate-offline), then [install it](#install-the-public-deviceid-certificate) |
| Test without a board | [Open-DICE identity tests](#open-dice-identity-test) and [OpenSSL interoperability](#openssl-application-interface) |

The standalone probe and temporary factory firmware can write OTP.
Neither is needed for application development or the hardware regression test.

## Physical DICE test on 2026-12-15

Board `49bb4dccb88f6d4d` passed hardware challenge signing and TLS 1.3
client authentication on two boots. The installed lab image uses
`--lab-identity`, OP-TEE 4.11, OpenSSL 3.5.10 and PKCS#11 provider 1.3.0.
It has no OTP writer. **Do not repeat provisioning on this board.**

The first read-only boot returned `TEE_ERROR_NO_DATA` from the system
PTA. The temporary factory image skipped programming on both timeout
and incorrect UART input. A single authorized pre-Linux operation generated
the HUK inside OP-TEE, programmed words `0x104–0x107` and reported
`EFW HUK READBACK OK`. The factory image was replaced with the original
read-only lab image. Four partition digests and the mapped root matched
the verified build on both subsequent test boots. No BootROM public-key
hash or RPMB provisioning was performed.

| Artifact | SHA-256 |
| --- | --- |
| Installed update.img | `34b3e5c1e6cac00ac4278e90f162b07b48f1a9cf08418ddbdf0672fa0751b920` |
| Factory update.img, retired | `e59737c46d0c805b3a92c1f56f902ad38f0782db0955139a34803fab81fcf8b9` |
| DeviceID CSR | `e98889f2de0cc30ecef6a99870b835aeddbbd248da9af6ec4b532763a4430bd0` |
| DeviceID certificate | `936b0d75c8ef71d4ed8ef538d0298d7742a3387a83603f00182715d84c5b5d81` |
| TLS leaf | `a15f9cf9fc0c1aee84e2d4405bb7016e874aec51271fc38d36542cc830947f83` |
| Challenge leaf | `8d1badbad128aaca0231d29323ffb4a00817cfed008be0236736d20c513a39b9` |

Run `python3 -B tests/dice_hil.py` on this builder with Python
`cryptography`, OpenSSL, the existing workstation SSH connection and
the pinned public artifacts in `output/dice-firmware-hqn_jmkl/`.
The test uses a temporary loopback SSH and ADB reverse forward. It
checks the challenge signature against a fresh nonce and rejects a
different nonce and the TLS key. The host checks the actual TLS client
certificate, pinned DeviceID, evidence and approved firmware record
before returning the nonce digest. The board's unset clock starts in
1970, so the test supplies the host epoch via OpenSSL `-attime` for
server validation. The host uses its own clock for the client chain.

Boot IDs `0ca13bcf-054f-4d97-98c6-20869e7779fd` and
`99d51428-ea91-4fb6-b684-3194f14f2c32` produced identical CSR and
certificate digests across a warm reboot. Power removal was not tested.
The test CA and DeviceID certificate expire on 2026-12-22 at 10:05:37 UTC.
The temporary CA private key and UART token were removed. To renew the
lab trust chain, build the read-only profile with a fresh CA and enroll
the same hardware DeviceID again. The BootROM trust anchor remains
deferred. This test assumes trusted installed early firmware.

## Read-only OTP boot test

After a normal `./efw build`, run `./efw dice firmware`. To use a specific
trusted profile 06 build, pass `--bundle PATH --manifest-sha256 SHA256`.
The command copies the authenticated signing inputs and rebuilds U-Boot
through the SDK's `build.sh` in the development container. It also builds a
fresh upstream BL32 and matching TA. By default, only the U-Boot code and stock v1.20
OP-TEE payload are replaced. The lab build must match the original U-Boot
configuration and control DTB. The command checks the repacked FIT and
prints a separate lab owner directory and manifest pin.
The default signing selection and latest standalone probe stay unchanged.

### Bind an owner public key

For a DICE build, ask the signer for the SHA-512 digest of the DER
SubjectPublicKeyInfo from the [owner certificate](../signing/README.md#sign-with-your-own-key).
The builder only needs the public digest. Authenticate it separately from
the signing handoff. A key change requires a new build.

```sh
./efw dice firmware --owner-spki-sha512 "$OWNER_SPKI_SHA512"
```

The command embeds the 216-byte boot reference and 64-byte digest together
in BL32. The owner bundle includes that same framed record under
`inputs/dice-authority.bin` and authenticates it through `SHA256SUMS`.
The offline signer checks both copies against the owner's certificate.
Run `./efw setup` to refresh older signing images before signing or export.
Without this option the firmware remains a measurement-only experiment.
The [earlier measurement test](#read-only-measurement-test-on-2026-12-15) used that unbound variant.

Set `LAB` to the printed lab owner directory, `PIN` to its authenticated
manifest digest and `OUT` to a new directory. Use the usual
[owner signing workflow](../signing/README.md).

```sh
./efw sign --bundle "$LAB" --manifest-sha256 "$PIN" --key owner.key --cert owner.crt --out "$OUT"
./efw verify --bundle "$LAB" --manifest-sha256 "$PIN" --cert owner.crt --image "$OUT/update.img"
```

### Include the read-only identity runtime

```sh
./efw dice firmware --identity-runtime --owner-spki-sha512 "$OWNER_SPKI_SHA512"
```

This option requires the owner digest. It verifies the original profile 06
manifest and dm-verity root, then appends a private `/efw` directory to
a copy of SquashFS. It updates the root hash and offset in the boot
ramdisk and derives the BL32 reference from the resulting boot FIT.
The original owner bundle and system OpenSSL installation stay unchanged.
The new BL32 includes the ARM64 identity TA as an early TA.

To pin an enrollment authority, obtain its public CA certificate from
a trusted source. Pass one DER certificate of at most 2048 bytes. The
lab profile accepts a self-signed P-256 root with ECDSA SHA-256, CA
basic constraints, certificate signing usage and space for at least two
subordinate CAs (DeviceID and measured issuer). A root without a path
length limit is also accepted. Do not supply a private key.

```sh
./efw dice firmware --identity-runtime --owner-spki-sha512 "$OWNER_SPKI_SHA512" \
    --enrollment-ca enrollment-ca.der
```

The command prints the SHA-256 of the DER certificate after checking
the compiled early TA. The CA is part of BL32 and changing it requires a
new signed build. Omitting the option leaves the TA without a trusted
enrollment issuer. Both variants keep enrollment and signing disabled.
The signing owner and enrollment CA serve separate roles.

For hardware evaluation under physical control, add `--lab-identity` to
the configured command and to the image audit below. This separate opt-in
requires both authority inputs. It trusts the installed early boot firmware
and permits the identity TA to request its HUK-derived secret only after
the measurement PTA returns a locked, owner-bound normal boot. The
firmware remains OTP read-only. An unavailable HUK prevents enrollment.
There is no software key fallback. A substituted bootloader or secure
world invalidates this development trust model. Never treat these lab
credentials as production proof of secure boot.

For a board with an existing HUK, build the enabled variant with the
public enrollment root and the authenticated firmware owner digest.

```sh
./efw dice firmware --identity-runtime --lab-identity \
    --owner-spki-sha512 "$OWNER_SPKI_SHA512" --enrollment-ca enrollment-ca.der
```

Use the printed lab bundle and pin with the same signing and verification
commands above. For an additional offline check, set `LAB_NAME` to the
printed lab directory name (for example, `dice-firmware-abcdefgh`).
The check expects the public owner certificate at `owner.crt` and the
verified image at `signed/update.img` under that directory. Adjust the
second path to the original profile 06 bundle if needed.

```sh
containers/run python3 tests/runtime_image.py "/work/output/$LAB_NAME" /work/output/profile-06/owner
```

For a configured build, append `--enrollment-ca-sha256 "$CA_SHA256"` to
the audit command. Use the independently trusted lowercase DER digest.
The check rejects a missing or different pin on a configured image.

The check extracts the shipped partitions and compares the embedded TA,
boot measurements, owner digest, stock file listing and runtime files with
the build outputs. It also verifies dm-verity and prints readback hashes.
Keep the lab directory for those comparisons.

The target's `/efw/bin/openssl` uses OpenSSL 3.5.10, the default provider
and pkcs11-provider 1.3.0 via `/efw/etc/openssl.cnf`. The PKCS#11 module
uses OP-TEE only. Without `--lab-identity`, the TA denies credential
requests even with a configured CA. In that configuration, expect
`/efw/bin/efw-dice-denial` to confirm seven denials and
`/efw/bin/efw-dice-status` to report the boot record and owner digest.
With `--lab-identity`, follow the [enrollment steps](#issue-a-deviceid-certificate-offline).

### Historical runtime checks

These checks target older images that denied signing. For the enrolled
board, use [the hardware test](#physical-dice-test-on-2026-12-15).

Use `./efw dice runtime-test` only with the matching image and the board
connected to the Windows host in normal ADB mode. This reads the installed image on serial
`49bb4dccb88f6d4d` and never invokes the updater. The default command
checks the enrollment-aware image below. Rebuilding changes the image
and requires fresh review and pins, even with the same signing key.

| Artifact | SHA-256 |
| --- | --- |
| Owner manifest | `42f2c76d55e66f8cda9a4ba00604d46463f4e614d690f66da0824c5b9a7fc65b` |
| Signed update.img | `590d1a26edad7948f9bc578b86637e05046438d805bff938ba80883ff823a1d9` |
| BL32 | `c2178ca01243c00616379ab6b2ccdf28e730035f9fe1de475e52dc544871a5a3` |
| Locked record with owner digest | `7d58325613a39073a42e9a894c6f80559a67e79d0b3cdc631e822c0342c338af` |
| Enrollment CA DER | `375219a4b7d059cd52a7c145688a3200ec98d66287c57e24934f157d764fce3e` |

On 2026-12-15 the updater reported `verified: false`. Independent readback
matched both U-Boot slots, boot, recovery, rootfs and the mapped vroot.
UART reported a normal locked boot. The identity TA queried the measurement
PTA and returned the embedded lab CA. OpenSSL 3.5.10 on the board parsed
it and reproduced the expected DER digest. Both OpenSSL providers loaded.

The TA denied the CSR and both roles' identity, signing and evidence
commands with trusted application origin and no output. The client found
neither private key through PKCS#11. The test CA and firmware owner used
disposable keys. No production enrollment, OTP or RPMB provisioning took
place. The Loader transition used the previous bootloader. This run did
not exercise the new alternate-command guards on hardware.

### Earlier runtime image

Use `./efw dice runtime-test --previous` only with the signed `d66f3b5`
image identified below.

| Artifact | SHA-256 |
| --- | --- |
| Owner manifest | `c52a971769496533a9137001948cb440db416cb9594b25ba3a4bf9941aef6f8a` |
| Signed update.img | `979b93133c44ba7ec6d478eb7e32ef1d2513b45fdda293e291a443331cbc4a35` |
| BL32 | `3c45160aa1ba3f09a03e3fd9e1723ab94775c4fafe5d93ce7edcc3a2a45f640f` |
| Locked record with owner digest | `58dee83b57aa109cf79c15eaeea473e2231ad14a86a57caaed55f6c4f5ea1749` |

On 2026-12-15 the updater reported `verified: false`. Independent readback
of the packaged lengths of U-Boot, boot, recovery and rootfs and the full
mapped vroot matched the offline image audit. The board booted OP-TEE
4.11 and returned the expected locked boot record and owner digest twice.
The early TA returned access denied with trusted application origin and
zero output for both roles and both original commands. This earlier
build checks four denials. OpenSSL loaded both providers
and the PKCS#11 URI loader. Neither role yielded a certificate or signing
key. This check exercises the closed authorization path only. The owner
digest is in the signed BL32 image. No OTP or RPMB provisioning was run.

### Board safety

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

The default measurement-only image exercises packaging and signatures
without issuing an identity.

## Temporary factory firmware

The factory image is a separate, irreversible provisioning tool. Keep it
off deployed boards. `--factory-token-sha256` accepts a SHA-256 digest of
a fresh random 64-character lowercase hexadecimal authorization string.
It requires the signing owner digest and excludes the identity runtime.
The authorization string is independent of the HUK and must stay private.
Only the RK3588 secure TRNG generates HUK material.

In this profile, ordinary HUK requests fail. Only the OP-TEE final boot
callback can program the four upstream HUK words. Before U-Boot or Linux
runs, that callback checks for a successful all-zero read and exercises
the TRNG. It waits up to 12 seconds for the exact authorization on the
physical UART. Missing or rejected input skips provisioning. No raw OTP
command is exposed to Linux. The normal boot measurement becomes available
later. This design assumes physical control and separate authentication
of the factory image and board. Rockchip's public field list confirms
separation from the RSA hash but does not specify protection for this range.

Verify a dry boot, all flashed partition hashes, UART build identifier
and locked record before authorizing any operation. Treat interruption,
timeout or missing full readback confirmation as indeterminate. Never
automatically retry. Restore the signed read-only profile and verify
identity persistence across boots before relying on the result.
The boot-key hash, secure boot enable bits and eMMC RPMB are out of scope.

## Standalone probe only — irreversible first-use behavior

**Do not boot this standalone BL32 on the development board.** For a
build-only inspection after setup, run `./efw dice probe-build`. This
uses the pinned [OP-TEE OS 4.11.0 source](https://github.com/OP-TEE/optee_os/tree/f54190f22611dd5ad5d22546fd4209aa100f56bd)
and OP-TEE client 4.0.0. The container generates a temporary TA signing
key in RAM. Keep the matching BL32, TA, client and supplicant together
in `output/dice-probe-*/`. Building alone never contacts the board.

Running the separate `probe-build` BL32 can permanently provision an empty HUK field, including
during initialization before a test command. The upstream RK3588 code
uses the RK3588 hardware TRNG inside OP-TEE to generate 16 bytes if all
four HUK words read as blank. The lab patch rejects any generated key
with a zero word. It rechecks the blank field, compares all four words
after programming and blocks further attempts after failure in that boot.
Both lab readers reject a mixture of blank and nonblank words. They
cannot distinguish a torn write leaving four nonzero words from a valid
key after reboot. A successful read alone does not prove provisioning
completed. The standalone probe is excluded from firmware packaging.

Run `containers/run bash tests/huk_guard.sh` after fetching the pinned
OP-TEE source to exercise both patched HUK paths with simulated OTP,
including errors before and during programming and readback mismatches.
The simulation does not establish physical allocation, access protection,
power stability or programming timing on the board.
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

The lab build also disables measurements on entry to `download`,
`rockusb`, `fastboot`, `ums` and `rbrom`. The build checks the generated
ARM64 code for each handler before packaging. Only stack saves and
register moves may precede the call to `efw_disable_boot`. The profile
requires the interactive console to be disabled, a nonpersistent
environment and signed storage FIT boot. USB disk boot, DFU and the
`go` command are excluded from this configuration.

A download command can enter RockUSB and fall back to a BootROM reset.
Once disabled, OP-TEE accepts repeated disable requests with an all-zero
payload and rejects all measurement updates. A locked record rejects
disable requests. If a command returns and U-Boot selects a new FIT,
U-Boot remembers the alternate path independently of the FIT and sends
disable again at the Linux handoff. This covers only this U-Boot instance.
The earlier board images predate these command checks.

The OP-TEE core serializes updates and rejects changes once locked or
disabled. A malformed pending request disables the record. The read-only
PTA `324f78c7-72eb-4bb1-8227-909452db6711` accepts command 0 with a value
output and a memory output. The first value is 0 pending, 1 locked or 2
disabled. Only locked returns the reference bytes. Command 1 has the same
parameter types and returns the 216-byte record followed by the 64-byte
owner digest when locked. Pending and disabled states return zero bytes.
Unbound builds reject command 1. The public digest does not enable any
credential, authenticate the caller or program OTP.

This experiment has no signing command. Matching public digests alone
cannot establish who sent them. Before authorizing keys, verify remaining
paths to untrusted execution and test alternate modes on hardware. Prevent
late initialization after a secure-world restart, and validate the
hardware isolation and entropy source. The lab SVN provides no rollback
protection. A signed security version and verifier policy are still needed.

Only after those gates should the lab CA certify a DeviceID, with a measured
Open-DICE issuer and separate non-CA TLS and challenge keys. The
PKCS#11 bridge exposes leaf handles to OpenSSL. The verifier trusts the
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

## OpenSSL application interface

Run these from the checkout after SDK setup. Both use containers.

```sh
./efw dice pkcs11-test
./efw dice pkcs11-build
```

The first command builds [pkcs11-provider 1.3.0](https://github.com/openssl-projects/pkcs11-provider/releases/tag/v1.3.0)
and the SDK's OpenSSL 3.2.1 for an isolated host interoperability test.
It generates an ephemeral CA, intermediate and two leaf identities in
container tmpfs. A separate test module links the fixture from
`tests/pkcs11/`. It verifies challenge signatures and a TLS 1.3 exchange
over loopback, including peer certificate validation and application data.
This is a software interface test. It does not demonstrate DICE derivation.

The second command prints paths to the ARM64 module `efw-dice.so` and
certificate reader `efw-dice-certs`. Both link the OP-TEE client directly.
Neither has a software signing fallback. The build checks their link maps
and symbols. These artifacts are separate from the firmware image.
The 4.11 measurement image lacks the identity TA and the OpenSSL command.
The module exposes no token when either leaf is unavailable. The reader
exits with an error in that case.

### Generate cert.pem and key.pem

Both approaches use the same DICE TLS key. **`key.pem` contains a PKCS#11
reference.** The private key stays in OP-TEE. Choose one certificate chain.

- **Approach 1** uses the DICE chain for TLS client authentication with a
  peer that trusts the DICE enrollment root.
- **Approach 2** uses the application's CA and identity format. Start here
  for an existing application that loads two PEM files through OpenSSL.
  The peer sees the application chain and receives no DICE evidence from it.

#### Create key.pem on the enrolled board

Run in a new private directory. The firmware's OpenSSL configuration
ends in the PKCS#11 provider section. Enable its PEM encoder in a local copy.

```sh
set -eu
umask 077
export PATH="/efw/bin:$PATH"
export LD_LIBRARY_PATH=/efw/lib
export OPENSSL_CONF=/efw/etc/openssl.cnf
cp "$OPENSSL_CONF" encode.cnf
printf '\npkcs11-module-encode-provider-uri-to-pem = true\npkcs11-module-load-behavior = early\n' >> encode.cnf
OPENSSL_CONF="$PWD/encode.cnf" openssl pkey \
    -in 'pkcs11:token=EFW-DICE;object=tls;type=private' -out key.pem
grep -q '^-----BEGIN PKCS#11 PROVIDER URI-----' key.pem
```

#### Approach 1 — Export the DICE chain

On the board, put the client certificate first, followed by its intermediates.

```sh
efw-dice-certs tls leaf > cert.pem
efw-dice-certs tls intermediates >> cert.pem
```

#### Approach 2 — Request an application certificate

On the board, sign a certificate signing request (CSR) with `key.pem`.
The example uses the gateway ID `rk3588`.

```sh
openssl req -new -sha256 -key key.pem -subj /CN=rk3588 -out gateway.csr
```

Send only `gateway.csr` to the application CA. On the signing host, use
the existing application's CA certificate and key. This lab example uses
a directly trusted RSA CA and the gateway's DNS name for `rk3588`. The
gateway acts as a client upstream and a server downstream.

```sh
set -eu
gateway_hash=$(printf %s rk3588 | sha256sum | cut -c1-48)
cat > gateway.ext <<EOF_EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth,serverAuth
subjectAltName=DNS:${gateway_hash}.gateway.efw.invalid
EOF_EXT
openssl x509 -req -in gateway.csr -CA ca.pem -CAkey ca.key \
    -CAcreateserial -days 1 -sha256 -extfile gateway.ext -out cert.pem
```

Return `cert.pem` to the board alongside `key.pem`. Keep `ca.key` on the
signing host. If the application pins certificates, register the new
`cert.pem` fingerprint with its peers.

#### Load the files

Launch the application with `LD_LIBRARY_PATH=/efw/lib` and
`OPENSSL_CONF=/efw/etc/openssl.cnf`. The loader must support the PKCS#11
provider's PEM format. For a quick check in the same board shell, run

```sh
python3 -c 'import ssl; ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_cert_chain("cert.pem", "key.pem")'
```

### Application usage on the enrolled board

Run the following in a board shell. Use the packaged OpenSSL and check
that both the default and PKCS#11 providers are active.

```sh
export PATH="/efw/bin:$PATH"
export OPENSSL_CONF=/efw/etc/openssl.cnf
openssl list -providers
```

For a separate installation, adjust both module paths in this example
and point `OPENSSL_CONF` at the resulting file.

```ini
openssl_conf = init
config_diagnostics = 1
[init]
providers = providers
[providers]
default = default_sect
pkcs11 = pkcs11_sect
[default_sect]
activate = 1
[pkcs11_sect]
module = /usr/lib/ossl-modules/pkcs11.so
pkcs11-module-path = /usr/lib/efw-dice.so
pkcs11-module-cache-keys = false
pkcs11-module-login-behavior = never
activate = 1
```

Use the TLS identity for client authentication. Supply an independently
trusted CA for the server. Set `HOST` to its DNS name and ensure the board
clock is correct before validating certificates.

```sh
set -e
efw-dice-certs tls leaf >client.pem
efw-dice-certs tls intermediates >chain.pem
openssl s_client -tls1_3 -connect "${HOST}:443" -verify_hostname "$HOST" \
    -verify_return_error -CAfile server-ca.pem -cert client.pem -cert_chain chain.pem \
    -key 'pkcs11:token=EFW-DICE;object=tls;type=private'
```

Use the other key to sign an application challenge.

```sh
openssl dgst -sha256 -sign 'pkcs11:token=EFW-DICE;object=challenge;type=private' \
    -out proof.der challenge.bin
```

The two keys have separate roles. Both sign arbitrary 32-byte digests via
`CKM_ECDSA`. The application must define the challenge transcript and
enforce nonce freshness. The module offers no PIN-based access control.
Any process permitted to access the TA may request signatures subject to
its policy. The verifier must check the chain, role and boot identity.

### Trusted application contract

`pkcs11/identity.h` defines the identity TA UUID and five commands.

GET_ENROLLMENT_ROOT takes one output memory reference. The TA requires
a locked, owner-bound record from the measurement PTA before returning
the public DER certificate compiled into the TA. This operation does
not depend on a DeviceID certificate, UDS or enrollment permission.
A missing or invalid boot record returns `TEE_ERROR_BAD_STATE`. A locked
build without a configured root returns `TEE_ERROR_ITEM_NOT_FOUND`.
Neither failure returns certificate bytes.

```sh
/efw/bin/efw-dice-certs device root > reported-ca.der &&
    sha256sum reported-ca.der
```

Compare the result with the enrollment CA digest obtained separately.
Never install the reported certificate as a trust anchor based solely
on this output. Linux can modify the output after it leaves OP-TEE.

GET_DEVICE_CSR accepts only an output buffer for a DER PKCS#10 request
(up to 2048 bytes). The TA chooses the P-256 DeviceID public key and
subject and signs the request internally. A separate enrollment policy
must authorize the request before a device certificate exists. Neither
a caller-supplied subject nor arbitrary bytes to sign are accepted.

With an enrollment-enabled TA, request and inspect the public CSR using

```sh
efw-dice-certs device csr > device.csr.der &&
    openssl req -inform DER -in device.csr.der -verify -noout -subject
```

The CSR proves possession of the DeviceID key. The enrollment authority
must independently establish which device and boot environment it trusts
before issuing a CA certificate. The default lab firmware denies this command.

### Issue a DeviceID certificate offline

Run the issuer on a trusted CA workstation with Python 3 and
`cryptography` installed. Authenticate the board and its boot environment
through an independent enrollment process. Bind that approval to the
SHA-256 of the exact DER CSR and transfer the approved digest separately.
The issuer cannot establish hardware provenance. A request signed by a
software key can also pass its format and signature checks.

Use the same trusted P-256 enrollment root embedded at firmware build time
and its matching PEM private key. Keep the CA key off the board. For an
encrypted key, add `--encrypted` to prompt for the password.

```sh
python3 dice/enroll.py --ca enrollment-ca.der --key enrollment-ca.pem \
    --csr device.csr.der --approved-sha256 "$APPROVED_CSR_SHA256" \
    --days 1 --out device.der
```

The issuer verifies the request signature and recomputes the Open-DICE
subject from the P-256 public key. It issues a DeviceID CA restricted to
certificate signing and one subordinate CA level. The lifetime defaults
to one day, accepts 1 to 365 days and ends no later than CA expiry.
Existing output files are preserved. Transfer only the public
`device.der` to the board. The default lab image keeps both
authorization checks closed, so it cannot enroll or use this certificate.

### Install the public DeviceID certificate

For leaf operations the OP-TEE client reads the public DeviceID
certificate from `/userdata/efw/device.der`. This must be one regular,
nonempty DER file up to 2048 bytes. The reader rejects a symlink at the
file name. The client passes the certificate as the only input memory
reference to OpenSession. The TA copies it into private session memory
and frees the copy on close. Each operation requires a valid certificate
for the derived DeviceID under the TA's trusted enrollment root. Linux
cannot supply that root through this interface. A missing certificate
leaves leaf operations unavailable. CSR generation skips the file entirely.

The three leaf commands take a value input with the role in field A and
zero in field B.

GET_IDENTITY takes one output buffer containing the 32-byte SHA-256 of the
leaf DER, the 65-byte uncompressed P-256 public point and a sequence of
two to eight length-prefixed DER certificates. The chain is leaf first,
excludes the root and fits in 16 KiB including two-byte big-endian lengths.
The client checks framing. The relying party validates X.509 trust.

SIGN_DIGEST takes the expected leaf fingerprint and SHA-256 digest as two
32-byte input buffers and returns a 64-byte big-endian ECDSA r and s pair.

GET_EVIDENCE takes a 32-byte leaf DER SHA-256 input and returns the
public Open-DICE attestation certificate as DER (at most 2048 bytes).
The TA derives the requested role's current leaf again and rejects
stale and cross-role fingerprints. The two roles share a measured issuer.
Their evidence is identical when the enrolled device and boot inputs match.

After enrollment, use the matching client and TA to export the certificate.

```sh
efw-dice-certs tls evidence > evidence.der
openssl x509 -inform DER -in evidence.der -noout -subject -issuer
```

The command reads the current leaf fingerprint internally. Call
`get_evidence()` with the fingerprint of a specific leaf when matching
an existing session. Send the DER alongside the authenticated chain.
Inspecting its subject and issuer alone does not verify the evidence.
The verifier must apply the signature, binding and claim checks below
and establish freshness through the authenticated session or challenge.

For each well-formed request, the TA opens a session to the measurement
PTA and invokes EFW_DICE_BOUND_STATUS. It requires the locked phase,
zero secondary status and exactly 280 bytes containing a version 1
normal boot record and a nonzero owner digest. Failure to open or
invoke the session, an unbound image, or an invalid response stops the
request before authorization. The client in Linux has no argument for
boot measurements, owner or UDS.

The default ARM64 TA denies all four credential commands. The opt-in lab
TA requires a locked, owner-bound normal boot for enrollment and a valid
DeviceID certificate for leaf operations. It checks the expected leaf
fingerprint on every signature request.
No command permits exporting private keys, CDIs or issuer handles.

## Open-DICE identity test

Run `./efw dice identity-test` after setup. This builds the shared identity
core against the [pinned Open-DICE source](https://github.com/google/open-dice/tree/80f45039f6a788fb979f8fb9791119bf390308d2)
and the mbedTLS source shipped with OP-TEE 4.11. It runs offline tests in
container RAM and cross-compiles an ARM64 TA. It never contacts the board.

The two environments have different trust inputs.

* The host test generates a temporary UDS, a profile-shaped measurement
  record, a firmware owner key and an enrollment CA. It signs a DeviceID
  CSR obtained through the TA dispatcher and the certificate reader before
  any device certificate exists. It validates attestation evidence and runs
  the OpenSSL tests with the
  real Open-DICE-derived keys. Identity lookup, evidence retrieval and
  signing use the TA command dispatcher. Host doubles provide the locked
  measurement and the system PTA derivation result. This exercises the chain without claiming
  that the inputs came from a physical device. The allocator uses the host
  heap and the host P-256 build omits OP-TEE-specific RSA code.
* The ARM64 build uses the OP-TEE TA devkit, excludes the host inputs and
  links `identity/authorize.c`. Authorization always fails. The output in
  `output/dice-identity-*/` includes the signed TA, symbols and disassembly
  of both authorization decisions. Its disposable signing key is destroyed with the
  container. The TA is not packaged for deployment.

### UDS derivation

After checking the locked boot record and the relevant authorization,
the identity TA requests 32 bytes from OP-TEE through
`PTA_SYSTEM_DERIVE_TA_UNIQUE_KEY`. The label is `efw/dice/uds/v1`
without a trailing NUL. The TA UUID and label must stay stable across
updates to preserve DeviceID. Enrollment and operational keys share this
input. Reading the public CA skips derivation entirely.

The TA rejects errors, unexpected lengths and an all-zero result. It
clears the UDS on failure and after each operation. Linux cannot choose
the label or supply the secret. This call does not establish the origin
or entropy of the underlying HUK. Default ARM64 builds deny access before
the call. The opt-in lab profile still requires a real HUK.

### Identity and evidence format

The core uses a 32-byte UDS as the starting attestation and sealing input
to `DiceMainFlow`. The P-256 DeviceID derives from the initial attestation
input. Its certificate must match the DeviceID public key, the serial-number
subject and the trusted enrollment root. The enrolled CA may issue one
additional CA level. The measured issuer derives from the next attestation
CDI. Versioned HKDF labels separate the two P-256 leaf keys. The sealing
CDI is cleared along with the attestation CDI and intermediate seeds.

| DICE input | Encoding |
| --- | --- |
| Code hash | SHA-512 over ASCII `efw/dice/boot/v1`, a NUL byte and bytes 56–215 of the record |
| Configuration descriptor | Record bytes 0–55, including SVN and verity fields |
| Authority hash | SHA-512 of the owner's DER SubjectPublicKeyInfo |
| Mode and hidden input | Normal mode and 64 zero bytes |

The upstream critical DICE extension stays in a separate attestation
certificate. A second issuer certificate for the same measured key uses
a different serial and carries the SHA-256 of the full attestation DER
as an OCTET STRING under noncritical OID
`2.25.59581949358681074320932904467845915357.1`. This allows a standard
TLS verifier to process the chain. A DICE-aware verifier must additionally
verify the attestation signature, match the issuer public key and evidence
digest, and enforce the measured inputs. The host server performs these
checks after the TLS handshake and before processing application requests.
TLS chain validation alone cannot enforce them.
The TLS leaf has clientAuth usage. The challenge leaf uses application OID
`2.25.59581949358681074320932904467845915357.2`.

The build enables HKDF, HMAC-DRBG and deterministic ECDSA in the temporary
TA mbedTLS configuration. It supplies independent randomness for certificate
signing blinding. The core uses the upstream seed-to-P-256 implementation.
The test checks that separate processes reproduce identical certificates
for unchanged inputs and that signatures fail on stale leaf fingerprints.
The evidence, issuer and leaf certificates encode serial numbers as
minimal positive DER integers. The subject identifier keeps all 20 bytes,
including leading zeros. The lab enrollment CA issues one-day certificates. Issuer and leaf dates
are fixed for reproducibility. The verifier must check chain validity and
enrollment policy using a trusted clock.

### Verify a connected TLS client

On a Python server with `cryptography`, require client certificates, use
a trusted clock and validate the chain against the enrollment CA. After
a successful full handshake, obtain the peer leaf directly from that
connection. Receive the measured issuer and attestation DER over the same
connection. Reject missing data, timeouts or any verification exception
before handling application requests.

```python
from dice.verify_peer import verify_tls_peer

verify_tls_peer(
    tls.getpeercert(binary_form=True), issuer_der, evidence_der,
    device_der=enrolled_device_der, policy=approved_authority_frame,
)
```

Use the public DeviceID certificate retained at enrollment and the exact
312 bytes of `inputs/dice-authority.bin` from an independently authenticated,
approved signing bundle. Never accept these two policy inputs from the
client. Update the approved frame when approving a new firmware version.
The verifier checks the leaf signature and client role, the issuer and
evidence signatures under the pinned device key, the evidence digest,
and all measured claims. It returns normally on success and raises on
failure. The TLS handshake supplies proof of current key possession.
The evidence is deterministic and does not establish boot time or freshness
by itself. Apply revocation and session resumption policy separately.

The loopback test in `tests/identity/enroll.py` sends the first certificate
from `efw-dice-certs tls intermediates` converted to DER, followed by the
DER from `efw-dice-certs tls evidence`. Each is prefixed with its unsigned
two-byte big-endian length, limited to 2048 bytes. This framing is an
application example and requires no TLS protocol changes.

### Remaining hardware requirements

The identity runtime checks the locked owner digest inside the identity
TA and exposes the configured lab CA for inspection. The measurement
client cannot authenticate the original sender of the record. The default build keeps
enrollment and operational key authorization disabled.

Before production use, authenticate the measurement sender and earlier
boot stages, establish the HUK source and validate hardware isolation.
Select the deployment enrollment root, issue a verified public DeviceID
certificate and integrate the evidence exchange into the deployed
application. The target must never accept a Linux-supplied UDS.
