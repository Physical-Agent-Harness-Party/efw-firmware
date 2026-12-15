# RK3588 upstream OP-TEE lab build

Run `./efw setup` followed by `./efw dice probe-build` on the Linux builder.
This downloads and checks the pinned [OP-TEE OS 4.9.0 source](https://github.com/OP-TEE/optee_os/tree/c2b0684fcd89929976a8726e6e3af922b48dd2c7)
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
profile 06 builds clean U-Boot before compilation. The three lab source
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

## Board status

`./efw dice probe-test` checks the current vendor target read-only and
stops before upload. This is an offline BL32 artifact, **not a flashable
replacement**. The recorded UART log reports a 16 MiB gap between
Linux RAM banks at 0x08400000–0x09400000 and a 2/12/2 MiB core, TA and
shared memory split. The lab build uses the FIT load address 0x08400000,
14 MiB of secure RAM and 2 MiB of shared memory starting at 0x09200000.
The build checks the ELF entry, load segments including zero-fill, and
the raw image size against the gzip staging address 0x08600000. These are
candidate addresses. Confirm BL31 entry conventions, actual DDR protection,
Linux reservations, shared memory placement and signed FIT before boot.
Verify the OTP field mapping against the board revision before provisioning. The vendor security settings must remain unchanged.

The 2026-12-15 inventory of serial 49bb4dccb88f6d4d showed ATK-DLRK3588,
Linux 6.1.141, read-only SquashFS vroot, OP-TEE 3.13 (1e844e4c),
/dev/tee0 and /dev/teepriv0, executable tmpfs at /tmp, and no existing
tee-supplicant. Profile 06 has security level 0. The prior UART log
reports BL32 v1.20. The local vendor BL32 SHA-256 is
`76eeb0b48d3dbbbbac7988355de4d07a6d0bc71fbbe880333fffba9afb7b7e6b`.
A version string alone cannot authenticate the running image.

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

## Boot integration decision

The stock U-Boot loader expects a userta partition absent from profile 06.
For a later experiment, embed the signed TA in verified U-Boot and supply
it through the existing OP-TEE v2 loader interface. Check the two 2 MiB FIT
slots and update the offline package verifier together with that change.
Measure the final authenticated kernel, selected DTB, resource and ramdisk,
including verity parameters from signed init. The current rollback index
is zero. A signed security version and verifier policy are needed.

A restartable TA flag alone cannot enforce a once-per-boot lock. Require a
secure-world boot-phase boundary that closes before Linux, rejects late
initialization even after TA unload or crash, and denies normal credentials
in recovery. If the port cannot supply this guarantee, do not ship this
design as measured boot. Reevaluate secure-world integration separately.

Only after those gates should the lab CA certify a DeviceID, with a measured
Open-DICE issuer and separate non-CA TLS and challenge keys. The future
PKCS#11 module will expose leaf handles to OpenSSL. The verifier trusts the
installed SPL and evaluates boot identity only. Linux root may still use
the live signing service. No production or hardware-binding claim is made.
