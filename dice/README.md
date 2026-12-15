# RK3588 factory-key feasibility probe

This is a disposable development experiment. It never enrolls a DeviceID,
updates firmware, or participates in `export-signing`. The public vendor SDK
TA signing identity is suitable only for testing. It cannot establish that
only our application can load under this UUID.

## Status and commands

After `./efw setup`, run `./efw dice probe-build`. The command builds a
diagnostic container, checks the Buildroot-pinned OP-TEE client 4.0.0
archive, and cross-compiles a signed AArch64 TA, static client and restricted
supplicant. The output is under `output/dice-probe-*/`. The supplicant
dispatches only TA loading and shared memory allocation/free. It links
neither the filesystem handler nor RPMB implementation.

`./efw dice probe-test` performs read-only target checks via the workstation.
**Hardware execution is blocked before upload.** The shipping BL32 has
no verified first-use safety case. There is no override flag. Do not run
the vendor test application, which logs the derived key.

The 2026-12-15 inventory of serial 49bb4dccb88f6d4d showed ATK-DLRK3588,
Linux 6.1.141, read-only SquashFS vroot, OP-TEE 3.13 (1e844e4c),
/dev/tee0 and /dev/teepriv0, executable tmpfs at /tmp, and no existing
tee-supplicant. Profile 06 has security level 0. The prior UART log
reports BL32 v1.20. The local vendor BL32 SHA-256 is
`76eeb0b48d3dbbbbac7988355de4d07a6d0bc71fbbe880333fffba9afb7b7e6b`.
A version string alone cannot authenticate the running image.

## Why the hardware gate is closed

Rockchip TEE SDK Guide V1.16.1 §§9.3, 14.3.4 and 15.2.5 describe a
factory-derived Hard HUK and user TA derivation. The SDK wrapper opens
the system PTA and invokes PTA_SYSTEM_DERIVE_TA_UNIQUE_KEY. It has no
explicit storage or provisioning request. The implementation behind that
call is proprietary. The diagram separates storage protection at security
level 0 from other key uses, but does not establish which secret this
particular binary uses, its entropy or its first-use behavior.

Before enabling a specific binary, obtain vendor evidence or review matching
source covering TA loading, first derivation on blank OEM fields, repeated
derivation and error paths. Require no OTP programming, security-level
transition or RPMB access. Confirm the image identity against the reviewed
binary and require a matching boot record. Treat unexpected firmware,
unknown provisioning behavior or a competing supplicant as a stop condition.
Do not substitute upstream BL32 to answer this question.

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
in recovery. If the vendor cannot supply this guarantee, do not ship this
design as measured boot. Reevaluate secure-world integration separately.

Only after those gates should the lab CA certify a DeviceID, with a measured
Open-DICE issuer and separate non-CA TLS and challenge keys. The future
PKCS#11 module will expose leaf handles to OpenSSL. The verifier trusts the
installed SPL and evaluates boot identity only. Linux root may still use
the live signing service. No production or hardware-binding claim is made.
