# ATK-DLRK3588 firmware customizations

See [local container builds and remote board tests](docs/local-development.md)
for the Linux development workflow and [SDK changes](docs/customizations.md)
for the differences between profiles 01 and 06.

This is a source delta against ATK's 2026-04-17 RK3588 Linux 6.1 SDK,
not a mirror of the SDK. Bring your own copy of the pinned vendor archive.
Use a separate writable Linux filesystem for build outputs. Do not run
preparation or generation inside an existing SDK checkout.

1. **Prepare** disposable SDK trees following [the preparation guide](docs/preparation.md).
   Keep the pristine tree for profile `01`; use the reconstructed tree for `06`.
2. **Build** with [`generation/fw-build`](generation/README.md) (see `--help`). Profile `01` is the
   vendor unsigned workflow. Profile `06` is the verified-boot workflow:
   its handoff to the owner is a signing bundle, not a flashable release.
   No owner key belongs on the build machine.
3. **Sign and verify** the profile `06` bundle using the [owner tool](signing/README.md)
   on a trusted signing host. Authenticate the bundle and its executable tools
   independently before exposing a signing key. A checksum distributed with
  a bundle is useful for transfer integrity, not signer authorization.

To obtain the four additional Buildroot downloads independently of any existing
SDK, run `bash release/fetch-verified-downloads.sh /path/to/new-cache`
and pass that directory as `--download-cache` to the profile `06` build.

The verified profile starts its trust chain at the installed SPL. Packaged
U-Boot and SPL must contain the matching owner's public verification material.
The read-only SquashFS root is authenticated through dm-verity parameters
embedded in the signed normal initramfs. Nothing in this workflow establishes
a BootROM trust anchor or anti-rollback policy. Do not program OTP or eMMC RPMB.

The vendor archive, download caches, cross-compilers, built bundles, flash
images and private keys are not distributed through this repository.

GitHub's source-check workflow exercises the lightweight tests without
downloading the vendor SDK. It is not a firmware build or a hardware test.
Full release acceptance needs the separately supplied pinned SDK, a supported
Linux build host, and disposable signing keys on the test signing host.
