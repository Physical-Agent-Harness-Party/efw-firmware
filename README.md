# ATK-DLRK3588 firmware customizations

Start with [统一入口与离线签名](docs/efw.md) for host prerequisites and SDK setup.

```sh
./efw setup --archive "$ARCHIVE"    # once, or use --sdk-url "$SDK_URL"
./efw build -j 4                    # profile 06 in place
./efw export-signing                # hand off to an offline signer
# Alternatively sign a trusted build locally with your own test key
./efw sign --key "$KEY" --cert "$CERT" --out output/signed-01
./efw verify --cert "$CERT" --image output/signed-01/update.img
./efw export                        # preview SDK changes for Git
```

See [local container builds and remote board tests](docs/local-development.md)
for the Linux development workflow and [SDK changes](docs/customizations.md)
for the differences between profiles 01 and 06.

This is a source delta against ATK's 2026-04-17 RK3588 Linux 6.1 SDK,
not a mirror of the SDK. Bring your own copy of the pinned vendor archive.
Keep persistent local data in the Git-ignored directories `sdk/`, `cache/`,
`output/` and `logs/`. Reserve `$TMPDIR` for temporary files. Use a new
destination when preparing or replaying an SDK.

1. **Prepare** the local SDK trees with [the setup guide](docs/local-development.md).
   Keep the pristine tree for profile `01`; use the reconstructed tree for `06`.
2. **Build** with [`generation/fw-build`](generation/README.md) (see `--help`). Profile `01` is the
   vendor unsigned workflow. Profile `06` is the verified-boot workflow:
   its handoff to the owner is a signing bundle, not a flashable release.
   Keep production keys on the independent signing host.
3. **Sign and verify** the profile `06` bundle using the [owner tool](signing/README.md)
   on a trusted signing host. Authenticate the bundle and its executable tools
   independently before exposing a signing key. A checksum distributed with
   a bundle is useful for transfer integrity, not signer authorization.

For daily development, edit `sdk/development/`, build with `--development`,
then run `python3 scripts/delta.py` to preview the source changes for Git.
Only `--write` exports them. For offline signing, transfer the standalone
`efw-sign` launcher, its Docker image and the authenticated owner bundle.
The signing host can generate its own OpenSSL key without an SDK checkout.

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
