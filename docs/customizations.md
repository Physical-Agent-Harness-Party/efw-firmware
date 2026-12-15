# Changes to the ATK-DLRK3588 Linux 6.1 SDK

The baseline is the 2026-04-17 vendor release. The [inventory](../manifest/files.json)
covers 34 paths across four SDK projects. Profile 01 remains the unsigned
vendor configuration. Profile 06 adds a verified boot path for the same
two-MIPI, two-HDMI board.

| Project | What changes in profile 06 |
| --- | --- |
| Rockchip device scripts | Select the verified U-Boot and kernel configuration, build SquashFS and the verification initramfs, check partition capacity, and reject incompatible security settings. |
| U-Boot and SPL | Require FIT signatures. Check the selected configuration and payload hashes before using the kernel, ramdisk, device tree and resource image. Bound resource reads and select the board DTB from the authenticated resource. Restrict alternative boot paths. |
| Linux 6.1 | Enable device mapper, dm-verity and SHA-256. Validate multi-DTB inputs and stage resource packing separately so tool failures cannot silently publish an incomplete image. |
| Buildroot | Build a small initramfs that finds the GPT rootfs partition, uses the signed root hash and offset to activate dm-verity, then mounts SquashFS read-only. If verification setup fails, init stops before switching to the root filesystem. |

## Building and distributing changes

The source repository pins the vendor projects, links and download cache.
It distributes patches and overlays, including the two changes derived from
stock board files. The full vendor SDK, compiler binaries, keys and generated
images stay out of Git.

The [generator](../generation/README.md) prepares unsigned inputs without
an owner key. The [offline signer](../signing/README.md) creates a loader,
U-Boot, boot and recovery package with the verified root filesystem. It checks
the actual packaged payloads, partition layout, signatures and verity data
after unpacking. The package uses the stock partition parameter and omits
userdata, misc and OEM payloads. Back up data before a full update.

The trust chain starts at the installed SPL. There is no BootROM trust
anchor or rollback protection in this profile. Root integrity does not imply
confidentiality or cover writable partitions. Keep OTP and eMMC RPMB unchanged during normal builds and updates.

## Optional DICE firmware

[The DICE lab build](../dice/README.md) starts from a verified profile 06
bundle and creates a separate signing bundle with upstream OP-TEE. The
base build measures boot. The opt-in identity runtime lets OpenSSL request
signatures through PKCS#11 after enrollment. The original profile 06
bundle and its default signing selection stay unchanged.
