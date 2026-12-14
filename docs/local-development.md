# Local development and remote RK3588 tests

Keep the SDK on the Linux builder. The Windows workstation only needs SSH,
ADB, rkdevtool-cli, the USB-connected board and WSL UART forwarding. No
Windows checkout is needed for routine builds.

## Start a private workspace

Run from the source checkout on x86-64 Linux with Docker. Use a native
filesystem with executable files and symlinks. Allow at least 100 GiB for
preparation plus 150 GiB for a build. Keep the workspace path for later
sessions. Temporary storage may be reclaimed by the host.

```sh
export EFW_WORK="$(mktemp -d "${TMPDIR:?}/efw.XXXXXXXX")"
printf 'Workspace %s\n' "$EFW_WORK"
docker build --build-arg BUILD_UID="$(id -u)" --build-arg BUILD_GID="$(id -g)" \
    --build-arg http_proxy --build-arg https_proxy --build-arg no_proxy --build-arg all_proxy \
    -t efw-rk3588:22.04 - < containers/Dockerfile
containers/run python3 -B -m unittest discover -s tests
containers/run python3 -B -m unittest discover -s generation
containers/run python3 release/audit-history.py HEAD
```

The container runs as your UID and GID. It sees this checkout read-only at
`/src`, the private workspace at `/work`, and temporary files under
`/work/tmp`. Keep keys and unrelated files outside both mounts. Build the
image again if the user IDs or Dockerfile change. Docker and the build wrapper
inherit the four lowercase proxy variables by name. The vendor scripts
record environment snapshots. Keep the entire workspace private.

## Rebuild from the pinned vendor release

Place the [original archive](preparation.md) in `$EFW_WORK`. For profile 06,
run the following inside the container through the wrapper.

```sh
containers/run python3 scripts/prepare.py prepare \
    /work/atk_dlrk3588_linux6.1_release_v1.0.0_20260417.tar.gz \
    /work/prepared --keep-pristine
containers/run bash release/fetch-verified-downloads.sh /work/cache
containers/run generation/fw-build --profile 06 --jobs 4 \
    --prepared /work/prepared/profile-06 --workspace /work/build06 \
    --download-cache /work/cache
```

Use new preparation and build destinations for each run. The
[build wrapper](../generation/README.md) calls the SDK's `build.sh` in a
disposable copy. Use the [owner verification procedure](../signing/README.md)
on a separate trusted signing environment. Only a verified `update.img`
is suitable for the following test. Never flash the unsigned 06 bundle.

## Replay edits without a Windows checkout

Keep the pristine tree from the initial preparation. After editing patches,
overlays or manifests, run the following with an unused output path.

```sh
containers/run python3 scripts/prepare.py replay \
    /work/prepared/atk_dlrk3588_linux6.1 /work/next-06
```

Pass `/work/next-06` as the next build’s `--prepared` input. The migration
workspace uses `/work/pristine` for the clean input and `/work/extra/buildroot/dl`
for the four extra downloads. Its pristine checkout was reconstructed offline
from the original WSL project metadata and vendor cache. Both inputs pass
the same inventory checks. Only the archive preparation command verifies
the original compressed archive itself. Use only trusted SDK snapshots.

## Keep Git history source-only

Edit the overlays or patches and update the corresponding SHA-256 and
modes in `manifest/files.json`. Reconstruct and verify a fresh tree. Review
`git diff --cached` before committing. Check the complete history after
committing with `containers/run python3 release/audit-history.py HEAD`.
Keep SDK data, downloads, keys, images and local workstation settings out of
Git. Check `git remote -v` and use `git push --dry-run origin main:main`
to check the proposed update. Only publish after explicit authorization.
For an empty origin the first authorized push is `git push -u origin main`.
On later pulls use `git pull --ff-only` and resolve any divergence deliberately.

## Test on the Windows host

Replace `BOARD_SERIAL` with the intended serial and confirm the model before changing board state. Multiple
ADB devices may be connected. Open the UART in a second terminal and keep
it open through boot.

```sh
ssh workstation 'adb devices'
ssh workstation 'adb -s BOARD_SERIAL shell cat /proc/device-tree/model'
ssh -t workstation 'wsl -d Ubuntu-22.04 -- picocom -b 1500000 /dev/ttyACM0'
```

After verifying the image and authorizing replacement of the board contents,
stage it from Linux. Compare both SHA-256 values and stop on any mismatch.

```sh
sha256sum "${IMAGE:?set IMAGE to the verified update.img}"
scp "$IMAGE" workstation:D:/rkflash_firmware/update.img
ssh workstation 'certutil -hashfile D:\rkflash_firmware\update.img SHA256'
```

Follow the workstation's `rockchip-flash-mode` procedure. From normal Linux
boot use the targeted ADB command below once. Check that exactly one Rockchip
device appears in Loader mode and corresponds to this board. Stop on ambiguity.

```sh
ssh workstation 'adb -s BOARD_SERIAL reboot loader'
ssh workstation 'rkdevtool-cli ld'
```

Only after confirming Loader mode, run the update from Windows storage.

```sh
ssh workstation 'cd /d D:\rkflash_firmware && rkdevtool-cli uf update.img'
```

Never program OTP or eMMC RPMB. Check the tool result and UART boot log,
then confirm the model, expected kernel and root mount after ADB reconnects.
For profile 06 check the verity mapping. If dmsetup is unavailable, confirm
the mapped device name is vroot and compare its full SHA-256 with the first
`hash_offset` bytes of the built rootfs image. Check the sector count times
512 equals `hash_offset`. Use the actual dm device mounted at root.

```sh
ssh workstation 'adb -s BOARD_SERIAL shell uname -a'
ssh workstation 'adb -s BOARD_SERIAL shell cat /proc/mounts'
```

For example, with `dm-0` mapped as `vroot`, use the following read-only checks.

```sh
ssh workstation 'adb -s BOARD_SERIAL shell cat /sys/block/dm-0/dm/name'
ssh workstation 'adb -s BOARD_SERIAL shell cat /sys/block/dm-0/size'
ssh workstation 'adb -s BOARD_SERIAL shell sha256sum /dev/dm-0'
profile="$EFW_WORK/build06/profile-06"
offset=$(sed -n 's/^hash_offset=//p' "$profile/producer/verity/security.info")
head -c "$offset" "$profile/owner/inputs/rootfs.img" | sha256sum
```

## Profile 06 board test on 2026-12-14

The source came from the migrated 65-project snapshot with all 34
customizations verified. The non-root Ubuntu 22.04 container ran
`generation/fw-build --profile 06 --prepared /work/sdk --workspace /work/build06 --jobs 24 --download-cache /work/extra/buildroot/dl`.
The SDK selected `06_atk_dlrk3588_auto2mipi_2hdmi_verified_defconfig`.

This was an incremental build. The vendor filesystem check rejected a
separate experiment with the whole SDK on tmpfs. To speed up the original
ext4 build, the replacement container mounted tmpfs only at
`/work/build06/sdk/buildroot/output` (96 GiB limit) and
`/work/build06/tmp` (4 GiB limit), retaining the SDK and logs on disk.
These mounts were applied **after** the wrapper prepared its private copy.
They are optional. Do not pre-create the wrapper's build destination.
The camera package needed `xxd`, now installed by the Dockerfile.
After checking the source, profile, tools and cache, the build resumed with
`./build.sh efw-neutral` from the disposable SDK and used the generator's
`collect` and `finish` functions to persist the bundle before teardown.
The normal wrapper runs those same stages automatically. A clean, uninterrupted
build of the final Dockerfile was not tested end to end.

An offline container signed with a disposable lab identity held in memory.
Both the signing check and a separate verification passed using the read-only
bundle. These SHA-256 values identify this run. Fresh builds and disposable
keys produce different values.

| Artifact | SHA-256 |
| --- | --- |
| Owner bundle SHA256SUMS | `58f7cd1635cc1eee09d9c2b1ca58293e0c16163195e08b27b55c514199ed7e93` |
| update.img on Linux and Windows | `6c643b4cd0443c6a2624e687618d3c914456c65a3accda0405c666431d6474e3` |
| Mapped root, 654483456 bytes | `0ee99ee7d3aad0729dabbdb3e8d7fcbadf14f91a66eab3280557668edc0be8d5` |

The optional updater `--verify` attempt stopped at backup GPT sector
244277215 after the loader write. The documented `rkdevtool-cli uf update.img`
completed with 768620032 bytes written and an automatic reboot. It reported
`verified: false`. Independent readback checked both GPT header and table
CRCs and matching partition entries. SHA-256 over the exact packaged
lengths of U-Boot, boot, recovery and rootfs matched the installed bytes.
UART showed FIT signature checks and dm-verity activation. Linux 6.1.141
mounted `/dev/mapper/vroot` read-only as SquashFS on two boots. The recovery
payload was checked by readback only.

**ADB workaround.** Both boots reached the UART shell before ADB connected.
The USB gadget service logged a busy controller. At the **board UART shell**,
run `/etc/init.d/S50usb-gadget.sh restart` once if this occurs. Then verify
the board serial with `adb devices` on Windows. This restored access on
both boots. Automatic USB gadget startup remains unresolved.
