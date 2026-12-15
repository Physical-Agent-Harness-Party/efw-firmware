# Local development and remote RK3588 tests

Keep the SDK on the Linux builder. The Windows workstation only needs SSH,
ADB, rkdevtool-cli, the USB-connected board and WSL UART forwarding. No
Windows checkout is needed for routine builds.

## Persistent project layout

Run commands from the Git checkout on x86-64 Linux. Use an ext4 filesystem
with working symlinks and executable permissions. Budget 100 GiB for
preparation and 150 GiB for a full build. These local directories are ignored
by Git. Back up important work independently.

| Host path | Build container | Purpose |
| --- | --- | --- |
| `sdk/pristine/` | `/work/sdk/pristine` | Unmodified vendor checkout, read-only |
| `sdk/development/` | `/work/sdk/development` | Editable SDK with reusable build outputs |
| `cache/buildroot/` | `/work/cache/buildroot` | Four extra pinned downloads, read-only |
| `output/` | `/work/output` | Build workspaces, bundles and local images |
| `logs/` | `/work/logs` | Build and hardware test records |
| Private directory under `$TMPDIR` | `/work/tmp` | Temporary scratch removed on exit |

The migrated SDK was reconstructed offline from the WSL vendor metadata
and download cache. It passed the pristine and customized inventory checks.
Only preparation from the release archive checks the compressed archive.
The original migration test used `output/profile-06/owner/` with
`update.img` and `lab.crt` alongside it. Current `./efw build` runs print a
new bundle path under `output/build-06-*/`. Keep private signing
keys on a separate signing host. The builder can access all of `output/`.

## Set up a fresh clone

Set `ARCHIVE` to the [pinned vendor archive](../manifest/archive.json).
For daily development, use the wrapper from the repository root.

```sh
./efw setup --archive "$ARCHIVE"
./efw build -j 4
./efw export
```

The last command previews changes. Use `./efw export --write` after review.
See [signing and verification](../README.md#sign-profile-06) for the
next step. For the enrolled board, [run the DICE test](../dice/README.md#physical-dice-test-on-2026-12-15)
without reflashing. A stock or standard profile 06 update replaces the lab runtime.

### Manual setup for troubleshooting

The commands below cover the build environment and SDK preparation.
Skip them after successful wrapper setup. Use `./efw setup` to prepare
the standalone signing image as well.

Skip the archive and download steps if the directories already exist.
Use an existing host `TMPDIR`. The runner forwards the four lowercase proxy
variables. Vendor logs can contain environment snapshots, so keep the
workspace private.

```sh
unset EFW_WORK
mkdir -p -m 700 sdk cache output logs
docker build --build-arg BUILD_UID="$(id -u)" --build-arg BUILD_GID="$(id -g)" \
    --build-arg http_proxy --build-arg https_proxy --build-arg no_proxy --build-arg all_proxy \
    -t efw-rk3588:22.04 - < containers/Dockerfile
containers/run python3 -B -m unittest discover -s tests
containers/run python3 -B -m unittest discover -s generation
```

For an initial checkout, set `ARCHIVE` to the [pinned vendor release](preparation.md).
Run the following only with new destinations.

```sh
python3 scripts/prepare.py prepare "${ARCHIVE:?}" sdk/initial --keep-pristine &&
    mv -T sdk/initial/atk_dlrk3588_linux6.1 sdk/pristine &&
    mv -T sdk/initial/profile-06 sdk/development
bash release/fetch-verified-downloads.sh cache/buildroot
```

The older external workspace mode is available by setting `EFW_WORK` to
a separate owned mode-0700 directory. That mounts it as `/work` instead of
using the project directories. Leave it unset for the commands below.

## Edit, build and test

Edit source in `sdk/development`. Keep vendor Git revisions and indexes
unchanged. For daily builds, run `./efw build -j 4`. The lower-level
example below builds in place and saves the log and unsigned
bundle in a **new** result directory. Change `dev-01` on the next run.
The SDK and its intermediate outputs stay in the same place across runs.

```sh
containers/run generation/fw-build --profile 06 --development --jobs 4 \
    --prepared /work/sdk/development --workspace /work/output/dev-01 \
    --download-cache /work/cache/buildroot
```

Append `--configure-only` to run just `build.sh` configuration. A repeated
configuration reuses the compiled Kconfig tools. Each component controls
its own rebuilds. The verified profile still runs `make distclean` for
U-Boot. Buildroot may need a package rebuild after local edits. Use a
clean release build for reproducibility.

Only this development invocation mounts `sdk/development` writable.
The runner copies two small script directories and two scheduler files
into temporary storage and mounts them over the originals in the container.
Job limits and keyless build hooks live there for one invocation. The SDK
itself is never copied in this mode. Changes to pinned scripts or tools
may require review and updated hashes before building. Keep signing keys
outside all mounted directories.

Development builds trust your edited checkout and skip the clean source
and full download inventory checks. They still check tool hashes and any
four extra downloads supplied above. Export source edits separately after
testing. The wrapper does not publish changes to Git.

Send the owner bundle to the [independent signer](../signing/README.md)
and authenticate the printed manifest digest separately. Only a verified
signed image should be programmed. For unsigned stock profile 01 use
`--profile 01 --prepared /work/sdk/pristine` with a new workspace and omit
`--development` and `--download-cache`.

## Export after testing

Run these on the host. The first command previews the destination files.
The second writes patches for tracked vendor edits, overlays for explicitly
included new sources, derived configuration diffs and updated manifests.
It refuses missing inventory entries, unreviewed paths and dirty export
destinations. For each new or newly modified path outside the manifest,
append e.g. `--include u-boot/include/my_board.h` to both delta commands.
The preview skips untracked files ignored by vendor Git rules and known
U-Boot outputs. Review deletions, ignored sources and reversions manually.

```sh
python3 scripts/delta.py
python3 scripts/delta.py --write
git status --short -- patches overlay manifest
git diff -- patches overlay manifest
python3 scripts/prepare.py replay sdk/pristine sdk/review-01
```

Replay always uses a new destination. For a release, build the replayed
tree with `--prepared /work/sdk/review-01` and omit `--development` so
the tracked inventory is enforced. Stage only reviewed source changes,
including new files. Review `git diff --cached`, then commit and run
`python3 release/audit-history.py HEAD` before publishing.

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
profile="output/profile-06"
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
