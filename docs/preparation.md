# Reconstruct the profile 06 source tree

This repository stores local source changes, not a board SDK or a firmware
image. Obtain the exact ATK-DLRK3588 Linux 6.1 release separately from the
vendor. The filename ends in `.tar.gz`; the file is actually **bzip2**. Match
the size and SHA-256 in [`archive.json`](../manifest/archive.json). This pins
the observed release bytes; it is not a vendor signature or a license grant.

From this repository, on a Linux filesystem with working symlinks and executable
mode bits, using Python 3.9+, Git, bzip2 (optional faster `lbzip2`), and GNU cp:

```sh
python3 scripts/prepare.py prepare \
  /path/to/atk_dlrk3588_linux6.1_release_v1.0.0_20260417.tar.gz \
  /tmp/opencode/profile06-fresh --keep-pristine
python3 scripts/prepare.py verify --pristine \
  /tmp/opencode/profile06-fresh/atk_dlrk3588_linux6.1
python3 scripts/prepare.py verify /tmp/opencode/profile06-fresh/profile-06
```

Use a **nonexistent** destination with ample free space (allow 100 GiB for
two checkouts). Run unprivileged. Checks happen before any build: pin the
archive, extract into a private new directory, reject special files, escaping
links, duplicate entries and writes through links, check out the SDK using
the bundled repo tool with local-only sync, then reconcile **all 65** projects.
The command never fetches a project, builds, signs, flashes, writes OTP or
accesses RPMB. Failure retains the workspace for diagnosis. Do not retry in
the same directory or run a sync/reset/clean in an existing working SDK.

`--keep-pristine` retains the checked-out original and applies deltas in an
independent working copy. Without it the verified original is patched in the
new extraction directory. No changes are made to the input tar or to another
SDK checkout. `verify` is a **pre-build** check: generated or unrelated files
are not allowed. It checks selected manifest bytes, Git refs and worktree
changes, the repo-created links, download cache, final SHA-256s and modes.
It does not certify a firmware image, inspect hardware or validate a signing
chain. The SDK's hidden `.repo/` control area is not published.

**Verification record (2026-12-11):** offline sync completed from the pinned
archive. The pristine checkout passed with all 65 refs, all 14 links and no
local source paths. A separate full copy with the profile applied passed with
the same refs/links, the pinned 1,137-file download cache, and exactly 34
curated source paths matching the working SDK by SHA-256 and mode. Five
archive/inventory unit tests and the standalone resource bounds test passed.

## Inventory and ownership boundary

| Inventory | What it records |
| --- | --- |
| [`projects.json`](../manifest/projects.json) | Effective manifest after resolving includes and remove/re-add entries. Project name, path, full vendor tag/ref, resolved commit, and disposition. 61 vendor-only; four customized. |
| [`linkfiles.json`](../manifest/linkfiles.json) | All 14 repo-managed symlinks and exact relative target strings, including the untracked RTOS `drivers/rockit` link. No generated copyfiles. |
| [`derived.json`](../manifest/derived.json) | Profile 06 board definition derives from stock profile 01; its partition parameter derives from stock `parameter.txt`. Copy those *inside* the disposable SDK, then apply the two small local patches rather than publishing whole vendor files. |
| [`files.json`](../manifest/files.json) | Expected postimage bytes and POSIX modes from the working SDK, covering 26 patched tracked files and eight new files (two derived, six overlay). |
| [`download-cache.json`](../manifest/download-cache.json) | Count and aggregate SHA-256 of vendor `buildroot/dl` regular files. The aggregate hashes sorted relative paths, NUL, lowercase SHA-256 of contents, and newline. |
| [`patches/`](../patches/), [`overlay/`](../overlay/) | Device build and policy scripts, kernel multi-DTB handling/configuration, Buildroot verified init, U-Boot policy/verification and resource bounds. The patches capture **preexisting** SDK edits, including preexisting signing-related shell changes. Preparation does not execute them. |
| [`tests/resource-bounds-test.c`](../tests/resource-bounds-test.c) | Standalone, authored host regression from the working SDK's evidence directory; not part of the installed firmware. |

The selected manifest symlink points to
`release/atk_dlrk3588_linux6.1_release_v1.0.0_20260417.xml` inside the vendor
manifest checkout. Canonical files are patched, not copies through aliases:
`kernel` points to `kernel-6.1`; `build.sh` to
`device/rockchip/common/scripts/build.sh`; `.chip` and `rk3588` inside
`device/rockchip` both point to `.chips/rk3588`. In `common/build-hooks`,
`10-kernel.sh`, `60-security.sh`, `70-loader.sh` and `99-all.sh` point to
`../scripts/mk-{kernel,security,loader,all}.sh`, respectively. Those tracked
links remain vendor files. Top-level `common -> device/rockchip/common` and
`rockdev -> output/firmware`, and `output/defconfig` pointing to profile 06,
are build-time convenience links, not overlay inputs.

## Local-only exclusions

The working-tree sweep used `git status --short --untracked-files=all` and
`git ls-files --others --ignored --exclude-standard --directory` in every
project. The latter collapses ignored directories, so these are **entries,
not file totals**: Buildroot 2 (`dl/`, `output/`), HAL 4 (nested projects),
kernel 13,080, RTOS 2 (nested project/vendor link), and U-Boot 2,126. No
other project reported ignored entries. No index entries were marked
assume-unchanged or skip-worktree. The clean verifier also checks ignored
files, instead of treating `git status` alone as proof of cleanliness.

* Buildroot `dl/` already includes vendor downloads in the pinned archive.
  Keep that cache in the disposable SDK, **not** this repository. Working-tree
  additions are the four [digest-pinned downloads](../manifest/working-only-downloads.sha256)
  (cryptsetup, json-c, libargon2, LVM2) and five zero-byte `.lock` files for
  these four packages and `linux`. They are dependencies/cache, not authored
  firmware. The Chromium package is present in the archive; its local copy
  is not needed. A later build may need to obtain dependencies
  separately; clean preparation is not an offline full-build promise.
* Ignore `buildroot/output/`, kernel/U-Boot `.config*`, `.cmd`, `.o`, DTBs,
  compressed payloads, FIT/SPL staging, host tools, initramfs and generated
  kernel files. Specific untracked U-Boot files:
  `bl31_0x00060000.bin.{gz,digest}`, `tee.bin.{gz,digest}` and
  `examples/standalone/rkspi` are outputs, not source.
* Do not follow, copy or publish the working `u-boot/keys` symlink or its
  external target. No key, certificate, password, generated signed artifact,
  vendor firmware/toolchain blob, Buildroot download, `.repo/` object, or
  complete vendor source tree belongs in this repo.
* Exclude the entire working `output/` tree: environment snapshots, logs,
  packaged and unpacked images, firmware links, ephemeral UART/device
  observations, trial/restore helpers, and generated verification reports.
  Only the reviewed standalone C regression is retained as source under
  `tests/`. Do not recreate `rockdev`, device sessions or external scratch
  directories. Root `AGENTS.md` is workstation policy, not a firmware input.

To exercise the archive guard without the SDK, run
`python3 -B tests/test_archive.py`. To run the bounds regression against a
prepared SDK, set `SDK` to its path:

```sh
testdir=$(mktemp -d)
cc -Wall -Werror -I "$SDK/u-boot/arch/arm/mach-rockchip" \
  tests/resource-bounds-test.c -o "$testdir/resource-bounds"
"$testdir/resource-bounds"
```
