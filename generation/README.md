# Build one ATK-DLRK3588 profile in a private workspace

For daily builds, run `./efw build -j 4` from the repository root after
[setup](../README.md#build-your-first-image). See [in-place development](../docs/local-development.md#edit-build-and-test)
for the underlying container command.
This mode keeps intermediate files in `sdk/development` and applies job
limits and hooks to container-only copies of the affected scripts.

## Clean release builds

For a new checkout, follow the [local setup guide](../docs/local-development.md). Supply the **pristine** SDK for 01 and the
**clean replayed** SDK for 06. For releases, `fw-build` copies the selected tree, rechecks it
using the preparation verifier, then runs only its disposable copy. It does
not use existing SDK outputs, an existing build workspace, board access,
flash utilities, or a developer/owner key directory.

```sh
containers/run generation/fw-build --profile 06 --prepared /work/sdk/review-01 \
  --workspace /work/output/build06 --jobs 2 --download-cache /work/cache/buildroot
# Run separately, not concurrently on a memory-limited host:
containers/run generation/fw-build --profile 01 --prepared /work/sdk/pristine \
  --workspace /work/output/build01 --jobs 2
```

The 06 download cache switch is optional; it allows exactly the four source
archives in `manifest/working-only-downloads.sha256`, after verifying their
digests. No hooks, local overrides, previous `host/`, `target/`, or generated
images are imported. `build.log` and the SDK remain in the workspace for
diagnostics. A failed check does not publish `stock-01/` or `profile-06/`.
Use a new workspace for each run. Buildroot downloads absent from the vendor
cache require working networking or separately authenticated source caches.

## Host and tool boundary

Target build host: non-root Ubuntu 22.04 LTS **x86-64**, a native Linux
filesystem with symlinks (e.g. ext4), simple paths without spaces, and a
vendor SDK toolchain installation. Budget at least 150 GiB free per full
profile including the private SDK copy, builds, logs and unpack checks;
available space requirements vary. Choose `--jobs` from 1 to 32 (default 2)
according to available CPUs and memory. On ~11 GiB RAM use `--jobs 2`, one full
build at a time. The wrapper bounds affinity and changes only three pinned
job-count expressions in its copy (U-Boot, kernel, Buildroot including Qt);
these changes do not edit firmware configuration.

Reference host package inventory, not a promise of byte-reproducibility:
Python 3 package `3.10.6-1~22.04.1`, make `4.3-4.1build1`, GCC package
`4:11.2.0-1ubuntu1`, device-tree-compiler `1.6.1-1`, cryptsetup-bin
`2:2.4.3-1ubuntu1.3`, cpio `2.13+dfsg-7ubuntu0.2`, fakeroot
`1.28-1ubuntu1`, openssl `3.0.2-0ubuntu1.31`. Install the vendor SDK's normal
kernel and Buildroot build prerequisites (not just these packages), including
C/C++ compiler, libc headers, make, git, bc, bison, flex, rsync, python,
gettext, pkg-config, lz4, libssl-dev, libgmp-dev, libmpc-dev, libncurses-dev,
fakeroot, cpio, unzip, ext4 utilities, GNU coreutils and gzip. Use the
archive-provided GCC 10.3-2021.07 aarch64 Linux cross toolchain, not a host
substitution. `fw-build` uses a clean environment and HOME, does not carry over
`RK_*`, `MAKEFLAGS`, SSH agents, signing paths or password variables.

`manifest/projects.json` pins source revisions, including rkbin. `fw-build`
additionally checks SHA-256 of `rkImageMaker`, `afptool`, `boot_merger`,
`rk_sign_tool` before build; `collect.py` checks the owner input pins.
`mkimage` and `fit_check_sign` are native binaries compiled by this very
U-Boot build and hashed in the output manifest, never substituted by distro
tools. Release outputs belong in ignored `output/` workspaces.
Use [the development workflow](../docs/local-development.md) to build unexported
edits with `--development` or test configuration with `--configure-only`.

## What is verified

**01:** Runs the factory defconfig and `./build.sh all`. `stock.py` validates
the complete RKFW/AFP pair: RK3588 tag, outer digest, exact ten-entry
member/path/LBA/capacity order, adjacent in-bounds ranges, fixed partition
sizes, and trailer. Both vendor unpackers must succeed; each actual member
and the outer loader must equal its build input. Both embedded and regenerated
package-file representations are checked; the reserved backup is not an image.
The published `stock-01/update.img` is an unsigned vendor-format flash image;
offline validation is not proof of bootability.

**06:** A separate `efw-neutral` vendor build-hook enforces the verified
defconfig, no-OTP FIT policy and fresh SPL, compiles `--raw-compile`, then
generates U-Boot ITS and a single externally positioned unsigned FIT. The
ordinary loader/all/sign/release paths and their key checks remain intact;
the neutral hook cannot be selected as a release. It runs the vendor kernel,
rootfs, dm-verity, verified initramfs and recovery-kernel stages. Two private
leaf scripts are derived from SHA-pinned vendor script bodies, stopping
before the sign/publish step. Both Linux payload sets are checked against the
vendor-built FITs; the packaged init must be the profile's exact init template
with the verified root hash and offset. Collection rejects keyed control DTBs,
signed Linux intermediates, unexpected U-Boot ITS blobs and wrong tool/input
pins. It never emits a MiniLoader, U-Boot release image or update container.

After the example build, **distribute `/work/build06/profile-06/owner/` as
one directory**. It contains exactly 12 regular files under `inputs/`, six
native executables under `tools/` and a matching `SHA256SUMS`. It is ready for
the [owner CLI](../signing/README.md), but is not a flashable release. The
producer prints the SHA-256 of `owner/SHA256SUMS`; authenticate that digest
through a separate trusted channel. Neither the owner nor the producer needs
to regenerate the manifest.

```sh
# Lab acceptance (disposable identities; no production key involved):
install -d -m 0700 /work/owner-scratch
TMPDIR=/work/owner-scratch python3 signing/acceptance.py /work/build06/profile-06/owner
# On the signing host, after authenticating the manifest digest and bundle:
TMPDIR=/work/owner-scratch python3 signing/owner.py sign \
  --bundle /work/build06/profile-06/owner --manifest-sha256 "$AUTHENTICATED_SHA256" \
  --key /private/owner.key --cert /private/owner.crt --out /work/new-signed-result
```

`/work/build06/profile-06/producer/` remains with the builder:
* The producer uses **parameter-atk-verified.txt** (`GROW_ALIGN: 1`) for the
  vendor 06 build, retaining it, misc/oem/userdata under `evidence/`. The
  standalone signer's specified reduced package uses **stock parameter.txt**
  (`GROW_ALIGN: 0`) in `inputs/`, not the evidence parameter. Do not rename
  one to the other. The full partition LBAs agree; the owner packaging contract
  does not include payloads for misc, backup, oem, userdata.
* `its/{boot,recovery,uboot}/` retain the relocatable raw ITS and matching
  inputs; `verity/security.info` records the verified image metadata. These
  are not scripts or release templates for the signer to execute.
* The producer's own `SHA256SUMS` records only the remaining evidence, relative
  to `producer/`. Do not distribute ITS/evidence as part of the owner product.

The parser regression `python3 -B generation/test_stock.py` exercises a
synthetic complete layout, rechecksummed mutations (member/path/LBA/size/
range) and bad outer checksum. End-to-end owner acceptance is separate and
requires fresh profile-06 output; see `signing/README.md`.
`python3 -B generation/test_neutral.py` builds a tiny synthetic DTB and checks
that truncated FIT data, mutated bytes, and a substituted resource fail
collection without generating any key.
