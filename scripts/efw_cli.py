"""Unified ATK-DLRK3588 development and signing commands."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "generation"))
sys.path.insert(0, str(ROOT / "scripts"))
from handoff import INPUTS, TOOLS, manifest
from stock import digest, require

PROXIES = ("http_proxy", "https_proxy", "no_proxy", "all_proxy")
LATEST = "latest-06.json"


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def private(name):
    path = ROOT / name
    require(not path.is_symlink(), f"Refusing symlink {path}")
    path.mkdir(mode=0o700, exist_ok=True)
    require(path.is_dir() and path.stat().st_uid == os.getuid()
            and path.stat().st_mode & 0o777 == 0o700, f"Require private owned directory (0700) {path}")
    return path


def sdk_archive(args):
    pin = json.loads((ROOT / "manifest/archive.json").read_text())
    archive = args.archive or ROOT / "cache" / pin["filename"]
    if args.sdk_url and not archive.exists():
        require(args.sdk_url.startswith("https://"), "SDK download requires HTTPS")
        with tempfile.TemporaryDirectory(dir=archive.parent) as stage:
            part = Path(stage) / "download"
            run("curl", "--proto", "=https", "--proto-redir", "=https", "--fail", "--location",
                "--output", part, "--url", args.sdk_url)
            require(part.stat().st_size == pin["bytes"] and digest(part) == pin["sha256"],
                    "Downloaded SDK does not match manifest/archive.json")
            os.link(part, archive)
    require(archive.is_file(), f"Supply --archive FILE or --sdk-url HTTPS_URL, or place SDK at {archive}")
    return archive


def setup_sdk(args):
    sdk = private("sdk")
    stock, dev = sdk / "pristine", sdk / "development"
    if any(os.path.lexists(p) for p in (stock, dev)):
        for tree in (stock, dev):
            require(not tree.is_symlink() and (tree / ".repo").is_dir()
                    and (tree / "build.sh").is_file(), f"Incomplete SDK layout at {tree}, preserving all files")
        require((dev / "device/rockchip/.chips/rk3588/06_atk_dlrk3588_auto2mipi_2hdmi_verified_defconfig").is_file(),
                "Missing profile 06, preserving existing SDK")
        print("Reusing local SDKs, keeping all edits and build outputs.", flush=True)
        return
    initial = sdk / "initial"
    require(not os.path.lexists(initial), f"Inspect previous incomplete setup at {initial}")
    run(sys.executable, ROOT / "scripts/prepare.py", "prepare", sdk_archive(args), initial, "--keep-pristine")
    (initial / "atk_dlrk3588_linux6.1").rename(stock)
    (initial / "profile-06").rename(dev)
    initial.rmdir()


def setup(args):
    require(platform.system() == "Linux" and platform.machine() == "x86_64" and os.getuid() != 0,
            "Run as an ordinary user on x86-64 Linux")
    for name in ("docker", "curl", "git", "bzip2", "cp", "flock", "sha256sum"):
        require(shutil.which(name), f"Missing host tool {name}")
    run("docker", "info", stdout=subprocess.DEVNULL)
    for name in ("cache", "logs", "output", "dist"):
        private(name)
    setup_sdk(args)
    cache = ROOT / "cache/buildroot"
    if not os.path.lexists(cache):
        with tempfile.TemporaryDirectory(dir=cache.parent) as stage:
            new = Path(stage) / "buildroot"
            run("bash", ROOT / "release/fetch-verified-downloads.sh", new)
            new.rename(cache)
    for line in (ROOT / "manifest/working-only-downloads.sha256").read_text().splitlines():
        expected, path = line.split("  ")
        item = cache / Path(path).relative_to("buildroot/dl")
        require(item.resolve() == item and item.is_file() and digest(item) == expected,
                f"Missing or corrupt download {item}")
    docker = ["docker", "build"]
    for key in PROXIES:
        docker.extend(["--build-arg", key])
    with (ROOT / "containers/Dockerfile").open("rb") as recipe:
        run(*docker, "--build-arg", f"BUILD_UID={os.getuid()}", "--build-arg",
            f"BUILD_GID={os.getgid()}", "-t", "efw-rk3588:22.04", "-", stdin=recipe)
    run(*docker, "-t", "efw-sign:1", ROOT / "signing")
    print("Ready. Run ./efw build")


def unique(prefix):
    return prefix + "-" + time.strftime("%Y%m%d-%H%M%S") + "-" + str(os.getpid())


def build(args):
    require(not os.getenv("EFW_WORK"), "Unset EFW_WORK to use project-local SDKs")
    dev = args.profile == "06"
    tree = "development" if dev else "pristine"
    require((ROOT / "sdk" / tree / "build.sh").is_file(), "Run ./efw setup first")
    work = private("output") / unique("build-" + args.profile)
    command = [ROOT / "containers/run", "generation/fw-build", "--profile", args.profile,
               "--jobs", str(args.jobs), "--workspace", "/work/output/" + work.name,
               "--prepared", "/work/sdk/" + tree]
    if dev:
        command.extend(["--development", "--download-cache", "/work/cache/buildroot"])
    if args.configure_only:
        command.append("--configure-only")
    print(f"Build log: {work}/build.log", flush=True)
    run(*command)
    if args.configure_only:
        return
    if not dev:
        print(work / "stock-01/update.img")
        return
    owner = work / "profile-06/owner"
    pin = digest(owner / "SHA256SUMS")
    state = private("dist") / LATEST
    with tempfile.TemporaryDirectory(dir=state.parent) as stage:
        tmp = Path(stage) / LATEST
        tmp.write_text(json.dumps({"build": work.name, "sha256": pin}) + "\n")
        tmp.replace(state)
    print(f"Bundle: {owner}\nManifest SHA256: {pin}")


def select_bundle(args):
    if args.bundle is not None:
        require(args.manifest_sha256, "An explicit --bundle requires --manifest-sha256")
        owner, pin = args.bundle.resolve(strict=True), args.manifest_sha256
        require(not owner.is_relative_to(ROOT / "docs/references"), "Reference bundles are forbidden")
    else:
        state = private("dist") / LATEST
        require(state.is_file() and not state.is_symlink(),
                "Run ./efw build first or supply --bundle and --manifest-sha256")
        record = json.loads(state.read_text())
        require(re.fullmatch(r"build-06-[0-9-]+", record["build"]), "Invalid build record")
        owner = ROOT / "output" / record["build"] / "profile-06/owner"
        pin = args.manifest_sha256 or record["sha256"]
    check = owner / "SHA256SUMS"
    require(check.resolve() == check and check.is_file() and digest(check) == pin,
            "Wrong bundle manifest SHA256")
    print(f"Bundle: {owner}\nManifest SHA256: {pin}", flush=True)
    return owner, pin


def signing(args):
    owner, pin = select_bundle(args)
    cmd = [ROOT / "signing/efw-sign", args.command, "--bundle", owner,
           "--manifest-sha256", pin, "--cert", args.cert]
    if args.command == "sign":
        out = args.out or private("output") / unique("signed")
        run(*cmd, "--key", args.key, "--out", out)
    else:
        run(*cmd, "--image", args.image)


def copy_owner(source, dest, pin):
    # Only copy the exact files specified by the handoff contract.
    dest.mkdir()
    require({p.name for p in source.iterdir()} == {"inputs", "tools", "SHA256SUMS"},
            "Unexpected bundle entries")
    inputs = INPUTS
    if os.path.lexists(source / "inputs/dice-authority.bin"):
        inputs = inputs | {"dice-authority.bin"}
    for folder, expected in (("inputs", inputs), ("tools", TOOLS)):
        directory = source / folder
        require(not directory.is_symlink() and {p.name for p in directory.iterdir()} == expected,
                f"Unexpected {folder} entries")
        (dest / folder).mkdir()
        for name in expected:
            path = directory / name
            require(not path.is_symlink() and path.is_file() and path.stat().st_size
                    and (folder != "tools" or os.access(path, os.X_OK)), f"Invalid bundle file {path}")
            target = dest / folder / name
            shutil.copyfile(path, target)
            target.chmod(0o755 if folder == "tools" else 0o644)
    manifest(dest)
    require(digest(dest / "SHA256SUMS") == pin, "Exported files differ from trusted manifest")


def enrollment_ca(path):
    resolved = path.resolve(strict=True)
    require(not resolved.is_relative_to(ROOT / "docs/references"), "Isolated reference path")
    with os.fdopen(os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 2048,
                "Expected a regular DER enrollment CA file of 1 to 2048 bytes")
        data = f.read(2049)
    require(len(data) == info.st_size, "Enrollment CA changed while reading")
    return data


def dice_firmware(args):
    import dice_probe
    source, pin = select_bundle(args)
    authority = args.owner_spki_sha512
    require(not args.identity_runtime or authority, "Identity runtime requires --owner-spki-sha512")
    require(args.enrollment_ca is None or args.identity_runtime,
            "--enrollment-ca requires --identity-runtime")
    require(not args.lab_identity or (args.identity_runtime and args.enrollment_ca),
            "--lab-identity requires --identity-runtime and --enrollment-ca")
    if args.factory_token_sha256 is not None:
        require(not args.identity_runtime and authority and
                re.fullmatch("[0-9a-f]{64}", args.factory_token_sha256),
                "Factory requires an owner, no identity runtime and a lowercase SHA256 token digest")
    ca = enrollment_ca(args.enrollment_ca) if args.enrollment_ca is not None else None
    if authority is not None:
        require(re.fullmatch("[0-9a-fA-F]{128}", authority) and int(authority, 16),
                "Expected nonzero SHA-512 of owner DER SubjectPublicKeyInfo")
    require(not os.path.lexists(source / "inputs/dice-authority.bin"), "Requires stock profile 06")
    with tempfile.TemporaryDirectory(dir=private("output")) as stage:
        bundle = Path(stage) / "owner"
        copy_owner(source, bundle, pin)
        if args.identity_runtime:
            import dice_bridge
            runtime = Path(stage) / "runtime"
            pin = dice_bridge.install_runtime(bundle, pin, runtime, ca, lab_identity=args.lab_identity)
            dest = dice_probe.build(bundle, pin, authority, early=runtime)
            runtime.rename(dest / "runtime")
        else:
            dest = dice_probe.build(bundle, pin, authority, factory=args.factory_token_sha256)
        (bundle / "SHA256SUMS").unlink()
        manifest(bundle)
        bundle.rename(dest / "owner")
    if args.factory_token_sha256:
        print("WARNING factory BL32 can irreversibly program HUK with pre-Linux UART authorization")
    else:
        print("Lab firmware for boot testing only. BL32 OTP provisioning is disabled.")
    print(f"Lab bundle: {dest / 'owner'}\nLab manifest SHA256: {digest(dest / 'owner/SHA256SUMS')}")


def export_signing(args):
    owner, pin = select_bundle(args)
    out = args.out or private("dist") / unique("handoff")
    require(not os.path.lexists(out) and not out.resolve().is_relative_to(owner),
            "Choose a new output directory outside the bundle")
    with tempfile.TemporaryDirectory(dir=out.parent) as stage:
        package = Path(stage) / "handoff"
        package.mkdir(mode=0o700)
        copy_owner(owner, package / "owner", pin)
        for name in ("efw-sign", "README.md"):
            shutil.copy(ROOT / "signing" / name, package / name)
        usage = subprocess.check_output(["docker", "run", "--rm", "--pull=never", "--network=none",
                                         "--tmpfs", "/scratch:mode=1777", "efw-sign:1", "sign", "--help"])
        require(b"--authority-policy-v1" in usage, "Update the signing image with ./efw setup")
        run("docker", "save", "-o", package / "efw-sign-image.tar", "efw-sign:1")
        manifest(package)
        package.rename(out)
    print(f"Signing package: {out}\nAuthenticate separately before use:")
    print(f"Package SHA256SUMS: {digest(out / 'SHA256SUMS')}\nOwner SHA256SUMS: {pin}")


def export_source(args):
    command = [sys.executable, ROOT / "scripts/delta.py"]
    for path in args.include:
        command.extend(["--include", path])
    if args.write:
        command.append("--write")
    run(*command)


def main(argv=None):
    cli = argparse.ArgumentParser(prog="efw", description=__doc__)
    commands = cli.add_subparsers(dest="command", required=True)
    setup_cmd = commands.add_parser("setup", help="prepare SDKs, downloads and Docker images")
    choice = setup_cmd.add_mutually_exclusive_group()
    choice.add_argument("--archive", type=Path, help="local pinned vendor archive")
    choice.add_argument("--sdk-url", help="HTTPS direct download of the pinned SDK")
    builder = commands.add_parser("build", help="build in place (06) or build stock firmware (01)")
    builder.add_argument("--profile", choices=["01", "06"], default="06")
    builder.add_argument("-j", "--jobs", default=2, type=int, choices=range(1, 33), metavar="N")
    builder.add_argument("--configure-only", action="store_true")
    for mode, help_text in (("sign", "sign a trusted local build with your own key"),
                            ("verify", "verify a signed update.img"),
                            ("export-signing", "package a build and standalone signer for transfer")):
        cmd = commands.add_parser(mode, help=help_text)
        cmd.add_argument("--bundle", type=Path, help="owner directory (default last successful 06 build)")
        cmd.add_argument("--manifest-sha256", help="trusted digest required for an explicit bundle")
        if mode != "export-signing":
            cmd.add_argument("--cert", type=Path, required=True)
        if mode == "sign":
            cmd.add_argument("--key", type=Path, required=True)
        if mode == "verify":
            cmd.add_argument("--image", type=Path, required=True)
        else:
            cmd.add_argument("--out", type=Path, help="new directory under an existing parent")
    delta = commands.add_parser("export", help="preview or write SDK source changes for Git")
    delta.add_argument("--include", action="append", default=[])
    delta.add_argument("--write", action="store_true")
    dice = commands.add_parser("dice", help="lab-only upstream OP-TEE evaluation")
    actions = dice.add_subparsers(dest="action", required=True)
    actions.add_parser("identity-test", help="test Open-DICE issuance and build the closed ARM64 TA")
    actions.add_parser("pkcs11-build", help="cross-compile the OP-TEE leaf-key module")
    actions.add_parser("pkcs11-test", help="test OpenSSL signing and mutual TLS in an isolated container")
    actions.add_parser("probe-build")
    probe = actions.add_parser("probe-test")
    probe.add_argument("--measurement-build", action="store_true",
                       help="use the reviewed read-only OP-TEE 4.11 build and require locked measurements")
    runtime = actions.add_parser("runtime-test", help="check the pinned read-only identity runtime on the lab board")
    runtime.add_argument("--previous", action="store_true", help="check the earlier d66f3b5 image")
    actions.add_parser("status-test", help="compare locked lab boot measurements with the reviewed record")
    firmware = actions.add_parser("firmware", help="prepare isolated lab signing inputs with fresh BL32")
    firmware.add_argument("--identity-runtime", action="store_true",
                          help="package OpenSSL, the PKCS#11 module and the identity TA (disabled by default)")
    firmware.add_argument("--factory-token-sha256",
                          help="build a separate UART-gated HUK provisioning image (digest only)")
    firmware.add_argument("--lab-identity", action="store_true",
                          help="allow hardware identity in a controlled lab with trusted early boot")
    firmware.add_argument("--enrollment-ca", type=Path,
                          help="compile a public DER enrollment root into the identity TA")
    firmware.add_argument("--owner-spki-sha512", help="bind BL32 to the owner's public key (128 hex digits)")
    firmware.add_argument("--bundle", type=Path)
    firmware.add_argument("--manifest-sha256")
    args = cli.parse_args(argv)
    if args.command == "dice":
        import dice_probe
        require(os.getenv("TMPDIR") and Path(os.environ["TMPDIR"]).is_dir(), "Set TMPDIR")
        if args.action in ("pkcs11-build", "pkcs11-test", "identity-test"):
            import dice_bridge
            return dice_bridge.run(args.action != "pkcs11-build", identity=args.action == "identity-test")
        if args.action == "firmware":
            return dice_firmware(args)
        if args.action == "runtime-test":
            return dice_probe.runtime_test(previous=args.previous)
        if args.action == "status-test":
            dice_probe.status_test()
            return
        return dice_probe.build() if args.action == "probe-build" else dice_probe.run_test(args.measurement_build)
    if args.command in ("setup", "build", "sign"):
        require(os.getenv("TMPDIR") and Path(os.environ["TMPDIR"]).is_dir(), "Set TMPDIR to an existing directory")
    {"setup": setup, "build": build, "sign": signing, "verify": signing,
     "export-signing": export_signing, "export": export_source}[args.command](args)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        sys.exit(f"efw: {exc.cmd[0]} exited with status {exc.returncode}")
    except (OSError, ValueError, TypeError, KeyError) as exc:
        sys.exit(f"efw: {exc}")
