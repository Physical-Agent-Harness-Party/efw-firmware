"""Append only the lab runtime to a verified, disposable profile 06 copy."""
import gzip
from hashlib import sha256
from pathlib import Path
import re
import shutil
import sys

sys.path.insert(0, "/signing")
import owner
from owner import require, run

PROGRAMS = {"bin/openssl", "bin/efw-dice-status", "bin/efw-dice-denial", "bin/efw-dice-certs",
            "lib/libcrypto.so.3", "lib/libssl.so.3", "lib/pkcs11.so", "lib/efw-dice.so"}
FILES = PROGRAMS | {"etc/openssl.cnf", "licenses/optee-client.txt", "licenses/openssl.txt",
                    "licenses/pkcs11-provider.txt", "licenses/Apache-2.0.txt",
                    "licenses/LicenseRef-Public-Domain-PKCS11-Headers.txt"}


def inventory(tree):
    paths = list(tree.rglob("*"))
    require(not any(p.is_symlink() or not (p.is_dir() or p.is_file()) for p in paths),
            "Unexpected file type in runtime")
    require({str(p.relative_to(tree)) for p in paths if p.is_file()} == FILES,
            "Unexpected runtime payload")
    for name in PROGRAMS:
        path = tree / name
        require(b"AArch64" in run("readelf", "-h", path), "Expected ARM64: " + name)
        dynamic = run("readelf", "-d", path)
        require(b"/tmp/" not in dynamic and b"/work/" not in dynamic, "Build path in runtime")
        if name in ("bin/openssl", "lib/libssl.so.3", "lib/pkcs11.so"):
            require(b"[/efw/lib]" in dynamic, "Incorrect runtime library path: " + name)


def entries(image):
    rows = run("unsquashfs", "-lln", image).splitlines()
    return {r for r in rows if b"squashfs-root/" in r and b" squashfs-root/efw/" not in r
            and not r.endswith(b" squashfs-root/efw")}


def update_init(archive, init, digest, offset):
    require(archive.startswith(b"070701") and archive.count(init) == 1,
            "Expected one newc init program")
    changed = re.sub(rb"(?m)^HASH=[0-9a-f]{64}$", b"HASH=" + digest, init)
    changed = re.sub(rb"(?m)^OFFSET=[0-9]+$", b"OFFSET=" + str(offset).encode(), changed)
    require(len(changed) == len(init) and changed != init, "Unexpected init update size")
    return gzip.compress(archive.replace(init, changed), mtime=0)


def package(base, pin, out):
    owner.settings(base, pin)
    original = base / "inputs/rootfs.img"
    blobs = owner.unpack_fit(base / "inputs/boot.img", owner.LINUX, scratch=out, raw=True)
    owner.verity(blobs["ramdisk"], original)
    archive = gzip.decompress(blobs["ramdisk"])
    init = run("cpio", "--quiet", "-i", "--to-stdout", "init", data=archive)
    offset = int(re.search(rb"^OFFSET=([0-9]+)$", init, re.M)[1])
    root = out / "root"
    tree = root / "efw"
    require(list(root.iterdir()) == [tree] and not tree.is_symlink(), "Unexpected runtime root")
    inventory(tree)
    before = entries(original)
    require(before and not re.search(rb" squashfs-root/efw(?:/|$)",
            run("unsquashfs", "-lln", original), re.M), "Runtime already present")
    image = out / "rootfs.img"
    shutil.copyfile(original, image)
    with image.open("r+b") as f:
        f.truncate(offset)
    run("mksquashfs", root, image, "-processors", "4", "-no-recovery", "-no-progress", "-all-root")
    require(entries(image) == before, "Changed existing squashfs entries")
    hashes = []
    for name in sorted(FILES):
        blob = (tree / name).read_bytes()
        require(blob and run("unsquashfs", "-cat", image, "efw/" + name) == blob,
                "Incorrect runtime file: " + name)
        hashes.append(f"{sha256(blob).hexdigest()}  /efw/{name}\n")
    (out / "runtime.sha256").write_text("".join(hashes))
    offset = image.stat().st_size
    require(offset % 4096 == 0, "Unaligned squashfs")
    report = run("veritysetup", "format", "--hash-offset=" + str(offset),
                 "--data-blocks=" + str(offset // 4096), image, image)
    digest = re.search(rb"^Root hash:\s+([0-9a-f]{64})$", report, re.M)
    require(digest, "Missing verity root")
    blobs["ramdisk"] = update_init(archive, init, digest[1], offset)
    owner.verity(blobs["ramdisk"], image)
    boot = out / "boot.img"
    owner.fit(base / "tools/mkimage", out / "fit", owner.LINUX, blobs, boot)
    require(owner.unpack_fit(boot, owner.LINUX, scratch=out, raw=True) == blobs,
            "Unexpected boot FIT change")
    print("Verified runtime, rootfs and boot FIT", digest[1].decode(), offset)


if __name__ == "__main__":
    package(Path("/base"), sys.argv[1], Path("/out"))
