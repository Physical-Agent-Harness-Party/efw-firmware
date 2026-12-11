"""Publish only the exact owner contract; keep other build evidence separate."""
import os

from stock import digest, require

INPUTS = frozenset("boot.img recovery.img uboot.itb spl.dtb spl-nodtb.bin config "
                   "rootfs.img parameter.txt ddr.bin usbplug.bin MINIALL.ini setting.ini".split())
TOOLS = frozenset("mkimage fit_check_sign boot_merger rk_sign_tool afptool rkImageMaker".split())


def manifest(root):
    rows = []
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), f"unexpected symlink: {path}")
        if not path.is_dir():
            require(path.is_file(), f"unexpected entry: {path}")
            rows.append(f"{digest(path)}  {path.relative_to(root)}\n")
    with (root/"SHA256SUMS").open("x") as f:
        f.writelines(rows)


def finish(stage):
    producer = stage/"producer"
    owner = stage/"owner"
    owner.mkdir()
    for dirname, expected in (("inputs", INPUTS), ("tools", TOOLS)):
        d = producer/dirname
        require(d.is_dir() and not d.is_symlink(), "missing regular directory: "+dirname)
        require({p.name for p in d.iterdir()} == expected, "unexpected owner set: "+dirname)
        for p in d.iterdir():
            require(p.is_file() and not p.is_symlink() and p.stat().st_size and
                    (dirname != "tools" or os.access(p, os.X_OK)), f"invalid owner file: {p}")
        d.rename(owner/dirname)
    manifest(owner)
    manifest(producer)
