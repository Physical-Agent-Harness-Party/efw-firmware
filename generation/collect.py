"""Explicit raw-input allowlist. No directory copy from SDK outputs."""
from pathlib import Path
import gzip
import hashlib
import re
import shutil
import subprocess

from stock import PACK, digest, require

BOOT_BLOBS = ("kernel.dtb", "kernel.img", "second.img", "ramdisk.img")
UBOOT_BLOBS = {"u-boot-nodtb.bin.gz", "u-boot-nodtb.bin.digest", "bl31_0x00060000.bin.gz",
               "bl31_0x00060000.bin.digest", "bl31_0xff100000.bin", "bl31_0x000f0000.bin",
               "tee.bin.gz", "tee.bin.digest", "u-boot.dtb"}
OWNER_PINS = {
    "config": "bdeb151ec089dd7b8ba78b3c64aa9f14b0b0af63f90d291de7fb103efaf145e4",
    "MINIALL.ini": "a696df8a8abf050928b68d5e614bc3f005f42b943da89d3e361ddb2462ba0695",
    "setting.ini": "f1968c89154e8993305db213667a35919c8865d718a91385ae681a2b6f27f05f",
    "parameter.txt": "0a87b46be31e98e0fa6c2775bc4996b9fa5dc38fe2ad83b92a2d197eda6972a7",
    "ddr.bin": "b13e7e1285f794029f6a49b697c14b5cadd550ebc397ba6d91e57194da7ce5cc",
    "usbplug.bin": "fa38c130f3dd9160895543f0ef83833612963cc428c11f38ec9ecd66ae64d753",
}


def fdt(file, *args):
    return subprocess.check_output(["fdtget", args[0], file, *args[1:]], text=True).split()


def verify_linux(fit, directory):
    nodes = {"fdt": "kernel.dtb", "kernel": "kernel.img", "resource": "second.img", "ramdisk": "ramdisk.img"}
    require(set(fdt(fit, "-l", "/images")) == set(nodes), "unexpected FIT nodes")
    require("value" not in fdt(fit, "-p", "/configurations/conf/signature"), "already signed")
    with fit.open("rb") as f:
        for node, filename in nodes.items():
            path = "/images/" + node
            pos = int(subprocess.check_output(["fdtget", "-tu", fit, path, "data-position"]))
            size = int(subprocess.check_output(["fdtget", "-tu", fit, path, "data-size"]))
            require(0 < size <= 128 << 20 and size == (directory/filename).stat().st_size and
                    pos >= 0x800 and pos+size <= fit.stat().st_size, "invalid FIT bounds")
            f.seek(pos)
            data = f.read(size)
            expected = digest(directory/filename)
            claimed = bytes(int(x, 16) for x in subprocess.check_output(
                ["fdtget", "-tbx", fit, path+"/hash", "value"]).split())
            require(hashlib.sha256(data).hexdigest() == claimed.hex() == expected, "mismatched "+node)


def collect(sdk, out):
    def copy(src, dst):
        src = (sdk/src).resolve(strict=True)
        require(src.is_relative_to(sdk) and src.is_file() and src.stat().st_size,
                f"bad source: {src}")
        dst = out/dst
        dst.parent.mkdir(parents=True, exist_ok=True)
        require(not dst.exists(), f"duplicate output: {dst}")
        shutil.copy2(src, dst)

    u = Path("u-boot")
    for dt in ("u-boot.dtb", "spl/u-boot-spl.dtb"):
        require("signature" not in fdt(sdk/u/dt, "-l", "/"), f"not a keyless control DTB: {dt}")
    for path in ("security-ramboot/ramboot.img", "recovery/ramboot.img", "../u-boot/efw-uboot.itb"):
        require("value" not in fdt(sdk/"output"/path, "-p", "/configurations/conf/signature"),
                "unexpected signed FIT: " + path)
    copy(u/"u-boot.its", "its/uboot/u-boot.its")
    names = re.findall(r'/incbin/\("(?:\./)?([^"]+)"\)', (sdk/u/"u-boot.its").read_text())
    require(set(names) == UBOOT_BLOBS and len(names) == len(UBOOT_BLOBS), "unexpected U-Boot ITS inputs")
    for name in sorted(UBOOT_BLOBS):
        copy(u/name, "its/uboot/" + name)
    for name, sub in (("boot", "security-ramboot"), ("recovery", "recovery")):
        base = Path("output")/sub
        # Generate a relocatable ITS with the identical payloads. mk-fitimage
        # uses 0x800; repack here at the vendor signer's 0x1200 external offset.
        d = Path("its")/name
        for blob in BOOT_BLOBS:
            copy(base/blob, d/blob)
        its = sdk/base/"ramboot.its"
        require(digest(its) == "2e3860f779e68d1babf9dfb30f289152dc7898ccc858226badcad0a66b6cb182",
                "unexpected Linux ITS")
        src = its.read_text()
        for token, blob in zip(("KERNEL_DTB", "KERNEL_IMG", "RESOURCE_IMG", "RAMDISK_IMG"), BOOT_BLOBS):
            require(src.count("@"+token+"@") == 1, "bad ITS token")
            src = src.replace("@"+token+"@", blob)
        (out/d/"image.its").write_text(src)
        (out/"inputs").mkdir(exist_ok=True)
        subprocess.run([sdk/u/"tools/mkimage", "-f", "image.its", "-E", "-p", "0x1200",
                        out/"inputs"/(name + ".img"), "-v", "0"], cwd=out/d, check=True)
        verify_linux(sdk/base/"ramboot.img", out/d)
        verify_linux(out/"inputs"/(name+".img"), out/d)
    for src, dst in (
        (u/"efw-uboot.itb", "inputs/uboot.itb"),
        (u/"spl/u-boot-spl.dtb", "inputs/spl.dtb"),
        (u/"spl/u-boot-spl-nodtb.bin", "inputs/spl-nodtb.bin"),
        (u/".config", "inputs/config"),
        ("output/buildroot/images/security.info", "verity/security.info"),
        # The vendor build uses GROW_ALIGN=1. The standalone signer specifies
        # the stock parameter for its reduced 7-member package. Keep both,
        # distinguish them explicitly, and never change the SDK's config.
        ("device/rockchip/.chips/rk3588/parameter-atk-verified.txt", "evidence/parameter-atk-verified.txt"),
        ("device/rockchip/.chips/rk3588/parameter.txt", "inputs/parameter.txt"),
        ("rkbin/RKBOOT/RK3588MINIALL.ini", "inputs/MINIALL.ini"),
        ("rkbin/tools/setting.ini", "inputs/setting.ini"),
        ("rkbin/bin/rk35/rk3588_ddr_lp4_2112MHz_lp5_2400MHz_v1.21.bin", "inputs/ddr.bin"),
        ("rkbin/bin/rk35/rk3588_usbplug_v1.11.bin", "inputs/usbplug.bin"),
    ):
        copy(src, dst)
    copy("output/firmware/rootfs.img", "inputs/rootfs.img")
    rootfs = out/"inputs/rootfs.img"
    meta = re.fullmatch(r"hash_offset=([1-9][0-9]*)\nroot_hash=([a-f0-9]{64})\n",
                        (out/"verity/security.info").read_text())
    require(meta and int(meta[1]) % 4096 == 0 and int(meta[1]) < rootfs.stat().st_size, "bad verity metadata")
    subprocess.run(["veritysetup", "--hash-offset="+meta[1], "verify", rootfs, rootfs, meta[2]], check=True)
    with gzip.open(out/"its/boot/ramdisk.img") as gz:
        archive = gz.read((128 << 20)+1)
    require(len(archive) <= 128 << 20, "oversized initramfs")
    init = subprocess.check_output(["cpio", "--quiet", "-i", "--to-stdout", "init"], input=archive)
    template = (sdk/"buildroot/board/rockchip/alientek-verified-ramboot/init.in").read_bytes()
    require(init == template.replace(b"@ROOT_HASH@", meta[2].encode()).replace(b"@HASH_OFFSET@", meta[1].encode()),
            "boot init is not bound to the collected rootfs")
    for part in ("misc", "oem", "userdata"):
        copy("output/firmware/"+part+".img", "evidence/"+part+".img")
    for base, name in ((u/"tools", "mkimage"), (u/"tools", "fit_check_sign"),
                       (Path("rkbin/tools"), "boot_merger"), (Path("rkbin/tools"), "rk_sign_tool"),
                       (PACK, "afptool"), (PACK, "rkImageMaker")):
        copy(base/name, "tools/"+name)
    for name, value in OWNER_PINS.items():
        require(digest(out/"inputs"/name) == value, "unsupported owner input: "+name)
    require(not any(p.is_symlink() for p in out.rglob("*")), "linked output")
