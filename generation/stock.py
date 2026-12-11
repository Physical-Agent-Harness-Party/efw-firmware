"""Verify the specific profile-01 package, not just an RKFW magic number."""
import hashlib
from pathlib import Path
import struct
import subprocess

PACK = Path("tools/linux/Linux_Pack_Firmware/rockdev")
PARTS = [
    ("package-file", "package-file", 0, 0xffffffff),
    ("parameter", "parameter.txt", 0x4000, 0),
    ("bootloader", "MiniLoaderAll.bin", 0, 0xffffffff),
    ("uboot", "uboot.img", 0x2000, 0x4000),
    ("misc", "misc.img", 0x2000, 0x6000),
    ("boot", "boot.img", 0x20000, 0x8000),
    ("recovery", "recovery.img", 0x40000, 0x28000),
    ("rootfs", "rootfs.img", 0x1c00000, 0x78000),
    ("oem", "oem.img", 0x40000, 0x1c78000),
    ("userdata", "userdata.img", 0xffffffff, 0x1cb8000),
]


def require(value, why):
    if not value:
        raise ValueError(why)


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def layout(image):
    with image.open("rb") as f:
        hdr = f.read(102)
        require(len(hdr) == 102, "short RKFW header")
        pos, size, base, length = struct.unpack_from("<4I", hdr, 25)
        require(hdr[:4] == b"RKFW" and hdr[21:25] == b"8853" and pos == 102 and
                0 < size < 2 << 20 and base == pos + size and
                base + length + 32 == image.stat().st_size, "wrong outer RK3588 header")
        f.seek(base)
        hdr = f.read(2048)
        require(len(hdr) == 2048 and hdr[:4] == b"RKAF" and struct.unpack_from("<I", hdr, 136)[0] == len(PARTS),
                "wrong member count")
        end = 2048
        for idx, (key, file, cap, lba) in enumerate(PARTS):
            a, b, c, start, addr, pages, n = struct.unpack_from("<32s60s5I", hdr, 140+112*idx)
            require((a, b, c, addr) == (key.encode().ljust(32, b"\0"), file.encode().ljust(60, b"\0"),
                                        cap, lba) and start == end and n > 0 and
                    pages == (n+2047)//2048 and (idx < 3 or n <= cap*512), "bad member: " + key)
            end += pages * 2048
        require(end + 4 == length, "unexpected AFP trailer")
        f.seek(0)
        m = hashlib.md5()
        left = base + length
        while left:
            buf = f.read(min(1 << 20, left))
            require(buf, "short image")
            m.update(buf)
            left -= len(buf)
        require(f.read() == m.hexdigest().encode(), "bad RKFW checksum")


def verify(sdk, image, scratch):
    layout(image)
    fw = sdk / "output/firmware"
    subprocess.run([sdk/PACK/"rkImageMaker", "-unpack", image, scratch], check=True, cwd=scratch)
    subprocess.run([sdk/PACK/"afptool", "-unpack", scratch/"firmware.img", scratch], check=True, cwd=scratch)
    require(digest(scratch/"boot.bin") == digest(fw/"MiniLoaderAll.bin"), "outer loader mismatch")
    for _, name, _, _ in PARTS[1:]:
        require(digest(scratch/name) == digest(fw/name), "unpack mismatch: " + name)
    # afptool's unpack regenerates package-file from the AFP index, dropping
    # the backup RESERVED line and comments. Inspect the original bytes too.
    source = (sdk/"output/update/package-file").read_bytes()
    with (scratch/"firmware.img").open("rb") as f:
        f.seek(140 + 108)
        require(struct.unpack("<I", f.read(4))[0] == len(source), "embedded package-file size")
        f.seek(2048)
        require(f.read(len(source)) == source, "embedded package-file mismatch")
    def rows(data):
        return [x.split() for x in data.splitlines() if x.strip() and not x.lstrip().startswith("#")]
    expected = [[k, n] for k,n,_,_ in PARTS]
    require(rows((scratch/"package-file").read_text()) == expected, "unpack index mismatch")
    expected.insert(7, ["backup", "RESERVED"])
    require(rows(source.decode()) == expected, "unexpected package-file")
    require(digest(scratch/"parameter.txt") == "0a87b46be31e98e0fa6c2775bc4996b9fa5dc38fe2ad83b92a2d197eda6972a7",
            "wrong stock partition parameter")
