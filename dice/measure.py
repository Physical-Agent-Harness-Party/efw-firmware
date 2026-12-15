"""Construct a reference measurement from verified profile 06 inputs."""
import gzip
from hashlib import sha256
from pathlib import Path
import re
import struct
import sys

# The panel on the lab board selects this entry via ADC, not rk-kernel.dtb.
PANEL = b"rk3588-alientek-2mipi800x1280-2hdmi#_saradc_ch7=2880.dtb"


def selected_dtb(resource):
    if len(resource) < 512 or resource[:11] != b"RSCE" + bytes(4) + b"\x01\x01\x01":
        raise ValueError("Unexpected resource header")
    count, = struct.unpack_from("<I", resource, 12)
    if not 0 < count <= len(resource) // 512 - 1:
        raise ValueError("Invalid resource count")
    found = None
    for index in range(1, count + 1):
        offset = index * 512
        entry = resource[offset:offset + 512]
        block, length = struct.unpack_from("<II", entry, 260)
        if entry[:4] != b"ENTR" or block <= count or block * 512 + length > len(resource):
            raise ValueError("Invalid resource entry")
        if entry[4:224].split(b"\0", 1)[0] != PANEL:
            continue
        if found is not None or length < 40:
            raise ValueError("Duplicate or short panel DTB")
        start = block * 512
        magic, size = struct.unpack_from(">II", resource, start)
        if magic != 0xd00dfeed or not 40 <= size <= length:
            raise ValueError("Invalid panel DTB")
        found = resource[start:start + size]
    if found is None:
        raise ValueError("Missing panel DTB")
    return found


def generate(base, pin, folder, authority):
    sys.path.insert(0, "/signing")
    import owner
    owner.settings(base, pin)
    blobs = owner.unpack_fit(base / "inputs/boot.img", owner.LINUX, scratch=folder, raw=True)
    owner.verity(blobs["ramdisk"], base / "inputs/rootfs.img")
    init = owner.run("cpio", "--quiet", "-i", "--to-stdout", "init",
                     data=gzip.decompress(blobs["ramdisk"]))
    root = bytes.fromhex(re.search(rb"^HASH=([0-9a-f]{64})$", init, re.M)[1].decode())
    offset = int(re.search(rb"^OFFSET=([0-9]+)$", init, re.M)[1])
    inputs = [blobs[k] for k in ("kernel", "fdt", "ramdisk", "resource")]
    inputs.append(selected_dtb(blobs["resource"]))
    # Version, normal mode, lab SVN, reserved, offset, verity root, five digests.
    record = struct.pack("<IIIIQ", 1, 1, 0, 0, offset) + root
    record += b"".join(sha256(data).digest() for data in inputs)
    (folder / "expected.bin").write_bytes(record)
    ref = record
    if authority:
        ref = owner.authority_frame(record, bytes.fromhex(authority))
        (folder / "dice-authority.bin").write_bytes(ref)
    (folder / "expected.h").write_text(
        f"#define EFW_BOUND {int(bool(authority))}\n" +
        "static const unsigned char reference[] = {" + ",".join(map(str, ref)) + "};\n")


if __name__ == "__main__":
    generate(Path("/base"), sys.argv[1], Path(sys.argv[2]), sys.argv[3])
