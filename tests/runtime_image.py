"""Inspect a signed runtime image after successful efw verify."""
import argparse
import gzip
from hashlib import sha256, sha512
from pathlib import Path
import re
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "signing")]
from dice.measure import selected_dtb
from dice.runtime.package import FILES, entries, inventory
import owner
from owner import require, run


def extract(image, work):
    owner.check_outer(image)
    with image.open("rb") as f:
        base, = struct.unpack_from("<I", f.read(102), 33)
        f.seek(base)
        header = f.read(2048)
        for index, name in enumerate(("uboot", "boot", "recovery", "rootfs"), 3):
            start, _, _, size = struct.unpack_from("<4I", header, 140 + index*112 + 96)
            f.seek(base + start)
            left = size
            digest = sha256()
            with (work / name).open("wb") as target:
                while left:
                    chunk = f.read(min(left, 1 << 20))
                    require(chunk, "Truncated partition")
                    digest.update(chunk)
                    target.write(chunk)
                    left -= len(chunk)
            print(name, size, digest.hexdigest())


def check_anchor(elf, expected):
    marker = b"EFW-DICE-ROOT-v1"
    if marker not in elf:
        require(expected is None, "Missing enrollment CA")
        return
    require(elf.count(marker) == 1, "Ambiguous enrollment CA")
    start = elf.index(marker) + len(marker)
    size, = struct.unpack_from(">H", elf, start)
    der = elf[start + 2:start + 2 + size]
    require(len(der) == size <= 2048, "Invalid enrollment CA length")
    digest = sha256(der).hexdigest() if size else None
    require(expected == digest, "Unexpected enrollment CA SHA256")
    print("Enrollment CA DER SHA256", digest or "unconfigured")


def check_gates(runtime, elf, lab_identity, expected):
    symbols = {s.split()[-1]: int(s.split()[0], 16)
               for s in (runtime / "symbols").read_text().splitlines()
               if " T " in s or " t " in s}
    gates = {"gate.asm": "authorize_identity"}
    if expected or (runtime / "enrollment.asm").exists():
        gates["enrollment.asm"] = "authorize_enrollment"
    if "authorize_tls_key" in symbols:
        gates["tls_key.asm"] = "authorize_tls_key"
    elif lab_identity:
        require(expected, "Older lab TA requires an enrollment CA")
    ph = struct.unpack_from("<Q", elf, 32)[0]
    stride, count = struct.unpack_from("<HH", elf, 54)
    headers = [struct.unpack_from("<IIQQQQ", elf, ph + n * stride) for n in range(count)]
    for name, symbol in gates.items():
        gate = re.findall(rb"^\s*[0-9a-f]+:\s+([0-9a-f]+)", (runtime / name).read_bytes(), re.M)
        addr = symbols[symbol]
        words = [0x52800000, 0xd65f03c0]  # return false
        if lab_identity:
            # TLS checks the locked record directly. Enrollment also needs a pinned CA.
            key_only = symbol == "authorize_tls_key"
            target = symbols["valid_boot_record" if key_only else "permitted"]
            words = [0x91008001, 0x91018000] if key_only else []
            delta = target - (addr + 4 * len(words))
            words.append(0x14000000 | ((delta // 4) & 0x3ffffff))
        encoded = struct.pack(f"<{len(words)}I", *words)
        offsets = [o + addr - v for t, flags, o, v, _, size in headers
                   if t == 1 and flags & 1 and v <= addr and addr + len(encoded) <= v + size]
        require(len(offsets) == 1 and elf[offsets[0]:offsets[0]+len(encoded)] == encoded and
                [int(op, 16) for op in gate] == words, "Invalid authorization gate " + name)


def audit(lab, stock, work, expected=None, lab_identity=False):
    extract(lab / "signed/update.img", work)
    runtime = lab / "runtime"
    ub = (work / "uboot").read_bytes()
    require(len(ub) == 2*owner.SLOT and ub[:owner.SLOT] == ub[owner.SLOT:], "Boot replicas")
    single = work / "single.itb"
    single.write_bytes(ub[:owner.SLOT])
    raw = gzip.decompress(owner.unpack_fit(single, owner.FIRM, scratch=work)["optee"])
    elf = (runtime / "2cd310e8-1841-4915-b98c-a87e4794a2dd.stripped.elf").read_bytes()
    require(raw == (lab / "tee-raw.bin").read_bytes() and raw.count(elf) == 1, "Early TA")
    check_anchor(elf, expected)
    check_gates(runtime, elf, lab_identity, expected)
    rootfs = work / "rootfs"
    boot = owner.unpack_fit(work / "boot", owner.LINUX, scratch=work)
    owner.verity(boot["ramdisk"], rootfs)
    init = run("cpio", "--quiet", "-i", "--to-stdout", "init", data=gzip.decompress(boot["ramdisk"]))
    root = bytes.fromhex(re.search(rb"^HASH=([0-9a-f]{64})$", init, re.M)[1].decode())
    offset = int(re.search(rb"^OFFSET=([0-9]+)$", init, re.M)[1])
    record = struct.pack("<IIIIQ", 1, 1, 0, 0, offset) + root
    record += b"".join(sha256(x).digest() for x in (boot["kernel"], boot["fdt"],
                       boot["ramdisk"], boot["resource"], selected_dtb(boot["resource"])))
    public = run("openssl", "x509", "-in", lab / "owner.crt", "-noout", "-pubkey")
    key = run("openssl", "pkey", "-pubin", "-outform", "DER", data=public)
    frame = owner.authority_frame(record, sha512(key).digest())
    require(record == (lab / "expected.bin").read_bytes() and
            frame == owner.embedded_authority(raw) == (lab / "owner/inputs/dice-authority.bin").read_bytes(),
            "Shipped boot measurements or owner mismatch")
    require(entries(rootfs, runtime=True) == entries(stock / "inputs/rootfs.img"), "Stock inventory")
    tree = runtime / "root/efw"
    inventory(tree)
    for name in FILES:
        require(run("unsquashfs", "-cat", rootfs, "efw/" + name) == (tree / name).read_bytes(),
                "Wrong shipped file " + name)
    digest = sha256()
    with rootfs.open("rb") as f:
        for _ in range(offset // 4096):
            digest.update(f.read(4096))
    print("dm-0", offset, digest.hexdigest())
    print("PASS runtime, early TA, authorization gate, verity, boot measurements and owner")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lab", type=Path)
    parser.add_argument("stock", type=Path)
    parser.add_argument("--enrollment-ca-sha256")
    parser.add_argument("--lab-identity", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        audit(args.lab, args.stock, Path(tmp), args.enrollment_ca_sha256, args.lab_identity)
