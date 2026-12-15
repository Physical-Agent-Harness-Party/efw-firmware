"""Repack a verified profile 06 FIT inside the offline builder."""
import gzip
from pathlib import Path
import sys

sys.path.insert(0, "/signing")
import owner

VENDOR = "76eeb0b48d3dbbbbac7988355de4d07a6d0bc71fbbe880333fffba9afb7b7e6b"


def replace(base, pin, work):
    owner.settings(base, pin)
    blobs = owner.unpack_fit(base / "inputs/uboot.itb", owner.FIRM, scratch=work)
    owner.require(owner.sha(gzip.decompress(blobs["optee"])).hex() == VENDOR,
                  "Expected stock RK3588 BL32 v1.20")
    control = work / "control.dtb"
    control.write_bytes(blobs["fdt"])
    owner.require("signature" not in owner.ls(control, "/"), "Expected keyless U-Boot")
    raw = (work / "tee-raw.bin").read_bytes()
    owner.require(0 < len(raw) <= 2 << 20, "Unsafe BL32 size")
    blobs["optee"] = gzip.compress(raw, mtime=0)
    dest = work / "uboot.itb"
    owner.fit(base / "tools/mkimage", work / "fit", owner.FIRM, blobs, dest)
    owner.require(dest.stat().st_size <= owner.SLOT, "Oversize U-Boot FIT")
    owner.require(b"value" not in owner.run("fdtget", "-p", dest, owner.CONF + "/signature").split(),
                  "Unexpected signed FIT")
    owner.require(owner.unpack_fit(dest, owner.FIRM, scratch=work) == blobs,
                  "Repacked FIT payload mismatch")
    owner.require(owner.rawprop(dest, "/images/optee/digest", "value") == owner.sha(raw),
                  "Wrong BL32 digest")
    print("Upstream BL32 SHA256", owner.sha(raw).hex(), flush=True)


if __name__ == "__main__":
    replace(Path("/base"), sys.argv[1], Path("/work/tmp/out"))
