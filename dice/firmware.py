"""Repack a verified profile 06 FIT inside the offline builder."""
import gzip
from pathlib import Path
import sys

sys.path.insert(0, "/signing")
import owner

VENDOR = "76eeb0b48d3dbbbbac7988355de4d07a6d0bc71fbbe880333fffba9afb7b7e6b"


def replace(base, pin, work, mode="readonly"):
    owner.require(mode in ("readonly", "factory") and
                  (work / "otp-policy").read_text() == mode + "\n", "Unexpected lab OTP policy")
    owner.settings(base, pin)
    blobs = owner.unpack_fit(base / "inputs/uboot.itb", owner.FIRM, scratch=work)
    owner.require(owner.sha(gzip.decompress(blobs["optee"])).hex() == VENDOR,
                  "Expected stock RK3588 BL32 v1.20")
    control = work / "control.dtb"
    control.write_bytes(blobs["fdt"])
    owner.require("signature" not in owner.ls(control, "/"), "Expected keyless U-Boot")
    boot = Path("/boot-lab")
    owner.require((boot / ".config").read_bytes() == (base / "inputs/config").read_bytes(),
                  "U-Boot configuration mismatch")
    owner.require((boot / "u-boot.dtb").read_bytes() == blobs["fdt"], "U-Boot DTB mismatch")
    uboot = (boot / "u-boot-nodtb.bin").read_bytes()
    owner.require(b"EFW: OP-TEE API v2, cached shared memory verified" in uboot,
                  "Missing lab boot checks")
    blobs["uboot"] = gzip.compress(uboot, mtime=0)
    raw = (work / "tee-raw.bin").read_bytes()
    owner.require(0 < len(raw) <= 2 << 20, "Unsafe BL32 size")
    frame = work / "dice-authority.bin"
    owner.require((b"EFW HUK WAIT " in raw) == (mode == "factory"), "Wrong UART provisioning mode")
    if mode == "factory":
        owner.require(frame.exists(), "Factory requires owner binding")
    owner.require(owner.embedded_authority(raw) == (frame.read_bytes() if frame.exists() else None),
                  "Compiled DICE authority mismatch")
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
    owner.require(owner.rawprop(dest, "/images/uboot/digest", "value") == owner.sha(uboot),
                  "Wrong U-Boot digest")
    print("Lab U-Boot SHA256", owner.sha(uboot).hex(), flush=True)
    print("Upstream BL32 SHA256", owner.sha(raw).hex(), flush=True)


if __name__ == "__main__":
    replace(Path("/base"), sys.argv[1], Path("/work/tmp/out"), sys.argv[2] if len(sys.argv) > 2 else "readonly")
