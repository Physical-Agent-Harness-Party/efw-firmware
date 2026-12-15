"""Fail the upstream BL32 lab build if its key and storage policy drifts."""
from pathlib import Path
import sys

EXPECTED = {
    "CFG_ARM64_core": "y",
    "CFG_SYSTEM_PTA": "y",
    "CFG_ROCKCHIP_OTP": "y",
    "CFG_RK_SECURE_BOOT": "n",
    "CFG_RPMB_FS": "n",
    "CFG_RPMB_WRITE_KEY": "n",
    "CFG_RPMB_RESET_FAT": "n",
    "CFG_RPMB_ANNOUNCE_PROBE_CAP": "n",
    "CFG_REE_FS_INTEGRITY_RPMB": "n",
    "CFG_REE_FS": "n",
}


def validate(config, symbols, link_map):
    values = dict(line.split("=", 1) for line in config.splitlines() if "=" in line)
    for key, expected in EXPECTED.items():
        if values.get(key) != expected:
            raise ValueError(f"Unexpected BL32 option {key}")
    for name in ("tee_otp_get_hw_unique_key", "rockchip_otp_write_secure"):
        if not any(line.endswith(" T " + name) for line in symbols.splitlines()):
            raise ValueError("Missing strong symbol " + name)
    if any(name in symbols.lower() or name in link_map.lower()
           for name in ("rk_secure_boot", "tee_rpmb", "rpmb_fs", "rpmb_write")):
        raise ValueError("Unexpected secure boot or RPMB code in BL32")
    if "platform_rk3588.o" not in link_map:
        raise ValueError("Wrong SoC")


if __name__ == "__main__":
    validate(*(Path(name).read_text() for name in sys.argv[1:]))
    print("BL32 configuration and link checks passed")
