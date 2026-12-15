"""Fail the upstream BL32 lab build if its key and storage policy drifts."""
from pathlib import Path
import sys

EXPECTED = {
    "CFG_TZDRAM_START": "0x08400000",
    "CFG_TZDRAM_SIZE": "0x00e00000",
    "CFG_SHMEM_START": "0x09200000",
    "CFG_SHMEM_SIZE": "0x00200000",
    "CFG_CORE_RESERVED_SHM": "y",
    "CFG_CORE_DYN_SHM": "y",
    "CFG_ARM64_core": "y",
    "CFG_EARLY_CONSOLE": "y",
    "CFG_WITH_SOFTWARE_PRNG": "y",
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


def validate(config, symbols, link_map, policy="huk-only"):
    expected_options = EXPECTED.copy()
    required = ["tee_otp_get_hw_unique_key", "plat_init_soft_prng", "platform_secure_ddr_region"]
    if policy == "readonly":
        expected_options.update(CFG_CORE_DYN_SHM="n", CFG_EXTERNAL_DT="n")
        required.extend(("rockchip_otp_read_secure", "efw_measure_smc"))
        for name in ("rockchip_otp_write_secure", "persist_huk", "generate_huk", "provision_blank_huk"):
            if name in symbols or name in link_map:
                raise ValueError("Unexpected OTP provisioning code " + name)
    elif policy == "factory":
        expected_options.update(CFG_CORE_DYN_SHM="n", CFG_EXTERNAL_DT="n", CFG_NS_VIRTUALIZATION="n")
        required.extend(("rockchip_otp_write_secure", "rockchip_otp_read_secure", "efw_measure_smc"))
        if " t efw_factory_boot" not in symbols or "generate_huk" in symbols:
            raise ValueError("Invalid factory OP-TEE entry")
    elif policy == "huk-only":
        required.append("rockchip_otp_write_secure")
    else:
        raise ValueError("Unknown OTP policy")
    values = dict(line.split("=", 1) for line in config.splitlines() if "=" in line)
    for key, expected in expected_options.items():
        if values.get(key) != expected:
            raise ValueError(f"Unexpected BL32 option {key}")
    for name in required:
        if not any(line.endswith(" T " + name) for line in symbols.splitlines()):
            raise ValueError("Missing strong symbol " + name)
    if any(name in symbols.lower() or name in link_map.lower()
           for name in ("rk_secure_boot", "tee_rpmb", "rpmb_fs", "rpmb_write")):
        raise ValueError("Unexpected secure boot or RPMB code in BL32")
    if "platform_rk3588.o" not in link_map:
        raise ValueError("Wrong SoC")


def validate_layout(headers, raw_size):
    # SPL stages gzip input 2 MiB above the destination.
    start, scratch, shared = 0x08400000, 0x08600000, 0x09200000
    if not 0 < raw_size <= scratch - start:
        raise ValueError("Unsafe BL32 decompression size")
    entries = []
    executable = False
    for line in headers.splitlines():
        fields = line.split()
        if fields[:2] == ["Entry", "point"]:
            entries.append(int(fields[2], 16))
        if fields[:1] != ["LOAD"]:
            continue
        virt, phys, size, mem = (int(v, 16) for v in fields[2:6])
        if virt != phys or phys < start or size > mem or phys + mem > shared:
            raise ValueError("BL32 segment outside secure RAM")
        if phys == start and size and "E" in "".join(fields[6:-1]):
            executable = True
    if entries != [start] or not executable:
        raise ValueError("Unexpected BL32 entry")


if __name__ == "__main__":
    validate(*(Path(name).read_text() for name in sys.argv[1:4]), policy=sys.argv[6])
    validate_layout(Path(sys.argv[4]).read_text(), Path(sys.argv[5]).stat().st_size)
    print("BL32 configuration and link checks passed")
