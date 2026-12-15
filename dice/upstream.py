"""Apply the lab's write policy to the pinned, temporary OP-TEE source."""
from pathlib import Path
import sys

driver = Path("core/drivers/rockchip_otp.c")
source = driver.read_text()
before, write = source.split("TEE_Result rockchip_otp_write_secure(")
if sys.argv[1:] not in (["readonly"], ["huk-only"], ["factory"]):
    raise SystemExit("Unknown OTP policy")
factory = sys.argv[1:] == ["factory"]
readonly = sys.argv[1:] == ["readonly"]
platform = Path("core/arch/arm/plat-rockchip/platform_rk3588.c")
text = platform.read_text()
start = text.index("static TEE_Result generate_huk(")
end = text.index("TEE_Result tee_otp_get_hw_unique_key(", start)
guard_source = Path(__file__).with_name("huk_guard.h").read_text()
if not readonly:
    guard_source = "#define EFW_HUK_ONLY 1\n" + guard_source
if factory:
    guard_source += Path(__file__).with_name("huk_factory.h").read_text()
text = text[:start] + guard_source + "\n" + text[end:]
start = text.index("\tres = read_huk(huk);")
end = text.index("\nout:", start)
request = "\tres = read_huk(huk);\n" if readonly else """\tif (huk_attempted) {
        res = TEE_ERROR_SECURITY;
        goto out;
    }
    res = read_huk(huk);
    if (res == TEE_ERROR_NO_DATA)
        res = provision_blank_huk(huk);
"""
if factory:
    # The only possible programming caller is the one-shot final initcall.
    request = "\tres = TEE_ERROR_ACCESS_DENIED;\n"
platform.write_text(text[:start] + request + text[end:])
if readonly:
    driver.write_text(before)
if readonly or factory:
    fast = Path("core/arch/arm/tee/entry_fast.c")
    text = fast.read_text()
    anchor = "void __tee_entry_fast(struct thread_smc_args *args)\n{\n\tswitch (args->a0) {"
    if text.count(anchor) != 1:
        raise ValueError("Unexpected fast call entry")
    fast.write_text(text.replace(anchor, """#include "measure.h"
void efw_measure_smc(struct thread_smc_args *args);
""" + anchor + """
	case EFW_SMC:
		efw_measure_smc(args);
		break;"""))
    if readonly:
        sys.exit(0)
    # Allow completion of a slow programming cycle. Never retry a timeout.
    if write.count("OTP_POLL_TIMEOUT_US") != 1:
        raise ValueError("Unexpected controller timeout")
    write = write.replace("OTP_POLL_TIMEOUT_US", "100000")

anchor = "\tif (!base)"
if write.count(anchor) != 1:
    raise SystemExit("Unexpected OTP driver")
guard = """\t/* Only one full RK3588 HUK request is permitted. No partial ranges. */
\t_Static_assert(ROCKCHIP_OTP_HUK_INDEX == 0x104 &&
\t               ROCKCHIP_OTP_HUK_SIZE == 4, "Unexpected HUK layout");
\tif (index != ROCKCHIP_OTP_HUK_INDEX || count != ROCKCHIP_OTP_HUK_SIZE)
\t\treturn TEE_ERROR_ACCESS_DENIED;

"""
driver.write_text(before + "TEE_Result rockchip_otp_write_secure(" +
                  write.replace(anchor, guard + anchor))
