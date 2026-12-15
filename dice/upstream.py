"""Apply the lab's write policy to the pinned, temporary OP-TEE source."""
from pathlib import Path
import sys

driver = Path("core/drivers/rockchip_otp.c")
source = driver.read_text()
before, write = source.split("TEE_Result rockchip_otp_write_secure(")
if sys.argv[1:] == ["readonly"]:
    # Omit the writer entirely. A blank field is an error, never a software key.
    driver.write_text(before)
    platform = Path("core/arch/arm/plat-rockchip/platform_rk3588.c")
    text = platform.read_text()
    start = text.index("static TEE_Result generate_huk(")
    end = text.index("static TEE_Result read_huk(", start)
    text = text[:start] + text[end:]
    start = text.index("	if (res != TEE_ERROR_NO_DATA)")
    end = text.index("\nout:", start)
    platform.write_text(text[:start] + text[end:])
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
    sys.exit(0)
if sys.argv[1:] != ["huk-only"]:
    raise SystemExit("Unknown OTP policy")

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
