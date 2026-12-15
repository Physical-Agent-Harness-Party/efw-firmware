"""Apply the lab's write policy to the pinned, temporary OP-TEE source."""
from pathlib import Path

driver = Path("core/drivers/rockchip_otp.c")
source = driver.read_text()
before, write = source.split("TEE_Result rockchip_otp_write_secure(")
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
