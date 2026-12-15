"""Adapt only the temporary, bind-mounted profile 06 U-Boot sources."""
from hashlib import sha256
from pathlib import Path

MACH = "arch/arm/mach-rockchip/"
RPC = "lib/optee_clientApi/OpteeClientRPC.c"
PINS = {
    MACH + "param.c": "5f91bdda775bbe14b805a43e10d84cb60b99c0a7db4af6793b40a57e19a567ae",
    MACH + "board.c": "0f972b2b6ae67180dcf41702e5f5c314f32aa240aa7b8113f6b9c46df9e1ba1d",
    RPC: "3174808fbab84e02d249a74ec57ef5b17f7a48f00948dd9650aa5459db90bc2b",
}


def adapt(sdk):
    files = {}
    for rel, pin in PINS.items():
        src = sdk / "u-boot" / rel
        shadow = Path("/work/tmp/shadow/u-boot") / rel
        if not src.samefile(shadow) or sha256(src.read_bytes()).hexdigest() != pin:
            raise ValueError("Unexpected DICE U-Boot input " + rel)
        files[rel] = src
    param = files[MACH + "param.c"]
    text = param.read_text()
    # The legacy checksum and TOS structure are used only by the vendor parser.
    text = text[:text.index("struct tos_param_t {")] + text[text.index("struct memblock param_parse_atf_mem(void)"):]
    start = text.index("struct memblock param_parse_optee_mem(void)")
    end = text.index("struct memblock param_parse_common_resv_mem", start)
    param.write_text(text[:start] + """struct memblock param_parse_optee_mem(void)
{
	/* The signed lab FIT and upstream BL32 use a fixed carveout. */
	struct memblock mem = { .base = 0x08400000, .size = 0x01000000 };

	gd->flags |= GD_FLG_BL32_ENABLED;
	return mem;
}

""" + text[end:])
    board = files[MACH + "board.c"]
    check = Path(__file__).with_name("uboot_shm.h").read_text()
    board.write_text(board.read_text().replace("int board_init(void)", check + "\nint board_init(void)")
                     .replace("\toptee_client_init();", "\tefw_check_optee();"))
    rpc = files[RPC]
    text = rpc.read_text()
    start = text.index("{", text.index("TEEC_Result OpteeRpcCmdRpmb("))
    end = text.index("\n}", start)
    rpc.write_text(text[:start] + """{
	TeeSmc32Arg->ret = TEEC_ERROR_NOT_IMPLEMENTED;
	TeeSmc32Arg->ret_origin = TEEC_ORIGIN_API;
	return TEEC_ERROR_NOT_IMPLEMENTED;""" + text[end:])
