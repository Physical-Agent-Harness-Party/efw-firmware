"""Adapt only the temporary, bind-mounted profile 06 U-Boot sources."""
from hashlib import sha256
from pathlib import Path
import re

MACH = "arch/arm/mach-rockchip/"
RPC = "lib/optee_clientApi/OpteeClientRPC.c"
# First executable statement in each pinned command handler.
EXITS = {
    "cmd/boot.c": ("do_reboot_brom", "writel(BOOT_BROM_DOWNLOAD, CONFIG_ROCKCHIP_BOOT_MODE_REG);"),
    "cmd/download.c": ("do_download", "disable_ctrlc(1);"),
    "cmd/fastboot.c": ("do_fastboot", "if (argc < 2)"),
    "cmd/rockusb.c": ("do_rkusb", "if (argc != 4)"),
    "cmd/usb_mass_storage.c": ("do_usb_mass_storage", "if (argc < 3)"),
}
PINS = {
    "cmd/boot.c": "d2ea55e9a29530f87457e33f4958775b51491ed5a81ab69a0fe669cc26e8dd75",
    "cmd/download.c": "d6a4b26cfefb82962ba17ea9b6cbe6611ad6a17a28efa14abeb7eaad9710bcb3",
    "cmd/fastboot.c": "39c28cb6611180ed54f267671d20494dc7013d25fe33e28c7e75bbeda234644e",
    "cmd/rockusb.c": "fa9090f9c0a6c460af70a3ef4f47653f48694d81d8dd352170aa8672b7dea5fb",
    "cmd/usb_mass_storage.c": "d1465a58f50361819dab4722f4bef8b4ab9586e490e7b0012f563d8ec092bc3a",
    MACH + "fit.c": "7c26858daa320ebc2e658e559417e8a1850952250b1b7e69e154b2a7b53a0322",
    "arch/arm/lib/bootm.c": "b31effbb7cac58547722e0bc07493593bc2b6b74874ffee87ee4db66bcbe6d23",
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
    for rel, (handler, first) in EXITS.items():
        text = files[rel].read_text()
        start = text.index("static int " + handler + "(")
        pos = text.index("\n\t" + first, start)
        if pos >= text.index("\n}", start):
            raise ValueError("Unexpected U-Boot command " + handler)
        files[rel].write_text(text[:start] + "extern void efw_disable_boot(void);\n" +
                              text[start:pos] + "\n\tefw_disable_boot();" + text[pos:])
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
    fit = files[MACH + "fit.c"]
    text = fit.read_text()
    header = Path(__file__).with_name("uboot_measure.h").read_text()
    text = text.replace("static void *fit_get_blob(", header + "\nstatic void *fit_get_blob(")
    text = text.replace("*out_part = part;", """*out_part = part;
	if (!verify)
		efw_boot.normal = !strcmp(part_name, PART_BOOT) &&
				  rockchip_get_boot_mode() == BOOT_MODE_NORMAL;""")
    text = text.replace("dev_desc = rockchip_get_bootdev();",
                        "memset(&efw_boot, 0, sizeof(efw_boot));\n\tdev_desc = rockchip_get_bootdev();", 1)
    text = text.replace("\treturn fit;\n}\n\nstatic void fit_msg",
                        "\tefw_boot.loaded = fit;\n\treturn fit;\n}\n\nstatic void fit_msg")
    text = text.replace("if (boot_dtb_fit == fit) {", """memset(&efw_boot, 0, sizeof(efw_boot));
	if (boot_dtb_fit == fit) {""")
    text = text.replace("if (fit_payload_check_header(fit, size))", """efw_boot.verified = NULL;
	if (!fit || fit != efw_boot.loaded)
		return -EINVAL;
	if (fit_payload_check_header(fit, size))""")
    text = text.replace("if (!strcmp(props[i], FIT_MULTI_PROP)) {", """sha256_csum(fit + offset, len, efw_boot.digest[i]);
		if (!strcmp(props[i], FIT_MULTI_PROP)) {""")
    text = text.replace("return rockchip_read_resource_dtb(boot_dtb, &hash, &hash_size);",
                        """ret = rockchip_read_resource_dtb(boot_dtb, &hash, &hash_size);
	if (ret)
		return ret;
	sha256_csum(boot_dtb, fdt_totalsize(boot_dtb), efw_boot.digest[4]);
	efw_boot.verified = fit;
	return 0;""")
    if any(text.count(token) != 1 for token in ("efw_boot.loaded = fit;", "efw_boot.verified = fit;",
                                                "efw_boot.digest[i]", "efw_boot.normal =")):
        raise ValueError("Unexpected FIT measurement hook")
    fit.write_text(text)
    jump = files["arch/arm/lib/bootm.c"]
    text = jump.read_text().replace("/* Subcommand: GO */", """extern void efw_seal_boot(const void *fit);
/* Subcommand: GO */""")
    text = text.replace("\tannounce_and_cleanup(images, fake);", """	if (!fake)
		efw_seal_boot(images->fit_hdr_os);
	announce_and_cleanup(images, fake);""", 1)
    text = text.replace("\n#endif\n\t}\n#else\n\tunsigned long machid", """
#endif
		panic("EFW: committed kernel returned");
	}
#else
	unsigned long machid""")
    if "committed kernel returned" not in text:
        raise ValueError("Unexpected Linux handoff")
    jump.write_text(text)


def verify_exits(workspace):
    """Check the actual U-Boot config and command prologues before repacking."""
    config = set((workspace / ".config").read_text().splitlines())
    required = {'CONFIG_ROCKCHIP_CMD=""', "CONFIG_CONSOLE_DISABLE_CLI=y",
                "CONFIG_ROCKCHIP_FIT_NO_OTP=y", "CONFIG_FIT_SIGNATURE=y",
                "CONFIG_CMD_BOOT_FIT=y", "CONFIG_ENV_IS_NOWHERE=y"}
    if not required <= config or config & {"CONFIG_CMD_GO=y", "CONFIG_CMD_DFU=y",
                                           "CONFIG_ROCKCHIP_USB_BOOT=y"}:
        raise ValueError("Unexpected U-Boot command or boot configuration")
    assembly = (workspace / "uboot.asm").read_text()
    for handler, _ in EXITS.values():
        label = " <" + handler + ">:"
        if assembly.count(label) != 1:
            raise ValueError("Missing or ambiguous command " + handler)
        body = assembly.split(label, 1)[1].strip().split("\n\n", 1)[0]
        for line in body.splitlines():
            instruction = line.split(None, 3)
            if len(instruction) != 4:
                raise ValueError("Malformed U-Boot command " + handler)
            op, operands = instruction[2:]
            if op == "bl" and operands.endswith(" <efw_disable_boot>"):
                break
            if op in ("stp", "str") and "[sp," in operands:
                continue
            if op == "mov" and re.fullmatch(r"[wx][0-9]+, (?:[wx][0-9]+|sp)", operands):
                continue
            raise ValueError(f"Unexpected instruction before DICE disable in {handler}: {line}")
        else:
            raise ValueError("Missing DICE disable in " + handler)
    print("Verified early DICE disable in all five alternate boot handlers")
