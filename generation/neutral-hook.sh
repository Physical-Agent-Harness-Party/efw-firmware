#!/bin/bash -e
# Installed as a NEW vendor build-hook for one profile-06 build invocation.
# Ordinary mk-all, mk-loader, mk-security and the signed release path are unchanged.
BUILD_CMDS=efw-neutral
usage_hook() { usage_oneline efw-neutral "generate non-flashable owner inputs"; }
build_hook() {
	[ "$1" = efw-neutral ]
	[ "$(basename "$(realpath "$RK_DEFCONFIG_LINK")")" = 06_atk_dlrk3588_auto2mipi_2hdmi_verified_defconfig ]
	[ "$RK_SECURITY_NO_OTP:$RK_SECURITY_CHECK_SYSTEM_VERITY:$RK_SECUREBOOT_FIT:$RK_UBOOT_SPL:$RK_USE_FIT_IMG" = y:y:y:y:y ]
	[ "$RK_PARAMETER:$RK_UBOOT_CFG:$RK_RECOVERY:$RK_ROOTFS_TYPE" = parameter-atk-verified.txt:alientek_rk3588_verified:y:squashfs ]
	[ -z "$RK_FASTBOOT$RK_SECURITY_CHECK_BASE$RK_UBOOT_CFG_FRAGMENTS" ]
	"$RK_SCRIPTS_DIR/check-security.sh" policy
	(
		cd u-boot
		make distclean
		cc="$(get_toolchain U-Boot arm64)"
		[ -n "$cc" ]
		./make.sh CROSS_COMPILE="$cc" "$RK_UBOOT_CFG" --raw-compile
		"$RK_SCRIPTS_DIR/check-security.sh" uboot
		[ "${EFW_DICE_UBOOT:-}" != 1 ] || exit 0
		./make.sh CROSS_COMPILE="$cc" itb
		# Same fixed external-data position used by fit-core for U-Boot.
		tools/mkimage -f u-boot.its -E -p 0x1200 -v 0 efw-uboot.itb
	)
	[ "${EFW_DICE_UBOOT:-}" != 1 ] || return 0
	"$RK_SCRIPTS_DIR/mk-misc.sh"
	"$RK_SCRIPTS_DIR/mk-kernel.sh"
	"$RK_SCRIPTS_DIR/mk-rootfs.sh"
	"$RK_SCRIPTS_DIR/efw-ramboot.sh"
	"$RK_SCRIPTS_DIR/efw-recovery.sh"
	"$RK_SCRIPTS_DIR/mk-extra-parts.sh"
	# Neither an unsigned bootloader nor an unsigned boot/recovery may be
	# exported to firmware/. Only collector.py reads their staging paths.
	for name in boot.img recovery.img uboot.img MiniLoaderAll.bin update.img; do
		[ ! -e "$RK_FIRMWARE_DIR/$name" ] && [ ! -L "$RK_FIRMWARE_DIR/$name" ] || return 1
	done
}
source "$RK_BUILD_HELPER"
