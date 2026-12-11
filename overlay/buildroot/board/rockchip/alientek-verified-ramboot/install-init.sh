#!/bin/sh
set -eu

test -x "$1/usr/sbin/veritysetup"
test -s "${RK_VERITY_INIT:?Missing generated verified init}"
install -m 0755 "$RK_VERITY_INIT" "$1/init"
rm -f "$1/sbin/init" "$1/etc/init" "$1/bin/init" "$1/bin/sh"
