#!/bin/bash
set -euo pipefail
cross=/work/sdk/development/prebuilts/gcc/linux-x86/aarch64/gcc-arm-10.3-2021.07-x86_64-aarch64-none-linux-gnu/bin/aarch64-none-linux-gnu-
work=$(mktemp -d "$TMPDIR/ssl.XXXXXXXX")
root=$1/efw
mkdir -p "$root"/{bin,lib,etc,licenses}
cd "$work"
ssl=/work/cache/openssl-3.5.10.tar.gz
prov=/work/cache/pkcs11-provider-1.3.0.tar.gz
echo "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03  $ssl" | sha256sum -c -
echo "0d1b21059cd21d159b1cad2082481ba6799fad42aa2465a5e80568448e651d71  $prov" | sha256sum -c -
tar xzf "$ssl"
tar xzf "$prov"
cd openssl-3.5.10
unset LD_LIBRARY_PATH PKG_CONFIG_PATH
./Configure linux-aarch64 --cross-compile-prefix="$cross" --prefix=/efw --libdir=lib \
    --openssldir=/efw/etc shared no-tests no-docs no-legacy no-engine \
    -Wl,-rpath,/efw/lib
make -sj8 build_sw
make -s install_sw DESTDIR="$work/stage"
cp apps/openssl "$root/bin/"
cp libcrypto.so.3 libssl.so.3 "$root/lib/"
cp LICENSE.txt "$root/licenses/openssl.txt"
cd "$work/pkcs11-provider-1.3.0"
patch -p1 --fuzz=0 < /src/dice/runtime/provider.patch
cat >arm.ini <<CROSS
[binaries]
c = '${cross}gcc'
ar = '${cross}ar'
strip = '${cross}strip'
pkgconfig = '/usr/bin/pkg-config'
[built-in options]
c_link_args = ['-Wl,-rpath,/efw/lib']
[properties]
sys_root = '$work/stage'
pkg_config_libdir = '$work/stage/efw/lib/pkgconfig'
[host_machine]
system = 'linux'
cpu_family = 'aarch64'
cpu = 'aarch64'
endian = 'little'
CROSS
meson setup build --cross-file arm.ini --buildtype=release
ninja -C build -j8 src/pkcs11.so
cp build/src/pkcs11.so "$root/lib/"
patchelf --set-rpath /efw/lib "$root/lib/pkcs11.so"
cp COPYING "$root/licenses/pkcs11-provider.txt"
cp LICENSES/*.txt "$root/licenses/"
cp /src/dice/runtime/openssl.cnf "$root/etc/"
