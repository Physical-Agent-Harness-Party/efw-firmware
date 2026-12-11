#!/usr/bin/env python3
"""Acceptance-only: requires a disposable test identity and its known-good image."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
import owner


def test(bundle, image, test_key, test_cert, w):
    owner.settings(bundle)
    owner.check_outer(image)
    stage=w/"unpack"
    stage.mkdir()
    owner.run(bundle/"tools/rkImageMaker","-unpack",image,stage,cwd=w)
    owner.run(bundle/"tools/afptool","-unpack",stage/"firmware.img",stage,cwd=w)
    pack=w/"pack"
    pack.mkdir()
    for name in owner.PARTS.values():
        if name!="boot.img":
            (pack/name).symlink_to(stage/name)
    dtb=w/"owner.dtb"
    dtb.write_bytes(owner.node_data(stage/"uboot.img","fdt"))
    owner.checkkey(dtb,owner.public(test_cert,w))
    keys=w/"keys"
    keys.mkdir()
    shutil.copyfile(test_key,keys/"dev.key")
    shutil.copyfile(test_cert,keys/"dev.crt")
    src=w/"make"
    mk=bundle/"tools/mkimage"
    blobs=owner.unpack_fit(stage/"boot.img",owner.LINUX,scratch=w)
    owner.fit(mk,src,owner.LINUX,blobs,w/"good.itb",keys)
    its=src/"fit.its"
    text=its.read_text()
    token="entry=<0x400000>;"
    owner.require(text.count(token)==1,"unexpected source fixture")
    its.write_text(text.replace(token,"entry=<0xffffff01>;"))
    wrong=pack/"boot.img"
    owner.run(mk,"-f","fit.its","-E","-p","0x1200","-k",keys,"-r",wrong,"-v","0",cwd=src)
    owner.coverage(wrong,owner.LINUX)
    owner.run(bundle/"tools/fit_check_sign","-R","-f",wrong,"-k",dtb)
    print("PASS wrong kernel entry fixture has valid owner signature and all four payload hashes")
    outer=w/"bad-update.img"
    owner.run(bundle/"tools/afptool","-pack","./",w/"raw.img",cwd=pack)
    owner.run(bundle/"tools/rkImageMaker","-RK3588",pack/"MiniLoaderAll.bin",w/"raw.img",outer,
              "-os_type:androidos",cwd=w)
    owner.check_outer(outer)
    p=subprocess.run([sys.executable,Path(owner.__file__).resolve(),"verify","--scratch",w,
                      "--bundle",bundle,"--cert",test_cert,"--image",outer],capture_output=True)
    owner.require(p.returncode==1 and p.stderr.strip()==b"ERROR: unexpected kernel entry",
                  "wrong end-to-end rejection: "+repr(p.stderr))
    print("PASS full RKFW verify rejects validly signed wrong-address package after unpack:",
          p.stderr.decode().strip())


if __name__=="__main__":
    if len(sys.argv)!=5:
        sys.exit("usage: test_packaged_address.py BUNDLE GOOD_TEST_UPDATE DISPOSABLE_KEY TEST_CERT")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="address-",dir=owner.scratch_root()) as tmp:
        test(*(Path(s).resolve(strict=True) for s in sys.argv[1:]),Path(tmp))
