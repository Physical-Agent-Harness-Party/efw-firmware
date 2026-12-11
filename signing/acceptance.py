#!/usr/bin/env python3
"""Destructive fixtures ONLY in a new TemporaryDirectory. Never takes a real key."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace

sys.dont_write_bytecode=True
import owner


def reject(*argv):
    p=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    owner.require(p.returncode==1, f"negative control did not reject ({p.returncode}): {argv[0]}")


def inspect(bundle,w):
    files=set(owner.PINS)|{"tools/mkimage","tools/fit_check_sign","inputs/boot.img",
        "inputs/recovery.img","inputs/uboot.itb","inputs/spl.dtb","inputs/spl-nodtb.bin",
        "inputs/rootfs.img","SHA256SUMS"}
    for p in bundle.rglob("*"):
        rel=p.relative_to(bundle).as_posix()
        owner.require(not p.is_symlink() and ((p.is_dir() and rel in ("inputs","tools")) or
                      (p.is_file() and rel in files)),"non-allowlisted bundle entry")
    owner.require(all((bundle/f).is_file() for f in files),"incomplete bundle")
    manifest=(bundle/"SHA256SUMS").read_text().splitlines()
    owner.require(sorted(x.split("  ",1)[1] for x in manifest)==sorted(files-{"SHA256SUMS"}),
                  "manifest differs from distribution allowlist")
    pin=owner.digest(bundle/"SHA256SUMS").hex()
    owner.settings(bundle,pin)
    for f in files:
        prev=b""
        with (bundle/f).open("rb") as src:
            for chunk in iter(lambda:src.read(1<<20),b""):
                buf=prev+chunk
                owner.require(not re.search(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----\r?\n"
                                            rb"[A-Za-z0-9+/]{40}",buf),"serialized PEM key in bundle")
                prev=buf[-128:]
    u=w/"neutral-control"
    u.write_bytes(owner.node_data(bundle/"inputs/uboot.itb","fdt"))
    owner.require("signature" not in owner.ls(u,"/"),"U-Boot control not neutral")
    print("Bundle SHA256SUMS:",pin)
    print("PASS 12 inputs + 6 tools + manifest; no other files, links, PEM key blocks,"
          " signed input FITs or control keys")
    return pin


def scratch_negatives(args,w):
    for kind in ("absent","missing","permissive","alias","file"):
        path=w/("scratch-"+kind)
        if kind=="permissive":
            path.mkdir()
            path.chmod(0o755)
        if kind=="alias":
            path.symlink_to(w,target_is_directory=True)
        if kind=="file":
            path.touch()
        env=dict(os.environ,TMPDIR=str(path))
        if kind=="absent":
            del env["TMPDIR"]
        out=w/("bad-"+kind)
        p=subprocess.run([*args,"--out",out],env=env,capture_output=True)
        owner.require(p.returncode==1 and not out.exists() and
                      b"scratch" in p.stderr,"unsafe scratch did not fail closed")
    print("PASS absent/missing/permissive/symlink/non-directory scratch all rejected")


def signed_address_negative(bundle,w,fit,key,cert,control):
    d=w/"wrong-address"
    d.mkdir()
    keys=d/"keys"
    keys.mkdir()
    shutil.copyfile(key,keys/"dev.key")
    shutil.copyfile(cert,keys/"dev.crt")
    inputs=owner.unpack_fit(fit,owner.LINUX,scratch=d)
    owner.fit(bundle/"tools/mkimage",d/"make",owner.LINUX,inputs,d/"correct.itb",keys)
    its=d/"make/fit.its"
    src=its.read_text()
    for case,text,reason in (
        ("load",src.replace("load=<0x400000>;","load=<0xffffff01>;")
                   .replace("entry=<0x400000>;","entry=<0xffffff01>;"),"unexpected image load address"),
        ("entry",src.replace("entry=<0x400000>;","entry=<0xffffff01>;"),"unexpected kernel entry")):
        owner.require(text!=src,"wrong-address fixture not modified")
        its.write_text(text)
        bad=d/("wrong-"+case+".itb")
        owner.run(bundle/"tools/mkimage","-f","fit.its","-E","-p","0x1200","-k",keys,
                  "-r",bad,"-v","0",cwd=its.parent)
        owner.coverage(bad,owner.LINUX)
        owner.run(bundle/"tools/fit_check_sign","-R","-f",bad,"-k",control)
        try:
            owner.unpack_fit(bad,owner.LINUX,scratch=d)
        except ValueError as e:
            owner.require(str(e)==reason,"unexpected rejection: "+str(e))
        else:
            raise ValueError("accepted validly signed wrong "+case)
        print("PASS owner signature valid, shipped FIT rejects wrong kernel "+case)


def test(bundle,w):
    exe=Path(owner.__file__).resolve()
    chk=bundle/"tools/fit_check_sign"
    pin=inspect(bundle,w)
    for who in ("a","b"):
        key=w/(who+".key")
        cert=w/(who+".crt")
        owner.run("openssl","req","-new","-newkey","rsa:2048","-x509","-nodes",
                  "-subj","/CN=ephemeral-"+who,"-keyout",key,"-out",cert)
        args=[sys.executable,exe,"sign","--bundle",bundle,"--key",key,"--cert",cert]
        if who=="a":
            scratch_negatives(args,w)
        print(owner.run(*args,"--manifest-sha256",pin,"--scratch",w,"--out",w/who).decode().strip())
        img=w/who/"update.img"
        v=w/("verify-"+who)
        v.mkdir()
        owner.verify(SimpleNamespace(bundle=bundle,cert=cert,manifest_sha256=pin),v,img)
        d=v/"readback"
        d.rename(w/("read-"+who))
        d=w/("read-"+who)
        pub=owner.run("openssl","pkey","-pubin","-outform","DER",data=owner.run(
                      "openssl","x509","-in",cert,"-noout","-pubkey"))
        print(f"Owner {who}: SPKI SHA256 {owner.sha(pub).hex()}; RKFW SHA256 {owner.digest(img).hex()}")
        (d/"owner.dtb").write_bytes(owner.node_data(d/"uboot.img","fdt"))
        n=owner.public(cert,d)
        spl=d/"spl.dtb"
        spl.write_bytes(owner.loader_parts(d/"boot.bin",bundle/"inputs",d,n))
        owner.host_spl(spl,n,d/"host-spl.dtb")
        if who=="a":
            signed_address_negative(bundle,w,d/"boot.img",key,cert,d/"owner.dtb")
        # The final package is unchanged. Mutate only our disposable unpack,
        # check against the root in its already-authenticated normal initramfs.
        root=d/"rootfs.img"
        with root.open("r+b") as f:
            byte=f.read(1)
            f.seek(0)
            f.write(bytes([byte[0]^1]))
        try:
            owner.verity(owner.node_data(d/"boot.img","ramdisk"),root)
        except ValueError as e:
            owner.require(str(e).startswith("veritysetup failed"),"unexpected negative-control failure")
        else:
            raise ValueError("accepted corrupt verity data")
        (d/"firmware.img").unlink()
        root.unlink()
    for who,other in [("a","b"),("b","a")]:
        v=w/("cross-loader-"+who)
        v.mkdir()
        try:
            owner.loader_parts(w/("read-"+who)/"boot.bin",bundle/"inputs",v,owner.public(w/(other+".crt"),v))
        except ValueError as e:
            owner.require("bad loader owner key" in str(e),"wrong cross-loader rejection")
        else:
            raise ValueError("accepted wrong loader key")
    matrix(chk,w/"read-a",w/"read-b",w)
    print("PASS: both complete owner packages, independent verification, both cross-key"
          " directions, 16 Linux and 12 U-Boot mutations, two rootfs mutations")


def matrix(chk,a,b,w):
    for d,other in [(a,b),(b,a)]:
        owner.run(chk,"-s","-f",d/"uboot.img","-k",d/"host-spl.dtb")
        reject(chk,"-s","-f",d/"uboot.img","-k",other/"host-spl.dtb")
        # The SPL host checker alone does not iterate all secondary loadables.
        # This is why owner.verify also checks every payload's signed hash.
        slot=(d/"uboot.img").read_bytes()[:owner.SLOT]
        for node in owner.FIRM:
            pos=int(owner.get(d/"uboot.img","/images/"+node,"data-position","u"))
            damaged=bytearray(slot)
            damaged[pos]^=1
            tmp=w/"mutated-slot"
            tmp.write_bytes(damaged)
            try:
                owner.node_data(tmp,node)
            except ValueError as e:
                owner.require(str(e)=="wrong image hash: "+node,"unexpected corrupt-slot result")
            else:
                raise ValueError("accepted corrupt U-Boot FIT member")
        for name in ("boot","recovery"):
            fit=d/(name+".img")
            owner.run(chk,"-R","-f",fit,"-k",d/"owner.dtb")
            reject(chk,"-R","-f",fit,"-k",other/"owner.dtb")
            tmp=w/"mutated.fit"
            for node in owner.LINUX:
                shutil.copyfile(fit,tmp)
                pos=int(owner.get(fit,"/images/"+node,"data-position","u"))
                with tmp.open("r+b") as f:
                    f.seek(pos)
                    byte=f.read(1)
                    f.seek(pos)
                    f.write(bytes([byte[0]^1]))
                reject(chk,"-R","-f",tmp,"-k",d/"owner.dtb")


if __name__=="__main__":
    if len(sys.argv)!=2:
        sys.exit("usage: acceptance.py TRUSTED_BUNDLE")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="acceptance-",dir=owner.scratch_root()) as temp:
        test(Path(sys.argv[1]).resolve(),Path(temp))
