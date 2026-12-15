#!/usr/bin/env python3
"""Offline signer for one RK3588 FIT/loader layout. Never invokes a build or device tool."""
import argparse
import gzip
import hashlib
import os
from pathlib import Path as P
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(*args, data=None, cwd=None):
    p = subprocess.run(args, input=data if data is not None else b"", cwd=cwd,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    require(p.returncode == 0, f"{args[0]} failed ({p.returncode}): {p.stdout[-1800:]!r}")
    return p.stdout


def sha(data):
    return hashlib.sha256(data).digest()


def digest(file):
    h = hashlib.sha256()
    with file.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.digest()


PINS = {
    "inputs/config": "bdeb151ec089dd7b8ba78b3c64aa9f14b0b0af63f90d291de7fb103efaf145e4",
    "inputs/parameter.txt": "0a87b46be31e98e0fa6c2775bc4996b9fa5dc38fe2ad83b92a2d197eda6972a7",
    "inputs/setting.ini": "f1968c89154e8993305db213667a35919c8865d718a91385ae681a2b6f27f05f",
    "inputs/MINIALL.ini": "a696df8a8abf050928b68d5e614bc3f005f42b943da89d3e361ddb2462ba0695",
    "inputs/ddr.bin": "b13e7e1285f794029f6a49b697c14b5cadd550ebc397ba6d91e57194da7ce5cc",
    "inputs/usbplug.bin": "fa38c130f3dd9160895543f0ef83833612963cc428c11f38ec9ecd66ae64d753",
    "tools/boot_merger": "30c5ae87038b77117fa27fb4c39d697e835492386f96f9553f57f343cee9f4dc",
    "tools/rk_sign_tool": "3c526a824c0bd9990b6479c7f9e8ca99039d7443265f822266fa91ea5f33da7e",
    "tools/afptool": "89212309d000877944074c3e6bdeb47e3421b1c4b8171b1959e5a6e81bb8c46c",
    "tools/rkImageMaker": "b2d91c647bd04bf5dcdaf8b2a85f9326f241954b26fa17a08ec793170603cc74",
}
FIRM = {
    "uboot": ("standalone", "U-Boot", 0x200000, "gzip"),
    "atf-1": ("firmware", "arm-trusted-firmware", 0x60000, "gzip"),
    "atf-2": ("firmware", "arm-trusted-firmware", 0xff100000, "none"),
    "atf-3": ("firmware", "arm-trusted-firmware", 0xf0000, "none"),
    "optee": ("firmware", "op-tee", 0x8400000, "gzip"),
    "fdt": ("flat_dt", None, None, "none"),
}
LINUX = {
    "fdt": ("flat_dt", None, 0x8300000, "none"),
    "kernel": ("kernel", "linux", 0x400000, "none"),
    "ramdisk": ("ramdisk", "linux", 0xa200000, "none"),
    "resource": ("multi", None, None, "none"),
}
REF = {"fdt": "fdt", "kernel": "kernel", "ramdisk": "ramdisk", "multi": "resource"}
FREF = {"firmware": "atf-1", "loadables": "uboot atf-2 atf-3 optee", "fdt": "fdt"}
KEY = "/signature/key-dev"
CONF = "/configurations/conf"
SLOT = 2 << 20


def ls(f, node):
    return run("fdtget", "-l", f, node).decode().split()


def get(f, node, prop, typ="s"):
    return run("fdtget", "-t", typ, f, node, prop).decode().strip()


def rawprop(f, node, prop):
    return bytes(int(x, 16) for x in get(f, node, prop, "bx").split())


def node_data(f, name, header=None):
    h=header or f
    node = "/images/" + name
    pos, size = (int(get(h, node, p, "u")) for p in ("data-position", "data-size"))
    with f.open("rb") as stream:
        magic, hdr = struct.unpack(">II",stream.read(8))
        require(magic==0xd00dfeed and 40<=hdr<=pos and size>0 and pos+size<=f.stat().st_size,
                "invalid external data: "+name)
        stream.seek(pos)
        data = stream.read(size)
    require(sha(data) == rawprop(h, node + "/hash", "value"), "wrong image hash: " + name)
    return data


def unpack_fit(f, profile, *, scratch, raw=False):
    require(f.stat().st_size <= (128 << 20), "FIT too large")
    # fdtget otherwise reads the entire kernel/ramdisk repeatedly to inspect
    # tiny metadata properties. Parse the exact FDT prefix, keep the full file
    # for external-data range and hash checks, and verify signatures on full FITs.
    with f.open("rb") as src, tempfile.NamedTemporaryFile(prefix="fit-header-",dir=scratch) as h:
        first=src.read(8)
        magic,size=struct.unpack(">II",first)
        require(magic==0xd00dfeed and 40<=size<=1<<20 and size<=f.stat().st_size,"bad FIT header")
        h.write(first+src.read(size-8))
        h.flush()
        check_fit_shape(h.name,profile,raw=raw)
        return {n:node_data(f,n,h.name) for n in profile}


def check_fit_shape(f, profile, *, raw=False):
    require(set(ls(f, "/images")) == set(profile) and ls(f, "/configurations") == ["conf"]
            and get(f, "/configurations", "default") == "conf", "unexpected FIT layout")
    refs = REF if profile is LINUX else FREF
    for prop, val in refs.items():
        require(get(f, CONF, prop) == val, "unexpected FIT reference: " + prop)
    for name,(kind,system,load,compression) in profile.items():
        node="/images/"+name
        require(get(f,node,"type")==kind and get(f,node,"arch")=="arm64" and
                get(f,node,"compression")==compression, "unexpected FIT image attributes: "+name)
        if system:
            require(get(f,node,"os").lower()==system.lower(),"unexpected image OS")
        if load is not None:
            allowed={load}
            if raw and profile is LINUX:
                allowed.add({"fdt":0xffffff00,"kernel":0xffffff01,"ramdisk":0xffffff02}[name])
            require(int(get(f,node,"load","u")) in allowed,"unexpected image load address")
            if name=="kernel":
                require(get(f,node,"entry","u")==get(f,node,"load","u"),"unexpected kernel entry")


def strip_control(path):
    if "signature" in ls(path, "/"):
        run("fdtput", "-r", path, "/signature")
    # Re-serialize to eliminate unused bytes/strings and reserve mkimage space.
    dt = run("dtc", "-q", "-I", "dtb", "-O", "dtb", "-p", "4096", path)
    path.write_bytes(dt)


def fit(mkimage, folder, profile, blobs, dest, keydir=None, control=None):
    folder.mkdir()
    refs = REF if profile is LINUX else FREF
    nodes = []
    for n, (kind, system, load, compression) in profile.items():
        blob = blobs[n]
        (folder/n).write_bytes(blob)
        props = [f'type="{kind}"; arch="arm64"; compression="{compression}";']
        if system:
            props.append(f'os="{system}";')
        if load is not None:
            props.append(f"load=<0x{load:x}>;")
        if n == "kernel":
            props.append(f"entry=<0x{load:x}>;")
        if compression == "gzip":
            b = sha(gzip.decompress(blob)).hex(" ")
            props.append(f'digest {{ value=[{b}]; algo="sha256"; }};')
        nodes.append(f'{n} {{ description="{n}"; data=/incbin/("{n}");'
                     + "".join(props) + 'hash {algo="sha256";}; };')
    props = "".join(k+"="+",".join('"'+s+'"' for s in v.split())+";" for k,v in refs.items())
    signed = ",".join('"'+s+'"' for s in refs)
    (folder/"fit.its").write_text('/dts-v1/; / { #address-cells=<1>; description="ATK RK3588";'
        +'images {'+"".join(nodes)+'}; configurations { default="conf"; conf {'
        +'description="rk3588-alientek"; rollback-index=<0>;'+props+
        'signature { algo="sha256,rsa2048"; padding="pss"; key-name-hint="dev";'
        +f'sign-images={signed};'+'}; }; }; };')
    args = [mkimage, "-f", "fit.its", "-E", "-p", "0x1200"]
    if keydir:
        args += ["-k", keydir, "-r"]
    if control:
        args += ["-K", control]
    run(*args, dest, "-v", "0", cwd=folder)
    if control:
        # Some vendor mkimage layouts emit an empty key-node algo even though
        # the FIT signature node and RSA parameters are correct. Set the
        # policy explicitly before the DTB is itself signed into the next stage.
        alg=get(control,KEY,"algo")
        require(alg in ("","sha256,rsa2048"),"mkimage generated unexpected key algorithm")
        if not alg:
            run("fdtput","-ts",control,KEY,"algo","sha256,rsa2048")


def neutral(a, w):
    mk = a.mkimage
    blobs = unpack_fit(a.uboot, FIRM,scratch=w)
    dtb = w/"u.dtb"
    dtb.write_bytes(blobs["fdt"])
    strip_control(dtb)
    blobs["fdt"] = dtb.read_bytes()
    shutil.copyfile(a.spl, w/"spl.dtb")
    strip_control(w/"spl.dtb")
    fit(mk, w/"make", FIRM, blobs, w/"uboot.itb")
    publish(a.out, w, ["uboot.itb", "spl.dtb"])


def public(cert, w):
    pub = run("openssl", "x509", "-in", cert, "-noout", "-pubkey")
    (w/"public.pem").write_bytes(pub)
    n = int(run("openssl", "rsa", "-pubin", "-in", w/"public.pem", "-noout",
                "-modulus").strip().split(b"=")[1], 16)
    require(n.bit_length() == 2048 and b"Exponent: 65537 " in
            run("openssl", "rsa", "-pubin", "-in", w/"public.pem", "-noout", "-text"),
            "requires RSA-2048 exponent 65537")
    return n


AUTH_START = b"EFW-DICE-SPKI-v1"
AUTH_END = b"EFW-DICE-END--v1"
AUTH_PATH = "inputs/dice-authority.bin"


def authority_frame(record, spki):
    require(len(record) == 216 and len(spki) == 64 and any(spki), "invalid DICE authority")
    return AUTH_START + record + spki + AUTH_END


def embedded_authority(raw):
    if AUTH_START not in raw and AUTH_END not in raw:
        return None
    require(raw.count(AUTH_START) == raw.count(AUTH_END) == 1, "ambiguous DICE authority")
    start = raw.index(AUTH_START) + len(AUTH_START)
    body = raw[start:raw.index(AUTH_END)]
    return authority_frame(body[:216], body[216:])


def check_authority(bundle, raw, public_pem):
    frame = embedded_authority(raw)
    path = bundle / AUTH_PATH
    if frame is None:
        require(not os.path.lexists(path), "DICE authority missing from BL32")
        return
    require(path.resolve() == path and path.is_file() and path.read_bytes() == frame,
            "DICE authority missing or different in signing bundle")
    spki = run("openssl", "pkey", "-pubin", "-in", public_pem, "-outform", "DER")
    require(frame[-len(AUTH_END)-64:-len(AUTH_END)] == hashlib.sha512(spki).digest(),
            "DICE authority does not match owner certificate")


def checkkey(path, n):
    require(ls(path, "/signature") == ["key-dev"] and get(path, KEY, "required") == "conf"
            and rawprop(path, KEY, "rsa,modulus") == n.to_bytes(256, "big")
            and int.from_bytes(rawprop(path, KEY, "rsa,exponent"), "big") == 65537
            and "burn-key-hash" not in run("fdtget", "-p", path, KEY).decode().split(),
            "unexpected owner control key/flags")
    np=(1<<2180)//n
    require(int.from_bytes(rawprop(path,KEY,"rsa,np"),"big")==np and
            int.from_bytes(rawprop(path,KEY,"rsa,exponent-BN"),"big")==65537 and
            get(path,KEY,"rsa,num-bits","u")=="2048" and get(path,KEY,"algo")=="sha256,rsa2048"
            and int(get(path,KEY,"rsa,n0-inverse","x"),16)==(-pow(n,-1,1<<32))%(1<<32)
            and rawprop(path,KEY+"/hash@np","value")==sha(n.to_bytes(512,"little")+
                (65537).to_bytes(16,"little")+np.to_bytes(32,"little")),
            "incorrect hardware RSA parameters")


def settings(b, manifest_hash=None):
    files=[*PINS,"tools/mkimage","tools/fit_check_sign",*("inputs/"+name for name in
           ("boot.img","recovery.img","uboot.itb","spl.dtb","spl-nodtb.bin","rootfs.img"))]
    if os.path.lexists(b/AUTH_PATH):
        files.append(AUTH_PATH)
    for rel in files:
        p = b/rel
        require(p.is_file() and p.resolve() == p, "requires local regular file: "+rel)
    if manifest_hash is not None:
        m=b/"SHA256SUMS"
        require(m.is_file() and m.resolve()==m and re.fullmatch("[a-f0-9]{64}",manifest_hash)
                and digest(m).hex()==manifest_hash,"wrong external manifest pin")
        entries={}
        for row in m.read_text().splitlines():
            h,rel=row.split("  ",1)
            require(re.fullmatch("[a-f0-9]{64}",h) and rel not in entries,"bad bundle manifest")
            entries[rel]=h
        require((AUTH_PATH in entries) == (AUTH_PATH in files), "DICE authority manifest mismatch")
        for rel in files:
            require(entries.get(rel)==digest(b/rel).hex(),"bundle manifest mismatch: "+rel)
    for rel, value in PINS.items():
        require(digest(b/rel).hex() == value, "unsupported profile: " + rel)
    for name in ("uboot.itb","boot.img","recovery.img"):
        require("value" not in run("fdtget","-p",b/"inputs"/name,CONF+"/signature").decode().split(),
                "requires an unsigned input FIT: "+name)
    require("signature" not in ls(b/"inputs/spl.dtb","/"),"requires a keyless SPL template")


def verity(ramdisk, rootfs):
    # Extract only stdout, never create archive entries locally.
    archive = gzip.decompress(ramdisk)
    init = run("cpio", "--quiet", "-i", "--to-stdout", "init", data=archive)
    h = re.findall(rb"^HASH=([0-9a-f]{64})$", init, re.M)
    o = re.findall(rb"^OFFSET=([1-9][0-9]*)$", init, re.M)
    norm = re.sub(rb"(?m)^(HASH|OFFSET)=.*$", rb"\1=@", init)
    require(len(h) == len(o) == 1 and sha(norm).hex() ==
            "63f09fdd9ef25f23f1908bc5b78d2cfa2c7b857bc26cfa758e4bc9b0132fc29a",
            "unexpected verity init program")
    offset = int(o[0])
    require(0 < offset < rootfs.stat().st_size and offset % 4096 == 0, "invalid verity offset")
    run("veritysetup", f"--hash-offset={offset}", "verify", rootfs, rootfs, h[0])


def boot_merger(bundle, work, *args):
    # The vendor tool creates intermediates beside its executable, even
    # with a separate working directory. Keep the input bundle read-only.
    with tempfile.TemporaryDirectory(dir=work, prefix="merger-") as tmp:
        tool = P(tmp) / "boot_merger"
        shutil.copy2(bundle / "tools/boot_merger", tool)
        require(digest(tool).hex() == PINS["tools/boot_merger"], "wrong boot_merger copy")
        run(tool, *args, cwd=work)


def loader(b, w, spl):
    i = b/"inputs"
    ini = (i/"MINIALL.ini").read_text()
    for old, new in (("bin/rk35/rk3588_ddr_lp4_2112MHz_lp5_2400MHz_v1.21.bin","ddr.bin"),
                     ("bin/rk35/rk3588_usbplug_v1.11.bin","usbplug.bin"),
                     ("bin/rk35/rk3588_spl_v1.14.bin","spl.bin"),
                     ("rk3588_spl_loader_v1.21.114.bin","MiniLoaderAll.bin")):
        ini = ini.replace(old,new)
    (w/"MINIALL.ini").write_text(ini)
    for name in ("ddr.bin","usbplug.bin","setting.ini"):
        shutil.copyfile(i/name, w/name)
    (w/"spl.bin").write_bytes(spl)
    boot_merger(b, w, "MINIALL.ini")
    tool = w/"rk_sign_tool"
    shutil.copy2(b/"tools/rk_sign_tool", tool)
    run(tool, "cc", "--chip", "3588", cwd=w)
    run(tool, "lk", "--key", "keys/dev.key", "--pubkey", "public.pem", cwd=w)
    require(re.findall(r"^sign_flag=(.*)$", (w/"setting.ini").read_text(), re.M) == [""],
            "unexpected loader settings")
    run(tool, "sl", "--loader", "MiniLoaderAll.bin", cwd=w)


PARTS = {"package-file":"package-file","parameter":"parameter.txt","bootloader":"MiniLoaderAll.bin",
         "uboot":"uboot.img","boot":"boot.img","recovery":"recovery.img","rootfs":"rootfs.img"}


def sign(a,w):
    b = a.bundle
    i = b/"inputs"
    settings(b,getattr(a,"manifest_sha256",None))
    n = public(a.cert,w)
    blobs = unpack_fit(i/"uboot.itb",FIRM,scratch=w)
    check_authority(b, gzip.decompress(blobs["optee"]), w/"public.pem")
    keys = w/"keys"
    keys.mkdir()
    run("openssl","rsa","-in",a.key,"-traditional","-out",keys/"dev.key")
    require(run("openssl","pkey","-in",keys/"dev.key","-pubout") == (w/"public.pem").read_bytes(),
            "private key and certificate differ")
    shutil.copyfile(a.cert,keys/"dev.crt")
    pack = w/"pack"
    pack.mkdir()
    mk = b/"tools/mkimage"
    ctl = w/"u.dtb"
    ctl.write_bytes(blobs["fdt"])
    spl = w/"spl.dtb"
    shutil.copyfile(i/"spl.dtb",spl)
    for d in (ctl,spl):
        require("signature" not in ls(d,"/"), "not a keyless control DTB")
        strip_control(d)
    for k in ("boot","recovery"):
        src = i/(k+".img")
        inputs = unpack_fit(src,LINUX,scratch=w,raw=True)
        if k == "boot":
            verity(inputs["ramdisk"],i/"rootfs.img")
        fit(mk,w/("make-"+k),LINUX,inputs,pack/(k+".img"),keys,ctl if k=="boot" else None)
    checkkey(ctl,n)
    blobs["fdt"] = ctl.read_bytes()
    fit(mk,w/"make-u",FIRM,blobs,w/"u.itb",keys,spl)
    checkkey(spl,n)
    run(b/"tools/fit_check_sign","-s","-k",spl,"-f",w/"u.itb")
    for prop in ("rsa,r-squared","rsa,c"):
        run("fdtput","-tx",spl,KEY,prop,"0")
    run("fdtput","-r",spl,KEY+"/hash@c")
    itb = (w/"u.itb").read_bytes()
    require(len(itb) <= SLOT,"oversize U-Boot FIT")
    (pack/"uboot.img").write_bytes(itb.ljust(SLOT,b"\0")*2)
    loader(b,w,(i/"spl-nodtb.bin").read_bytes()+spl.read_bytes())
    shutil.copyfile(w/"MiniLoaderAll.bin",pack/"MiniLoaderAll.bin")
    # These are immutable, read-only AFP inputs (never use symlinks for keys,
    # DTBs or an argument to a vendor command that mutates the input).
    for f in ("rootfs.img","parameter.txt"):
        (pack/f).symlink_to(i/f)
    (pack/"package-file").write_text("# NAME\tPATH\n"+"".join(f"{k}\t{v}\n" for k,v in PARTS.items()))
    run(b/"tools/afptool","-pack","./",w/"raw",cwd=pack)
    run(b/"tools/rkImageMaker","-RK3588",pack/"MiniLoaderAll.bin",w/"raw",w/"update.img",
        "-os_type:androidos",cwd=w)
    verify(a,w,w/"update.img",expected=pack)
    publish(a.out,w,["update.img"])


def publish(out,w,names):
    out.mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix=".publishing-",dir=out) as tmp:
            for name in names:
                shutil.move(w/name,P(tmp)/name)
            for name in names:
                (P(tmp)/name).rename(out/name)
    except BaseException:
        shutil.rmtree(out)
        raise


def check_outer(file):
    # Check names, order, paths, flash addresses and ranges BEFORE vendor unpack.
    with file.open("rb") as f:
        head = f.read(102)
        pos, size, base, afsize = struct.unpack_from("<4I",head,25)
        require(head[:4] == b"RKFW" and head[21:25] == b"8853" and pos == 102 and
                0 < size < 2<<20 and pos+size == base and
                base+afsize+32 == file.stat().st_size, "invalid outer container")
        f.seek(base)
        af = f.read(2048)
        require(af[:4] == b"RKAF" and struct.unpack_from("<I",af,136)[0] == 7,"invalid AFP")
        end = 2048
        layout = [(0,0xffffffff),(0x4000,0),(0,0xffffffff),(0x2000,0x4000),
                  (0x20000,0x8000),(0x40000,0x28000),(0x1c00000,0x78000)]
        for idx,(key,name) in enumerate(PARTS.items()):
            off = 140+idx*112
            a,b,cap,start,lba,pages,n = struct.unpack_from("<32s60s5I",af,off)
            require((a,b)==(key.encode().ljust(32,b"\0"),name.encode().ljust(60,b"\0")) and
                    (cap,lba)==layout[idx] and start==end and n>0 and pages==(n+2047)//2048
                    and (idx<3 or n<=cap*512), "unexpected AFP member/location: "+name)
            end = start+pages*2048
        require(end+4==afsize,"unexpected AFP trailing bytes")
        f.seek(0)
        md = hashlib.md5()
        left = base+afsize
        while left:
            d = f.read(min(1<<20,left))
            require(d,"short update image")
            md.update(d)
            left -= len(d)
        require(f.read()==md.hexdigest().encode(),"bad outer checksum")


def loader_parts(file, i, w, n):
    # Use the container entry table, not magic searching: the flash verifier must
    # come from precisely FlashBoot selected by the persistent loader table.
    data = file.read_bytes()
    require(data[:14]==bytes.fromhex("4c44522066000b01000000000001") and
            data[21:25]==b"8853" and data[43:46]==b"S\x01\x01" and not any(data[46:102]),
            "wrong loader profile")
    members = {}
    nextpos = 102 + 57*6
    for off, names in [(25,["UsbHead","ddr"]), (31,["usbplug"]), (37,["FlashHead","FlashData","FlashBoot"])]:
        count,tab,width = struct.unpack_from("<BIB",data,off)
        require(count==len(names) and width==57 and tab=={25:102,31:216,37:273}[off],"bad loader table")
        for idx,name in enumerate(names):
            row = data[tab+57*idx:tab+57*(idx+1)]
            start,size = struct.unpack_from("<II",row,45)
            require(row[:5]==bytes([57,{25:1,31:2,37:4}[off],0,0,0]) and
                    row[53:57]==int(off==25).to_bytes(4,"little") and
                    row[5:45]==name.encode("utf-16le").ljust(40,b"\0") and
                    start==nextpos and size>0 and start+size<=len(data),"bad loader entry: "+name)
            members[name]=data[start:start+size]
            nextpos += size
    require(nextpos+4==len(data),"unexpected loader suffix")
    table=[]
    for byte in range(256):
        value=byte<<24
        for _ in range(8):
            value=((value<<1)^(0x04c10db7 if value&(1<<31) else 0))&0xffffffff
        table.append(value)
    crc=0
    for byte in memoryview(data)[:-4]:
        crc=((crc<<8)&0xffffffff)^table[(crc>>24)^byte]
    require(data[-4:]==crc.to_bytes(4,"little"),"bad loader CRC")
    dec=w/"decoded-loader"
    dec.mkdir()
    boot_merger(i.parent, w, "unpack", "-i", file, "-o", str(dec)+"/")
    require({p.name for p in dec.iterdir()}=={k+".bin" for k in members},"wrong decoded members")
    for name in members:
        decoded=(dec/(name+".bin")).read_bytes()
        require(len(decoded)==len(members[name]),"wrong decoded length")
        members[name]=decoded
    for name,src in [("ddr","ddr.bin"),("FlashData","ddr.bin"),("usbplug","usbplug.bin")]:
        blob = (i/src).read_bytes()
        require(members[name]==blob.ljust((len(blob)+2047)//2048*2048,b"\0"),"bad "+name)
    for name,first,second in [("FlashHead","FlashData","FlashBoot"),("UsbHead","ddr","usbplug")]:
        head = members[name]
        prefix=bytearray(1536)
        struct.pack_into("<4sIII",prefix,0,b"RKSS",0,0x20180,0x11)
        block=4
        for offset,kind,part in ((120,1,first),(208,2,second)):
            count=len(members[part])//512
            require(count*512==len(members[part]) and count<65536,"bad RKSS member extent")
            struct.pack_into("<HHIII",prefix,offset,block,count,0xffffffff,0,kind)
            prefix[offset+24:offset+56]=sha(members[part])
            block+=count
        prefix[512:1072]=(n.to_bytes(512,"little")+(65537).to_bytes(16,"little")+
                          ((1<<2180)//n).to_bytes(32,"little"))
        require(len(head)==2048 and head[:1536]==prefix and not any(head[1792:]),
                "bad loader owner key or member hashes: "+name)
        (w/"signature.bin").write_bytes(head[1536:1792][::-1])
        run("openssl","dgst","-sha256","-verify",w/"public.pem","-signature",w/"signature.bin",
            "-sigopt","rsa_padding_mode:pss","-sigopt","rsa_pss_saltlen:32",data=head[:1536])
    nodtb=(i/"spl-nodtb.bin").read_bytes()
    boot=members["FlashBoot"]
    dt=boot[len(nodtb):]
    require(boot.startswith(nodtb) and dt.startswith(b"\xd0\x0d\xfe\xed"),"wrong SPL binary")
    size=struct.unpack_from(">I",dt,4)[0]
    require(40<=size<=len(dt) and not any(dt[size:]),"invalid SPL verifier extent")
    return dt[:size]


def equivalent_control(actual, neutral, w):
    copy=w/"stripped"
    shutil.copyfile(actual,copy)
    strip_control(copy)
    require(run("dtc","-q","-I","dtb","-O","dts",copy)==
            run("dtc","-q","-I","dtb","-O","dts",neutral),"control DTB differs outside owner key")


def coverage(f, profile):
    sig=CONF+"/signature"
    refs=REF if profile is LINUX else FREF
    nodes={"/","/configurations",CONF}
    for n in profile:
        nodes.update(("/images/"+n,"/images/"+n+"/hash"))
    require(ls(f,CONF)==["signature"] and get(f,CONF,"rollback-index","u")=="0" and
            get(f,"/","version","u")=="0" and get(f,sig,"algo")=="sha256,rsa2048" and
            get(f,sig,"padding")=="pss" and get(f,sig,"key-name-hint")=="dev" and
            set(get(f,sig,"sign-images").split())==set(refs) and
            set(get(f,sig,"hashed-nodes").split())==nodes, "incomplete or wrong signing policy")


def host_spl(spl,n,host):
    # Only the software R² value was cleared during vendor hardware minimization.
    require(get(spl,KEY,"rsa,r-squared","x")=="0","unexpected SPL RSA layout")
    shutil.copyfile(spl,host)
    rr=pow(2,4096,n).to_bytes(256,"big")
    run("fdtput","-tx",host,KEY,"rsa,r-squared",*(f"{v:x}" for v in struct.unpack(">64I",rr)))


def verify(a,w,image,expected=None):
    b=a.bundle
    i=b/"inputs"
    settings(b,getattr(a,"manifest_sha256",None))
    n=public(a.cert,w)
    check_outer(image)
    d=w/"readback"
    d.mkdir()
    run(b/"tools/rkImageMaker","-unpack",image,d,cwd=w)
    spl=w/"shipped-spl.dtb"
    spl.write_bytes(loader_parts(d/"boot.bin",i,w,n))
    checkkey(spl,n)
    run(b/"tools/afptool","-unpack",d/"firmware.img",d,cwd=w)
    require({f.name for f in d.iterdir()}==set(PARTS.values())|{"boot.bin","firmware.img"},
            "unexpected unpacked contents")
    lines=(d/"package-file").read_text().splitlines()
    require([l.split() for l in lines if l.strip() and not l.startswith("#")] ==
            [list(x) for x in PARTS.items()],"bad package manifest")
    require((d/"boot.bin").read_bytes()==(d/"MiniLoaderAll.bin").read_bytes(),"outer loader differs")
    for file in ("rootfs.img","parameter.txt"):
        require(digest(i/file)==digest(d/file),"wrong packaged "+file)
    if expected:
        for file in ("MiniLoaderAll.bin","boot.img","recovery.img","uboot.img"):
            require(digest(expected/file)==digest(d/file),"packing changed "+file)
    equivalent_control(spl,i/"spl.dtb",w)
    # Vendor SPL uses HW modular arithmetic, so its unused software R^2 is 0.
    # Restore ONLY this deterministic public value for the software host verifier.
    host=w/"host-spl.dtb"
    host_spl(spl,n,host)
    ub=(d/"uboot.img").read_bytes()
    require(len(ub)==2*SLOT and ub[:SLOT]==ub[SLOT:],"inconsistent U-Boot replicas")
    single=w/"shipped.itb"
    single.write_bytes(ub[:SLOT])
    coverage(single,FIRM)
    blobs=unpack_fit(single,FIRM,scratch=w)
    check_authority(b, gzip.decompress(blobs["optee"]), w/"public.pem")
    for name,(_,_,_,comp) in FIRM.items():
        if comp=="gzip":
            require(rawprop(single,f"/images/{name}/digest","value")==sha(gzip.decompress(blobs[name])),
                    "incorrect uncompressed digest: "+name)
    run(b/"tools/fit_check_sign","-s","-f",single,"-k",host)
    ref=unpack_fit(i/"uboot.itb",FIRM,scratch=w)
    key=w/"shipped-uboot.dtb"
    key.write_bytes(blobs.pop("fdt"))
    (w/"neutral.dtb").write_bytes(ref.pop("fdt"))
    require(blobs==ref,"different U-Boot/ATF/TEE code")
    checkkey(key,n)
    equivalent_control(key,w/"neutral.dtb",w)
    for name in ("boot.img","recovery.img"):
        packed=d/name
        coverage(packed,LINUX)
        run(b/"tools/fit_check_sign","-R","-f",packed,"-k",key)
        payloads=unpack_fit(packed,LINUX,scratch=w)
        require(payloads==unpack_fit(i/name,LINUX,scratch=w,raw=True),"different "+name+" payloads")
        if name=="boot.img":
            verity(payloads["ramdisk"],d/"rootfs.img")
    print("PASS: RKFW/RKAF, both signed RKSS headers, SPL, both U-Boot slots,"
          " both four-member FITs, signed init and packaged verity rootfs")


def scratch_root(requested=None):
    text=requested if requested is not None else os.environ.get("TMPDIR")
    require(text and re.fullmatch(r"/[A-Za-z0-9_./-]+",str(text)),
            "scratch requires an explicit plain absolute directory (--scratch or TMPDIR)")
    root=P(text)
    require(root.resolve(strict=True)==root and ".." not in root.parts,"scratch alias/symlink")
    uid=os.geteuid()
    for part in (*reversed(root.parents),root):
        st=part.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid in (0,uid)
                and (not st.st_mode&0o022 or st.st_mode&stat.S_ISVTX),"unsafe scratch ancestor")
    st=root.lstat()
    require(st.st_uid==uid and stat.S_IMODE(st.st_mode)==0o700
            and os.access(root,os.R_OK|os.W_OK|os.X_OK),"scratch must be owned and accessible mode 0700")
    return root


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="cmd",required=True)
    modes={"neutralize":["uboot","spl","out","mkimage"],
           "sign":["bundle","key","cert","out"],"verify":["bundle","cert","image"]}
    for mode,names in modes.items():
        p=sub.add_parser(mode)
        p.add_argument("--scratch",help="existing private mode-0700 directory; otherwise requires TMPDIR")
        for name in names:
            p.add_argument("--"+name,required=True,type=lambda s:P(s).absolute())
        if mode!="neutralize":
            p.add_argument("--authority-policy-v1", action="store_true",
                           help="launcher compatibility check, DICE authority policy is always enforced")
            p.add_argument("--manifest-sha256",help="independently authenticated SHA-256 of bundle SHA256SUMS")
    a=parser.parse_args()
    os.umask(0o077)
    for name in ("key","cert","image","uboot","spl","mkimage"):
        if hasattr(a,name):
            require(getattr(a,name).is_file(),"requires regular input file: "+name)
    if hasattr(a,"out"):
        require(not os.path.lexists(a.out) and a.out.parent.is_dir(),"output must be a new directory")
    # Vendor tools may use relative paths, current directory or HOME for scratch.
    with tempfile.TemporaryDirectory(prefix="owner-",dir=scratch_root(a.scratch)) as temp:
        w=P(temp).resolve()
        require(re.fullmatch(r"[/A-Za-z0-9_.-]+",str(w)),
                "vendor tools require a plain scratch path (no spaces/metacharacters)")
        os.chdir(w)
        os.environ.clear()
        os.environ.update(HOME=str(w),TMPDIR=str(w),LC_ALL="C",PATH="/usr/sbin:/usr/bin:/sbin:/bin")
        if a.cmd=="neutralize":
            neutral(a,w)
        elif a.cmd=="sign":
            sign(a,w)
        else:
            verify(a,w,a.image)


if __name__=="__main__":
    try:
        main()
    except (OSError,ValueError,struct.error) as err:
        sys.exit("ERROR: "+str(err))
