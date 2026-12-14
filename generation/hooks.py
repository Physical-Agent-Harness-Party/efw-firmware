"""Derive two leaf builders from the exact prepared scripts, stopping before signing."""
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent


def bound_jobs(sdk, jobs):
    # These three independent schedulers do not all respect MAKEFLAGS or CPU
    # affinity. Change only job-count expressions in temporary scripts or the release copy.
    changes = [
        ("u-boot/make.sh", "8644d8676479cc8ce6e7226f2496d8e07289073ead18632e7887ca32c58046c1",
         'JOB=`sed -n "N;/processor/p" /proc/cpuinfo|wc -l`', f"JOB={jobs}"),
        ("device/rockchip/common/scripts/kernel-helper", "e5a7c4b2a727a52b71974dc62542e405cd4d75b473a7e5cd28f2ff61d94f5ad5",
         "-j$(( $(nproc) + 1 ))", f"-j{jobs}"),
        ("buildroot/package/Makefile.in", "d58d85724d367085bb456edc5fc228c269fd292ae82d93fc03e13d29458ced0f",
         "ifeq ($(BR2_JLEVEL),0)\nPARALLEL_JOBS := $(shell echo \\\n"
         "\t$$((1 + `getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1`)))\n"
         "else\nPARALLEL_JOBS := $(BR2_JLEVEL)\nendif", f"PARALLEL_JOBS := {jobs}"),
    ]
    for rel, h, old, new in changes:
        path = sdk/rel
        data = path.read_bytes()
        if sha256(data).hexdigest() != h or data.count(old.encode()) != 1:
            raise ValueError(f"job limit preimage mismatch: {rel}")
        path.write_bytes(data.replace(old.encode(), new.encode()))


def put(path, data):
    with path.open("xb") as f:
        f.write(data)
    path.chmod(0o755)


def install(sdk):
    scripts = sdk / "device/rockchip/common/scripts"
    # Never change a standard vendor script, or expose an alternate branch in
    # any existing command. Extract only explicitly pinned function bodies.
    def pinned(name, expected):
        data = (scripts / name).read_bytes()
        if sha256(data).hexdigest() != expected:
            raise ValueError(f"unexpected prepared script: {name}")
        return data.decode()

    security = pinned("mk-security.sh", "23c659f029ae5c86ace4636958e7cff874c719d85798f42687aed44b0fff6dd1")
    recovery = pinned("mk-recovery.sh", "165feacd1d59794a3d2d55afb686369c5841f00153d3649b3535cc692ba3f6e9")
    helper = '\nsource "$RK_BUILD_HELPER"\n'
    read_info = security.split("\nrk_security_read_verity_info()", 1)[1].split("\n}", 1)[0]
    boot = security.split("\nbuild_security_ramboot()", 1)[1].split('\n\tif [ "$RK_SECURITY_REMOTE_SIGN" ];', 1)[0]
    rec = recovery.split("\nbuild_hook()", 1)[1].split('\n\tif [ "$RK_SECURITY" ];', 1)[0]
    put(scripts / "efw-ramboot.sh", ('#!/bin/bash -e\nBUILDROOT=$RK_SDK_DIR/buildroot\n'
        + 'rk_security_read_verity_info()' + read_info + '\n}\n'
        + 'build_security_ramboot()' + boot + '\n}\n' + helper + 'build_security_ramboot\n').encode())
    put(scripts / "efw-recovery.sh", ('#!/bin/bash -e\nbuild_recovery()' + rec
        + '\n}\n' + helper + 'build_recovery\n').encode())
    put(scripts.parent / "build-hooks/98-efw-neutral.sh", (HERE / "neutral-hook.sh").read_bytes())
