"""One-board development probe. No firmware updates or persistent board storage."""
import base64
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SERIAL = "49bb4dccb88f6d4d"
ARCHIVE = "optee-client-4.0.0.tar.gz"
IMAGE = "efw-dice-probe:1"
TA = "optee_armtz/6a1d5bc2-2450-42bc-a977-9302519e8971.ta"
FILES = ("probe", "supplicant", TA)


def check(value, message):
    if not value:
        raise ValueError(message)


OS_REV = "c2b0684fcd89929976a8726e6e3af922b48dd2c7"
OS_ARCHIVE = "optee-os-4.9.0.tar.gz"


def fetch(cache, name, url, expected):
    if not (cache / name).exists():
        with tempfile.TemporaryDirectory(dir=cache) as work:
            download = Path(work) / name
            subprocess.run(["curl", "-fsSL", "--proto", "=https", "-o", download, url], check=True)
            check(sha256(download.read_bytes()).hexdigest() == expected, "Archive hash mismatch")
            download.rename(cache / name)


def build(base=None, pin=None):
    src = ROOT / "dice"
    cache = ROOT / "cache"
    check(cache.is_dir() and not cache.is_symlink(), "Run ./efw setup first")
    check((ROOT / "sdk/development/build.sh").is_file(), "Missing development SDK")
    fetch(cache, ARCHIVE, "https://codeload.github.com/OP-TEE/optee_client/tar.gz/refs/tags/4.0.0",
          "bcdac9c3a9f2e93c64d114667cc6d1feddf9f978992cdc2d59745885f9bd8fbe")
    fetch(cache, OS_ARCHIVE, "https://codeload.github.com/OP-TEE/optee_os/tar.gz/" + OS_REV,
          "745d166b6ac45e862c4a179c613d73a0b7c81270cb175dcbdfee6ae711515a56")
    cmd = ["docker", "build", "-t", IMAGE]
    for var in ("http_proxy", "https_proxy", "no_proxy", "all_proxy"):
        cmd.extend(["--build-arg", var])
    subprocess.run(cmd + ["-"], input=(src / "Dockerfile").read_bytes(), check=True)
    output = ROOT / "output"
    check(output.is_dir() and not output.is_symlink(), "Invalid output directory")
    if base is not None:
        dest = Path(tempfile.mkdtemp(prefix="dice-firmware-", dir=output))
        boot = dest / "boot"
        print(f"Building lab U-Boot in {boot}", flush=True)
        subprocess.run([ROOT / "containers/run", "generation/fw-build", "--profile", "06",
                        "--prepared", "/work/sdk/development", "--workspace",
                        "/work/output/" + str(boot.relative_to(output)), "--jobs", "8",
                        "--development", "--dice-uboot"], check=True)
    with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as work:
        runtime = ["docker", "run", "--rm", "--network", "none",
                   "--user", f"{os.getuid()}:{os.getgid()}",
                   "-v", f"{src}:/probe:ro", "-v", f"{work}:/work/tmp",
                   "-e", "TMPDIR=/work/tmp"]
        subprocess.run(runtime + ["-v", f"{ROOT}/sdk:/work/sdk:ro",
                                  "-v", f"{cache}:/work/cache:ro",
                                  IMAGE, "/probe/build.sh", "/work/tmp/out",
                                  "readonly" if base is not None else "huk-only"], check=True)
        if base is not None:
            subprocess.run(runtime + ["-v", f"{base}:/base:ro", "-v", f"{boot}:/boot-lab:ro",
                                      "-v", f"{ROOT}/signing/owner.py:/signing/owner.py:ro",
                                      IMAGE, "python3", "-I", "/probe/firmware.py", pin], check=True)
        if base is None:
            dest = Path(tempfile.mkdtemp(prefix="dice-probe-", dir=output))
        for name in (*FILES, "tee-raw.bin", "conf.mk", "segments.txt", "otp-policy", "otp-policy.asm"):
            path = dest / name
            path.parent.mkdir(exist_ok=True)
            shutil.copy(Path(work) / "out" / name, path)
        if base is not None:
            shutil.copyfile(Path(work) / "out/uboot.itb", base / "inputs/uboot.itb")
            return dest
        print("Lab BL32 only. First use may permanently provision a blank HUK. Do not flash.")
        pointer = dest / "latest"
        pointer.write_text(dest.name)
        pointer.replace(output / ".dice-latest")
        print(dest)


def integer(raw):
    value = raw.lstrip(b"\0") or b"\0"
    if value[0] & 128:
        value = b"\0" + value
    return bytes([2, len(value)]) + value


def verify(context, nonce, reply):
    check(context in ("A", "B") and len(nonce) == 32, "Invalid challenge")
    check(len(reply) == 129 and reply[0] == 4, "Invalid probe response")
    public = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200") + reply[:65]
    pair = integer(reply[65:97]) + integer(reply[97:])
    with tempfile.TemporaryDirectory() as work:
        key, sig = Path(work) / "pub", Path(work) / "sig"
        key.write_bytes(public)
        sig.write_bytes(bytes([48, len(pair)]) + pair)
        result = subprocess.run(["openssl", "dgst", "-sha256", "-keyform", "DER",
                                 "-verify", key, "-signature", sig],
                                input=b"efw/lab/probe/v1/" + context.encode() + b"\0" + nonce,
                                capture_output=True)
        check(result.returncode == 0, "Challenge signature failed")
    return sha256(public).hexdigest()


def board(script):
    # Windows OpenSSH invokes cmd.exe. Keep Linux script syntax out of its parser.
    encoded = base64.b64encode(script.encode()).decode()
    command = f'adb -s {SERIAL} shell -T "echo {encoded} | base64 -d | sh -e"'
    return subprocess.check_output(["ssh", "-T", "workstation", command],
                                   input=b"", timeout=90).decode().strip()


def require_validated_port():
    # The shipping Rockchip image has a different TA root and memory map.
    raise ValueError("Hardware probe blocked: upstream BL32 port not validated for this board")


def run_test():
    output = ROOT / "output"
    name = (output / ".dice-latest").read_text()
    check(re.fullmatch("dice-probe-[a-z0-9_]+", name), "Invalid probe directory")
    folder = output / name
    info = board("""cat /proc/device-tree/model
echo
uname -r
cat /sys/block/dm-0/dm/name
cat /proc/sys/kernel/random/boot_id
grep '^tmpfs /tmp tmpfs ' /proc/mounts
dmesg | grep 'optee: revision'
test -c /dev/tee0 && test -c /dev/teepriv0
if pidof tee-supplicant || pidof supplicant; then exit 1; fi
echo ready""").replace("\0", "").splitlines()
    check(len(info) == 7 and info[:3] == ["ATK-DLRK3588 Board", "6.1.141", "vroot"]
          and info[-1] == "ready" and "3.13 (1e844e4c)" in info[-2], "Unexpected target or runtime")
    boot = info[3]
    check(re.fullmatch("[0-9a-f-]{36}", boot), "Invalid boot ID")
    require_validated_port()
    print(f"Board {SERIAL}, Linux {info[1]}, boot {boot}", flush=True)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for member in FILES:
            path = folder / member
            check(path.resolve() == path and path.is_file(), "Invalid probe input")
            tar.add(path, arcname=member)
    data = buf.getvalue()
    directory = "/tmp/efw-probe-" + secrets.token_hex(10)
    challenges = [(c, secrets.token_bytes(32)) for c in "ABAB"]
    calls = "\n".join(f"timeout 10 ./probe {c} {nonce.hex()}" for c, nonce in challenges)
    check(board(f"umask 077; mkdir {directory} && echo created") == "created", "Staging failed")
    adb = f'adb -s {SERIAL} shell -T "base64 -d >{directory}/probe.tgz"'
    try:
        subprocess.run(["ssh", "-T", "workstation", adb], input=base64.encodebytes(data),
                       check=True, timeout=120)
        result = board(f"""cd {directory}
echo '{sha256(data).hexdigest()}  probe.tgz' | sha256sum -c - >/dev/null
tar xzf probe.tgz
ulimit -c 0
./supplicant >/dev/null 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true' EXIT
sleep 1
kill -0 "$pid"
{calls}
cat /proc/sys/kernel/random/boot_id""").splitlines()
    finally:
        board(f"rm -rf {directory}")
    check(len(result) == 5 and result[-1] == boot, "Incomplete run or boot changed")
    keys = verify_run(challenges, result[:4])
    # Results are public verification metadata only.
    report = dict(serial=SERIAL, kernel=info[1], tee=info[-2], boot=boot,
                  ta_sha256=sha256((folder / TA).read_bytes()).hexdigest(), spki_sha256=keys)
    print(json.dumps(report, indent=2))
    baseline = folder / "first.json"
    if baseline.exists():
        check(json.loads(baseline.read_text())["spki_sha256"] == keys, "Identity changed since first run")
    else:
        with baseline.open("x") as stream:
            json.dump(report, stream)
    (folder / (boot + ".json")).write_text(json.dumps(report) + "\n")


def verify_run(challenges, result):
    check(len(result) == len(challenges) == 4, "Incomplete probe")
    keys = {}
    for (c, nonce), raw in zip(challenges, result):
        reply = bytes.fromhex(raw)
        fingerprint = verify(c, nonce, reply)
        check(keys.setdefault(c, fingerprint) == fingerprint, "Unstable key")
        try:
            verify(c, bytes([nonce[0] ^ 1]) + nonce[1:], reply)
        except ValueError:
            pass
        else:
            raise ValueError("Modified challenge accepted")
    check(keys["A"] != keys["B"], "Contexts share a key")
    return keys
