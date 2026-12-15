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
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
SERIAL = "49bb4dccb88f6d4d"
ARCHIVE = "optee-client-4.0.0.tar.gz"
IMAGE = "efw-dice-probe:1"
TA = "optee_armtz/6a1d5bc2-2450-42bc-a977-9302519e8971.ta"
FILES = ("probe", "supplicant", TA)


def check(value, message):
    if not value:
        raise ValueError(message)


OS_REV = "f54190f22611dd5ad5d22546fd4209aa100f56bd"
OS_ARCHIVE = "optee-os-4.11.0.tar.gz"


def fetch(cache, name, url, expected):
    if not (cache / name).exists():
        with tempfile.TemporaryDirectory(dir=cache) as work:
            download = Path(work) / name
            subprocess.run(["curl", "-fsSL", "--proto", "=https", "-o", download, url], check=True)
            check(sha256(download.read_bytes()).hexdigest() == expected, "Archive hash mismatch")
            download.rename(cache / name)


def build(base=None, pin=None, authority=None, *, early=None, factory=None):
    if factory is not None:
        check(base is not None and authority and early is None and
              re.fullmatch("[0-9a-f]{64}", factory), "Invalid factory build")
    policy = "factory" if factory else "readonly" if base is not None else "huk-only"
    src = ROOT / "dice"
    cache = ROOT / "cache"
    check(cache.is_dir() and not cache.is_symlink(), "Run ./efw setup first")
    check((ROOT / "sdk/development/build.sh").is_file(), "Missing development SDK")
    fetch(cache, ARCHIVE, "https://codeload.github.com/OP-TEE/optee_client/tar.gz/refs/tags/4.0.0",
          "bcdac9c3a9f2e93c64d114667cc6d1feddf9f978992cdc2d59745885f9bd8fbe")
    fetch(cache, OS_ARCHIVE, "https://codeload.github.com/OP-TEE/optee_os/tar.gz/" + OS_REV,
          "654e430edd7d231fb673a4f2984449af45bc54b16c4652d49137c735b34eaa56")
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
        refs = [] if base is None else ["-v", f"{base}:/base:ro",
                                       "-v", f"{ROOT}/signing/owner.py:/signing/owner.py:ro"]
        if early is not None:
            check(base is not None and authority, "Identity runtime requires an owner authority")
            refs.extend(["-v", f"{early}:/early:ro"])
        subprocess.run(runtime + refs + ["-v", f"{ROOT}/sdk:/work/sdk:ro",
                                  "-v", f"{cache}:/work/cache:ro",
                                  IMAGE, "/probe/build.sh", "/work/tmp/out",
                                  policy, pin or "", authority or "",
                                  "early" if early else "", factory or ""], check=True)
        if base is not None:
            subprocess.run(runtime + ["-v", f"{base}:/base:ro", "-v", f"{boot}:/boot-lab:ro",
                                      "-v", f"{ROOT}/signing/owner.py:/signing/owner.py:ro",
                                      IMAGE, "python3", "-I", "/probe/firmware.py", pin, policy], check=True)
        if base is None:
            dest = Path(tempfile.mkdtemp(prefix="dice-probe-", dir=output))
        for name in (*FILES, "tee-raw.bin", "conf.mk", "segments.txt", "otp-policy", "otp-policy.asm", "platform.asm"):
            path = dest / name
            path.parent.mkdir(exist_ok=True)
            shutil.copy(Path(work) / "out" / name, path)
        if base is not None:
            if early:
                elf = (early / "2cd310e8-1841-4915-b98c-a87e4794a2dd.stripped.elf").read_bytes()
                check(elf.startswith(b"\x7fELF") and (dest / "tee-raw.bin").read_bytes().count(elf) == 1,
                      "Embedded identity TA mismatch")
            expected = Path(work) / "out/expected.bin"
            if authority:
                frame = Path(work) / "out/dice-authority.bin"
                check(frame.read_bytes() == b"EFW-DICE-SPKI-v1" + expected.read_bytes() +
                      bytes.fromhex(authority) + b"EFW-DICE-END--v1", "Wrong DICE authority")
                shutil.copyfile(frame, base / "inputs/dice-authority.bin")
            shutil.copyfile(expected, dest / "expected.bin")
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


# Reviewed together from the signed read-only OTP boot test in dice/README.md.
# Rebuilding changes the TA signing root. Never select a new build by recency.
UBOOT_SHA = "5c27e0ac5e2e771170338843343be1659a1be87c36a3aec733e70447d66f0da3"
VROOT_SHA = "0ee99ee7d3aad0729dabbdb3e8d7fcbadf14f91a66eab3280557668edc0be8d5"
PINS = {
    "probe": "94905da99d462ef459b9f7a767d09f3bf54d41bc79776b80f332311057e54494",
    "tee-raw.bin": "550c77e18a6fb5b2623a2b9737a27d13144ce3b0b0488877eb4db92ef3ae9794",
    "supplicant": "8a357d157e69444cfc20c122cc0bf4c8de0a4e5e0ba6f48d0f76fdac9dbd4493",
    TA: "2dc52510c56aad54e5b905e6f86a209313f4a95cd3145c7e51091e55edc6f337",
}


def diagnostic_client(status=False):
    # Recompile the normal-world client without regenerating the TA signing key.
    with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as work:
        subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none",
                        "--user", f"{os.getuid()}:{os.getgid()}",
                        "-v", f"{ROOT}/sdk:/work/sdk:ro", "-v", f"{ROOT}/cache:/work/cache:ro",
                        "-v", f"{ROOT}/dice:/probe:ro", "-v", f"{work}:/work/tmp",
                        "-e", "TMPDIR=/work/tmp", IMAGE, "/bin/bash", "/probe/build-client.sh",
                        "/work/tmp", "status-only" if status else "client-only"], check=True)
        return (Path(work) / ("status" if status else "probe")).read_bytes()


def probe_archive(pins=PINS):
    output = ROOT / "output"
    check(output.resolve() == output, "Invalid output directory")
    candidates = []
    for folder in output.glob("dice-firmware-*"):
        path = folder / "tee-raw.bin"
        if (path.resolve() == path and path.is_file() and
                sha256(path.read_bytes()).hexdigest() == pins["tee-raw.bin"]):
            candidates.append(folder)
    check(len(candidates) == 1, "Need exactly one verified read-only lab build")
    folder, = candidates
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for member in FILES:
            if member == "probe":
                data = diagnostic_client()
            else:
                path = folder / member
                check(path.resolve() == path and path.is_file(), "Invalid probe input")
                data = path.read_bytes()
            check(sha256(data).hexdigest() == pins[member], "Unexpected probe artifact " + member)
            entry = tarfile.TarInfo(member)
            entry.size = len(data)
            entry.mode = 0o600 if member == TA else 0o700
            tar.addfile(entry, io.BytesIO(data))
    return folder, buf.getvalue()


STATUS_UBOOT = "c9dea2a82afd3abb70e70ac01de2034d57e37e3fb75196be15d9b8b2677c9dfd"
STATUS_RECORD = "f2eb2a91d3aa1291cbb93932d57da8ef36924a7fe3465d5e69679801354ef821"


MEASUREMENT_PINS = {
    **PINS,
    "tee-raw.bin": "de48d6bcc6bf958cfbc1b1f2d8b2706d9fc3233c0c64b6c5d82b9a8385df6324",
    TA: "0464e5a6040ad4f01198e14fa88b70b1577a875f6a3bcc38a57cc99055815686",
}


def checked_boot(version, uboot, vroot=VROOT_SHA):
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
          and info[-1] == "ready" and info[-2].endswith("optee: revision " + version)
          and "noexec" not in info[4], "Unexpected target or upstream BL32 port")
    boot = info[3]
    check(re.fullmatch("[0-9a-f-]{36}", boot), "Invalid boot ID")
    hashes = board("""head -c 4194304 /dev/block/by-name/uboot | sha256sum
sha256sum /dev/dm-0
cat /proc/sys/kernel/random/boot_id""").splitlines()
    check(hashes == [uboot + "  -", vroot + "  /dev/dm-0", boot],
          "Unexpected boot partition, mapped root or boot ID")
    return boot, info


class RuntimePins(NamedTuple):
    uboot: str
    vroot: str
    record: str
    partitions: tuple
    ca: str = ""


# Pin each signed build explicitly. Never infer trust from board output.
PREVIOUS = RuntimePins(
    "169d3b1b138b884581cae6adf01b7067b72711d58d62fe040d35395b31d7626f",
    "25c488a2031526c04a7dd056826bf2e6f78c8156b280f6793e356d840872639f",
    "58dee83b57aa109cf79c15eaeea473e2231ad14a86a57caaed55f6c4f5ea1749",
    (
        ("boot", 49176576, "922e146ac46f5b482afe618cbda22f155f3f2ff3a32e005dfa68a558467b93c3"),
        ("recovery", 55597056, "773395909c328a073d819acb6e2677f3e4b8f8c8604115c51aee9d618d9fdd3e"),
        ("rootfs", 663732224, "e5cb0fc7ba545b0a2841de7256028a4987039b4fbed4fb3ad50ac7d1edf82069"),
    ),
)

CURRENT = RuntimePins(
    "27a2dced822b7fb61c30a4f64dda33e7445a858e9e65604232dc8b9b6d6ce388",
    "c943b1c290a980b6a0624b8a7b6878dad6c12db8094afe9143aea1571d06d1f4",
    "7d58325613a39073a42e9a894c6f80559a67e79d0b3cdc631e822c0342c338af",
    (
        ("boot", 49176576, "dad15df6ec1f9358f83f5c8b9d9fb8dbc019c994ddd8d3fb2a3980b4d74ac928"),
        ("recovery", 55597056, "2034acb9a0875837a5626e6e1397e9dcaa698b8b89529c5ea9b338d0020c61aa"),
        ("rootfs", 663732224, "2d53f899220ea8475ea7dd3b8be97e85f497bfd0506470b5843325bc13fc4711"),
    ),
    "375219a4b7d059cd52a7c145688a3200ec98d66287c57e24934f157d764fce3e",
)


def runtime_boot(pins):
    boot, _ = checked_boot("4.11", pins.uboot, pins.vroot)
    for name, size, pin in pins.partitions:
        result = board(f"head -c {size} /dev/block/by-name/{name} | sha256sum")
        check(result == pin + "  -", "Unexpected partition: " + name)
    check(board("cat /proc/sys/kernel/random/boot_id") == boot, "Boot changed during readback")
    print(f"Board {SERIAL}, boot {boot}, OP-TEE 4.11, all four partitions and vroot matched")
    return boot


def verify_runtime(lines, boot, pins):
    check(len(lines) >= 3 and lines[-1] == boot, "Incomplete runtime check or boot changed")
    check(lines[0] == lines[1] and re.fullmatch("[0-9a-f]{560}", lines[0]) and
          sha256(bytes.fromhex(lines[0])).hexdigest() == pins.record,
          "Unexpected OP-TEE measurements or owner")
    denial = ("PASS identity TA denied enrollment and all three operations for both roles"
              if pins.ca else "PASS identity TA denied both operations for both roles")
    check(lines[2] == denial, "Missing trusted application denial")
    expected = ["default", "version: 3.5.10", "status: active",
                "pkcs11", "version: 1.3.0", "status: active", "pkcs11 @ pkcs11"]
    for role in ("tls", "challenge"):
        expected.extend(["DICE identity unavailable or malformed", "cert=1",
                         "Could not find private key from pkcs11:token=EFW-DICE;object=" +
                         role + ";type=private", "sign=1"])
    if pins.ca:
        expected.extend([pins.ca + "  -", "DICE enrollment request unavailable", "csr=1"])
        for role in ("tls", "challenge"):
            expected.extend(["DICE identity unavailable or malformed", role + "-evidence=1"])
    check(lines[3:-1] == expected, "Unexpected OpenSSL provider, certificate or key response")


def runtime_test(previous=False):
    pins = PREVIOUS if previous else CURRENT
    boot = runtime_boot(pins)
    script = """cd /efw/bin
timeout 10 ./efw-dice-status
timeout 10 ./efw-dice-status
timeout 10 ./efw-dice-denial
timeout 10 ./openssl list -providers | awk '/^  [a-z]|version:|status:/ {$1=$1; print}'
timeout 10 ./openssl list -store-loaders | awk '/pkcs11/ {$1=$1; print}'
for role in tls challenge; do
    timeout 10 ./efw-dice-certs "$role" leaf 2>&1 || echo "cert=$?"
    echo test | timeout 10 ./openssl dgst -sha256 -sign "pkcs11:token=EFW-DICE;object=$role;type=private" 2>&1 || echo "sign=$?"
done
"""
    if pins.ca:
        script += """timeout 10 ./efw-dice-certs device root | sha256sum
timeout 10 ./efw-dice-certs device csr 2>&1 || echo "csr=$?"
for role in tls challenge; do
    timeout 10 ./efw-dice-certs "$role" evidence 2>&1 || echo "$role-evidence=$?"
done
"""
    lines = board(script + "cat /proc/sys/kernel/random/boot_id").splitlines()
    verify_runtime(lines, boot, pins)
    print(f"Locked measurements and owner matched twice, SHA256 {pins.record}")
    if pins.ca:
        print(f"Identity TA read the locked record, enrollment CA SHA256 {pins.ca}")
        print("PASS seven TA denials, CSR and both evidence requests unavailable")
    print("PASS OpenSSL 3.5.10, PKCS#11 provider 1.3.0, TA denial and both unavailable roles")


def verify_status(lines, boot):
    check(len(lines) == 3 and lines[-1] == boot, "Incomplete run or boot changed")
    check(lines[0] == lines[1] and re.fullmatch("[0-9a-f]{432}", lines[0]) and
          sha256(bytes.fromhex(lines[0])).hexdigest() == STATUS_RECORD,
          "Unexpected OP-TEE measurement record")


def status_test():
    boot, info = checked_boot("4.11", STATUS_UBOOT)
    data = diagnostic_client(status=True)
    directory = "/tmp/efw-status-" + secrets.token_hex(10)
    check(board(f"umask 077; mkdir {directory} && echo created") == "created", "Staging failed")
    try:
        adb = f'adb -s {SERIAL} shell -T "base64 -d >{directory}/status"'
        subprocess.run(["ssh", "-T", "workstation", adb], input=base64.encodebytes(data),
                       check=True, timeout=120)
        lines = board(f"""test "$(cat /proc/sys/kernel/random/boot_id)" = "{boot}"
cd {directory}
echo '{sha256(data).hexdigest()}  status' | sha256sum -c - >/dev/null
chmod 700 status
timeout 10 ./status
timeout 10 ./status
cat /proc/sys/kernel/random/boot_id""").splitlines()
        verify_status(lines, boot)
    finally:
        board(f"rm -f {directory}/status; rmdir {directory}")
    print(f"Board {SERIAL}, boot {boot}, OP-TEE 4.11 locked twice, record SHA256 {STATUS_RECORD}")
    return boot, info


def run_test(measurement_build=False):
    if measurement_build:
        boot, info = status_test()
        pins = MEASUREMENT_PINS
    else:
        boot, info = checked_boot("4.9", UBOOT_SHA)
        pins = PINS
    folder, data = probe_archive(pins)
    print(f"Board {SERIAL}, Linux {info[1]}, boot {boot}", flush=True)
    directory = "/tmp/efw-probe-" + secrets.token_hex(10)
    challenges = [(c, secrets.token_bytes(32)) for c in "ABAB"]
    calls = "\n".join(f"timeout 10 ./probe {c} {nonce.hex()}" for c, nonce in challenges)
    check(board(f"umask 077; mkdir {directory} && echo created") == "created", "Staging failed")
    adb = f'adb -s {SERIAL} shell -T "base64 -d >{directory}/probe.tgz"'
    try:
        subprocess.run(["ssh", "-T", "workstation", adb], input=base64.encodebytes(data),
                       check=True, timeout=120)
        result = board(f"""test "$(cat /proc/sys/kernel/random/boot_id)" = "{boot}"
cd {directory}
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
                  ta_sha256=pins[TA], spki_sha256=keys)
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
    if "TA_NO_DATA" in result:
        check(result == ["TA_NO_DATA"] * 4, "Inconsistent TA derivation results")
        raise ValueError("Four TA sessions passed the control command but returned TEE_ERROR_NO_DATA "
                         "on proof requests. HUK derivation unavailable on this read-only build.")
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
