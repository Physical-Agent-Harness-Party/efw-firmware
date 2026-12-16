"""Build the leaf-key module or test it against a real OpenSSL provider."""
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from dice_probe import ARCHIVE, OS_ARCHIVE, OS_REV, ROOT, check, fetch

IMAGE = "efw-dice-p11:1"
PROVIDER = "pkcs11-provider-1.3.0.tar.gz"


def run(test, *, identity=False):
    cache = ROOT / "cache"
    sdk = ROOT / "sdk/development"
    check(cache.is_dir() and not cache.is_symlink() and (sdk / "build.sh").is_file(),
          "Run ./efw setup first")
    fetch(cache, ARCHIVE, "https://codeload.github.com/OP-TEE/optee_client/tar.gz/refs/tags/4.0.0",
          "bcdac9c3a9f2e93c64d114667cc6d1feddf9f978992cdc2d59745885f9bd8fbe")
    if not test:
        output = ROOT / "output"
        check(output.is_dir() and not output.is_symlink(), "Missing output directory")
        dest = Path(tempfile.mkdtemp(prefix="dice-pkcs11-", dir=output))
        subprocess.run([ROOT / "containers/run", "bash", "dice/pkcs11/build.sh", "target",
                        "/work/output/" + dest.name], check=True)
        print(dest / "efw-dice.so")
        print(dest / "efw-dice-certs")
        return

    provider_image(cache, sdk)
    if identity:
        return identity_test(cache, sdk)
    subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none",
                    "--user", f"{os.getuid()}:{os.getgid()}", "--tmpfs", "/tmp:exec,mode=1777",
                    "-e", "TMPDIR=/tmp", "-v", f"{sdk}:/work/sdk/development:ro",
                    "-v", f"{cache / ARCHIVE}:/work/cache/{ARCHIVE}:ro",
                    "-v", f"{ROOT}/dice/pkcs11:/src/dice/pkcs11:ro",
                    "-v", f"{ROOT}/tests/pkcs11:/src/tests/pkcs11:ro",
                    IMAGE, "bash", "dice/pkcs11/build.sh"], check=True)


def provider_image(cache, sdk):
    fetch(cache, PROVIDER, "https://codeload.github.com/openssl-projects/pkcs11-provider/tar.gz/refs/tags/v1.3.0",
          "0d1b21059cd21d159b1cad2082481ba6799fad42aa2465a5e80568448e651d71")
    # Only these three public files enter the Docker build context.
    with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as folder:
        for src in (ROOT / "dice/pkcs11/Dockerfile", cache / PROVIDER,
                    sdk / "buildroot/dl/libopenssl/openssl-3.2.1.tar.gz"):
            check(src.is_file() and src.resolve() == src, "Unexpected bridge input " + str(src))
            shutil.copyfile(src, Path(folder) / src.name)
        cmd = ["docker", "build", "-t", IMAGE]
        for var in ("http_proxy", "https_proxy", "no_proxy", "all_proxy"):
            cmd.extend(["--build-arg", var])
        subprocess.run(cmd + [folder], check=True)


def identity_container(cache):
    rev = "80f45039f6a788fb979f8fb9791119bf390308d2"
    archive = f"open-dice-{rev}.tar.gz"
    fetch(cache, archive, "https://codeload.github.com/google/open-dice/tar.gz/" + rev,
          "1efcccc688bd15303e002524911f021bbfb190b73736b59023f5e6ad7640e257")
    fetch(cache, OS_ARCHIVE, "https://codeload.github.com/OP-TEE/optee_os/tar.gz/" + OS_REV,
          "654e430edd7d231fb673a4f2984449af45bc54b16c4652d49137c735b34eaa56")
    image = "efw-identity:1"
    cmd = ["docker", "build", "-t", image]
    for var in ("http_proxy", "https_proxy", "no_proxy", "all_proxy"):
        cmd.extend(["--build-arg", var])
    subprocess.run(cmd + ["-"], input=(ROOT / "dice/identity/Dockerfile").read_bytes(), check=True)
    base = ["docker", "run", "--rm", "--pull=never", "--network", "none",
            "--user", f"{os.getuid()}:{os.getgid()}", "--tmpfs", "/tmp:exec,mode=1777,size=2g",
            "-e", "TMPDIR=/tmp", "-v", f"{ROOT}/dice:/src/dice:ro"]
    for name in (archive, OS_ARCHIVE, ARCHIVE):
        check((cache / name).resolve() == cache / name, "Unexpected archive path")
        base.extend(["-v", f"{cache / name}:/work/cache/{name}:ro"])
    return base, image


def identity_test(cache, sdk):
    base, image = identity_container(cache)
    subprocess.run(base + ["-v", f"{ROOT}/tests:/src/tests:ro", image, "bash",
                           "/src/tests/identity/run.sh"], check=True)
    output = ROOT / "output"
    check(output.is_dir() and not output.is_symlink(), "Missing output directory")
    dest = Path(tempfile.mkdtemp(prefix="dice-identity-", dir=output))
    subprocess.run(base + ["-v", f"{sdk}:/work/sdk/development:ro", "-v", f"{dest}:/out",
                           image, "bash", "/src/dice/identity/target.sh", "/out"], check=True)
    print("Offline ARM64 TA with authorization disabled:", dest)

def install_runtime(bundle, pin, out, ca=None, *, lab_identity=False):
    """Build in fresh containers and replace only the disposable bundle inputs."""
    from handoff import manifest
    from stock import digest
    cache = ROOT / "cache"
    sdk = ROOT / "sdk/development"
    ssl = "openssl-3.5.10.tar.gz"
    check(cache.is_dir() and not cache.is_symlink() and (sdk / "build.sh").is_file(),
          "Run ./efw setup first")
    fetch(cache, ARCHIVE, "https://codeload.github.com/OP-TEE/optee_client/tar.gz/refs/tags/4.0.0",
          "bcdac9c3a9f2e93c64d114667cc6d1feddf9f978992cdc2d59745885f9bd8fbe")
    fetch(cache, ssl, "https://github.com/openssl/openssl/releases/download/openssl-3.5.10/" + ssl,
          "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03")
    provider_image(cache, sdk)
    base, image = identity_container(cache)
    out.mkdir(mode=0o700)
    base.extend(["-v", f"{out}:/out", "-v", f"{sdk}:/work/sdk/development:ro"])
    for name in (ssl, PROVIDER):
        check((cache / name).resolve() == cache / name, "Unexpected runtime archive")
        base.extend(["-v", f"{cache / name}:/work/cache/{name}:ro"])
    configured = ["--configured"] if ca is not None else []
    if lab_identity:
        if ca is None:
            configured.append("--unconfigured")
        configured.append("--lab-identity")
    subprocess.run(base + ["-i", image, "bash", "/src/dice/identity/target.sh", "/out", "early",
                           *configured], input=ca or b"", check=True)
    if ca is not None:
        elf = (out / "2cd310e8-1841-4915-b98c-a87e4794a2dd.stripped.elf").read_bytes()
        frame = b"EFW-DICE-ROOT-v1" + len(ca).to_bytes(2, "big") + ca
        check(elf.count(frame) == 1, "Wrong embedded enrollment CA")
        print("Enrollment CA DER SHA256:", sha256(ca).hexdigest(), flush=True)
    subprocess.run(base + [image, "bash", "/src/dice/runtime/openssl.sh", "/out/root"], check=True)
    subprocess.run(base + [image, "bash", "/src/dice/pkcs11/build.sh", "runtime", "/out/root/efw"], check=True)
    subprocess.run(base + ["-v", f"{bundle}:/base:ro", "-v", f"{ROOT}/signing/owner.py:/signing/owner.py:ro",
                           image, "python3", "-I", "/src/dice/runtime/package.py", pin], check=True)
    for name in ("boot.img", "rootfs.img"):
        (out / name).replace(bundle / "inputs" / name)
    (bundle / "SHA256SUMS").unlink()
    manifest(bundle)
    return digest(bundle / "SHA256SUMS")
