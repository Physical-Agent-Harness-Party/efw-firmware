"""Build the leaf-key module or test it against a real OpenSSL provider."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from dice_probe import ARCHIVE, ROOT, check, fetch

IMAGE = "efw-dice-p11:1"
PROVIDER = "pkcs11-provider-1.3.0.tar.gz"


def run(test):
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
    subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none",
                    "--user", f"{os.getuid()}:{os.getgid()}", "--tmpfs", "/tmp:exec,mode=1777",
                    "-e", "TMPDIR=/tmp", "-v", f"{sdk}:/work/sdk/development:ro",
                    "-v", f"{cache / ARCHIVE}:/work/cache/{ARCHIVE}:ro",
                    "-v", f"{ROOT}/dice/pkcs11:/src/dice/pkcs11:ro",
                    "-v", f"{ROOT}/tests/pkcs11:/src/tests/pkcs11:ro",
                    IMAGE, "bash", "dice/pkcs11/build.sh"], check=True)
