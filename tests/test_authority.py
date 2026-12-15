"""DICE public authority framing, signing and OP-TEE status checks."""
from hashlib import sha512
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "signing"))
import owner


class Authority(unittest.TestCase):
    def test_signer_requires_exact_authority(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sidecar = root / owner.AUTH_PATH
            sidecar.parent.mkdir()
            pub = root / "public.pem"
            subprocess.run(["openssl", "genrsa", "-out", root / "test.key", "2048"], check=True)
            pem = subprocess.check_output(["openssl", "pkey", "-in", root / "test.key", "-pubout"])
            pub.write_bytes(pem)
            der = subprocess.check_output(["openssl", "pkey", "-pubin", "-in", pub, "-outform", "DER"])
            frame = owner.authority_frame(bytes(range(216)), sha512(der).digest())
            raw = b"BL32" + frame + b"other"
            owner.check_authority(root, b"legacy", pub)
            with self.assertRaisesRegex(ValueError, "missing"):
                owner.check_authority(root, raw, pub)
            sidecar.write_bytes(frame)
            owner.check_authority(root, raw, pub)
            for broken in (b"legacy", raw + raw, raw[:-8], raw[6:],
                           raw.replace(frame[20:32], b"short"),
                           raw.replace(sha512(der).digest(), bytes(64))):
                with self.assertRaises(ValueError):
                    owner.check_authority(root, broken, pub)
            other = owner.authority_frame(bytes(range(216)), sha512(pem).digest())
            sidecar.write_bytes(other)
            with self.assertRaisesRegex(ValueError, "different"):
                owner.check_authority(root, raw, pub)
            with self.assertRaisesRegex(ValueError, "does not match"):
                owner.check_authority(root, other, pub)

    def test_pta_locked_authority(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for header in ("kernel/pseudo_ta.h", "kernel/spinlock.h", "tee/entry_fast.h"):
                path = root / header
                path.parent.mkdir(exist_ok=True)
                path.touch()
            record = bytes(range(216))
            bound = owner.authority_frame(record, bytes(i % 256 for i in range(216, 280)))
            for flag, ref in enumerate((record, bound)):
                (root / "expected.h").write_text(
                    f"#define EFW_BOUND {flag}\nstatic const unsigned char reference[] = {{" +
                    ",".join(map(str, ref)) + "};\n")
                subprocess.run(["cc", "-Wall", "-Werror", "-I", root,
                                Path(__file__).with_name("dice-authority.c"), "-o", root / "pta"], check=True)
                subprocess.run([root / "pta"], check=True)
