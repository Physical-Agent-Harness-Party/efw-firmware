"""Exercise Linux FIT collection gates without compiling firmware or creating keys."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

from collect import verify_linux


class Neutral(unittest.TestCase):
    def test_unsigned_members(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fit = root/"fixture.fit"
            names = {"fdt": "kernel.dtb", "kernel": "kernel.img", "resource": "second.img", "ramdisk": "ramdisk.img"}
            nodes, payload = [], bytearray()
            for n, filename in names.items():
                data = ("test-fixture-" + n).encode()
                (root/filename).write_bytes(data)
                off = 0x1200 + len(payload)
                nodes.append(f'{n} {{ data-position=<{off}>; data-size=<{len(data)}>; hash {{ algo="sha256"; '
                             + f'value=[{hashlib.sha256(data).digest().hex(" ")}]; }}; }};')
                payload.extend(data)
            source = '/dts-v1/;/ {images {'+''.join(nodes)+'}; configurations {conf {signature { };};};};'
            header = subprocess.check_output(["dtc", "-q", "-I", "dts", "-O", "dtb"], input=source.encode())
            valid = header.ljust(0x1200, b"\0") + payload
            fit.write_bytes(valid)
            verify_linux(fit, root)
            fit.write_bytes(valid[:-1] + bytes([valid[-1] ^ 1]))
            with self.assertRaises(ValueError):
                verify_linux(fit, root)
            fit.write_bytes(valid[:-1])
            with self.assertRaises(ValueError):
                verify_linux(fit, root)
            fit.write_bytes(valid)
            (root/"second.img").write_bytes(b"different resource")
            with self.assertRaises(ValueError):
                verify_linux(fit, root)


if __name__ == "__main__":
    unittest.main()
