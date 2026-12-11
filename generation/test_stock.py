"""Small, hardware-free RKFW layout parser regression fixtures."""
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest

from stock import PARTS, layout


def sample():
    outer = bytearray(102)
    outer[:4] = b"RKFW"
    outer[21:25] = b"8853"
    af = bytearray(2048*(1+len(PARTS))+4)
    af[:4] = b"RKAF"
    struct.pack_into("<I", af, 136, len(PARTS))
    for i, (key, name, cap, lba) in enumerate(PARTS):
        struct.pack_into("<32s60s5I", af, 140+112*i, key.encode(), name.encode(),
                         cap, (i+1)*2048, lba, 1, 82)
    struct.pack_into("<4I", outer, 25, 102, 128, 230, len(af))
    return outer + bytes(128) + af


class Stock(unittest.TestCase):
    def test_layout(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"test.img"
            body = sample()
            path.write_bytes(body + hashlib.md5(body).hexdigest().encode())
            layout(path)
            # Recompute valid outer checksum on each internal mutation.
            for off in (0, 21, 25, 230+136, 230+140+112*4, 230+140+112*4+32,
                        230+140+112*5+92, 230+140+112*5+96, 230+140+112*5+100,
                        230+140+112*5+104):
                bad = bytearray(body)
                bad[off] ^= 1
                path.write_bytes(bad + hashlib.md5(bad).hexdigest().encode())
                with self.assertRaises(ValueError, msg=f"offset {off}"):
                    layout(path)
            path.write_bytes(body + b"0"*32)
            with self.assertRaises(ValueError):
                layout(path)


if __name__ == "__main__":
    unittest.main()
