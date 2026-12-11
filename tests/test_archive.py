"""Extraction tests: no vendor archive or device required."""
import io
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from archive import TOP, unpack


def packed(entries):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        for name, kind, value in [(TOP, "dir", ""), *entries]:
            m = tarfile.TarInfo(name)
            if kind == "dir":
                m.type = tarfile.DIRTYPE
            elif kind == "file":
                m.size = len(value)
            else:
                m.type = {"sym": tarfile.SYMTYPE, "hard": tarfile.LNKTYPE,
                          "fifo": tarfile.FIFOTYPE}[kind]
                m.linkname = value
            archive.addfile(m, io.BytesIO(value) if kind == "file" else None)
    data.seek(0)
    return data


class ExtractTest(unittest.TestCase):
    def test_internal_relative_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = unpack(packed([(TOP + "/d", "dir", ""), (TOP + "/f", "file", b"text"),
                                  (TOP + "/d/link", "sym", "../f")]), Path(tmp) / "new")
            self.assertEqual((root / "d/link").read_bytes(), b"text")

    def test_rejections(self):
        for entries in [
            [(TOP + "/../outside", "file", b"x")],
            [("/absolute", "file", b"x")],
            [(TOP + "/l", "sym", "../../outside")],
            [(TOP + "/l", "hard", "../outside")],
            [(TOP + "/l", "sym", "/etc")],
            [(TOP + "/fifo", "fifo", "")],
            [(TOP + "/f", "file", b"x")] * 2,
            [(TOP + "/dir", "dir", ""), (TOP + "/alias", "sym", "dir"),
             (TOP + "/alias/f", "file", b"x")],
        ]:
            with self.subTest(entries=entries), tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):
                    unpack(packed(entries), Path(tmp) / "new")
                self.assertFalse((Path(tmp) / "outside").exists())

    def test_existing_destination(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(FileExistsError):
            unpack(packed([]), tmp)


if __name__ == "__main__":
    unittest.main()
