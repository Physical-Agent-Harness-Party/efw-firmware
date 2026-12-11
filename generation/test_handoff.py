"""Check exact file set, manifests and no-copy publication with synthetic data."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from handoff import finish, INPUTS, TOOLS
from stock import digest


def fixture(root):
    for sub, names in (("inputs", INPUTS), ("tools", TOOLS), ("evidence", ("example",))):
        folder = root/"producer"/sub
        folder.mkdir(parents=True)
        for name in names:
            p = folder/name
            p.write_bytes(name.encode())
            if sub == "tools":
                p.chmod(0o755)


class Handoff(unittest.TestCase):
    def test_handoff(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture(root)
            inode = (root/"producer/inputs/rootfs.img").stat().st_ino
            finish(root)
            owner = root/"owner"
            expected = {"inputs/"+s for s in INPUTS} | {"tools/"+s for s in TOOLS}
            self.assertEqual(len(expected), 18)
            self.assertEqual({str(p.relative_to(owner)) for p in owner.rglob("*") if p.is_file()},
                             expected | {"SHA256SUMS"})
            self.assertEqual((owner/"inputs/rootfs.img").stat().st_ino, inode)
            self.assertEqual((owner/"SHA256SUMS").read_text(),
                             "".join(f"{digest(owner/p)}  {p}\n" for p in sorted(expected)))
            p = root/"producer/evidence/example"
            self.assertEqual((root/"producer/SHA256SUMS").read_text(), f"{digest(p)}  evidence/example\n")

    def test_reject_extra(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture(root)
            (root/"producer/inputs/unexpected").write_bytes(b"fixture")
            with self.assertRaises(ValueError):
                finish(root)


if __name__ == "__main__":
    unittest.main()
