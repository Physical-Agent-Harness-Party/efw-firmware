"""Exercise local snapshot isolation without requiring vendor files."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import prepare


class ReplayTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.source = self.root / "pristine"
        self.source.mkdir()
        self.dest = self.root / "new"

    def test_independent_copy_and_verification_order(self):
        original = self.source / "tool"
        original.write_text("vendor")
        original.chmod(0o755)
        (self.source / "link").symlink_to("tool")
        checks = []

        def verify(root, pristine=False):
            checks.append((root, pristine))
            self.assertEqual((root / "link").readlink(), Path("tool"))
            self.assertEqual((root / "tool").stat().st_mode & 0o777, 0o755)
            self.assertEqual((root / "tool").read_text(), "vendor" if pristine else "patched")

        with patch.object(prepare, "verify", verify), patch.object(
                prepare, "apply", lambda root: (root / "tool").write_text("patched")):
            prepare.replay(self.source, self.dest)
        self.assertEqual(checks, [(self.source, True), (self.dest, True), (self.dest, False)])
        self.assertEqual(original.read_text(), "vendor")

    def test_refuse_overlap_or_collision(self):
        alias = self.root / "alias"
        alias.symlink_to(self.source)
        for path in (self.source, self.root, self.source / "nested", alias / "nested"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                prepare.replay(self.source, path)

    def test_missing_inventory_stops_before_copy(self):
        with self.assertRaises(FileNotFoundError):
            prepare.replay(self.source, self.dest)
        self.assertFalse(self.dest.exists())
