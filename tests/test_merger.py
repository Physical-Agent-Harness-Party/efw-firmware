"""A vendor packer may write beside its executable even when cwd is private."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from signing import owner


class MergerTest(unittest.TestCase):
    def test_side_files_stay_in_scratch_and_copy_is_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            work = root / "private"
            work.mkdir()
            tool = root / "tools/boot_merger"
            tool.parent.mkdir()
            tool.write_text('#!/bin/sh\nset -e\ntouch "${0%/*}/FlashData.bin"\necho "$1" > ran\n')
            tool.chmod(0o755)
            with patch.dict(owner.PINS, {"tools/boot_merger": owner.digest(tool).hex()}):
                owner.boot_merger(root, work, "unpack")
                self.assertEqual((work / "ran").read_text(), "unpack\n")
                self.assertEqual(list(tool.parent.iterdir()), [tool])
                self.assertEqual(list(work.iterdir()), [work / "ran"])
                tool.write_text("#!/bin/sh\nexit 0\n")
                with self.assertRaisesRegex(ValueError, "wrong boot_merger copy"):
                    owner.boot_merger(root, work, "unpack")
