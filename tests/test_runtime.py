"""Offline checks for the optional owner-bound runtime."""
from argparse import Namespace
import gzip
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "signing"), str(ROOT / "scripts")]
from dice.runtime import package
import efw_cli


class Runtime(unittest.TestCase):
    def test_missing_authority(self):
        with patch.object(efw_cli, "select_bundle", return_value=(ROOT, "pin")):
            with self.assertRaisesRegex(ValueError, "requires --owner"):
                efw_cli.dice_firmware(Namespace(identity_runtime=True, owner_spki_sha512=None))

    def test_inventory(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in package.FILES:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            with patch.object(package, "run", return_value=b"x86_64"):
                with self.assertRaisesRegex(ValueError, "ARM64"):
                    package.inventory(root)
            extra = root / "owner.key"
            extra.touch()
            with self.assertRaisesRegex(ValueError, "payload"):
                package.inventory(root)
            extra.unlink()
            extra.symlink_to("bin/openssl")
            with self.assertRaisesRegex(ValueError, "file type"):
                package.inventory(root)

    def test_update_init(self):
        init = b"#!/bin/sh\nHASH=" + b"a"*64 + b"\nOFFSET=4096\n"
        archive = b"070701prefix" + init + b"trailer"
        result = package.update_init(archive, init, b"b"*64, 8192)
        self.assertEqual(gzip.decompress(result),
                         archive.replace(b"a"*64, b"b"*64).replace(b"4096", b"8192"))
        with self.assertRaises(ValueError):
            package.update_init(archive + init, init, b"b"*64, 8192)
        with self.assertRaises(ValueError):
            package.update_init(archive, init, b"b"*64, 16384)
