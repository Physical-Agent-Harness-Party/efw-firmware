"""Offline checks for the optional owner-bound runtime."""
from argparse import Namespace
import gzip
from hashlib import sha256
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "signing"), str(ROOT / "scripts")]
from dice.runtime import package
import efw_cli
from runtime_image import check_anchor


class Runtime(unittest.TestCase):
    def test_missing_authority(self):
        with patch.object(efw_cli, "select_bundle", return_value=(ROOT, "pin")):
            with self.assertRaisesRegex(ValueError, "requires --owner"):
                efw_cli.dice_firmware(Namespace(identity_runtime=True, owner_spki_sha512=None))

    def test_ca_requires_runtime(self):
        with patch.object(efw_cli, "select_bundle", return_value=(ROOT, "pin")):
            with self.assertRaisesRegex(ValueError, "requires --identity-runtime"):
                efw_cli.dice_firmware(Namespace(identity_runtime=False, owner_spki_sha512=None,
                                               enrollment_ca=Path("unused")))

    def test_lab_identity_requires_runtime(self):
        with patch.object(efw_cli, "select_bundle", return_value=(ROOT, "pin")):
            with self.assertRaisesRegex(ValueError, "--lab-identity requires"):
                efw_cli.dice_firmware(Namespace(identity_runtime=False, owner_spki_sha512="a"*128,
                                               lab_identity=True, enrollment_ca=None))

    def test_factory_is_separate(self):
        with patch.object(efw_cli, "select_bundle", return_value=(ROOT, "pin")):
            for runtime, owner, token in ((True, "a"*128, "b"*64),
                                          (False, None, "b"*64), (False, "a"*128, "")):
                with self.assertRaisesRegex(ValueError, "Factory requires"):
                    efw_cli.dice_firmware(Namespace(identity_runtime=runtime, owner_spki_sha512=owner,
                                                   enrollment_ca=None, lab_identity=False,
                                                   factory_token_sha256=token))

    def test_ca_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "cert"
            for data in (b"", bytes(2049)):
                path.write_bytes(data)
                with self.assertRaises(ValueError):
                    efw_cli.enrollment_ca(path)
            path.write_bytes(b"bounded")
            self.assertEqual(efw_cli.enrollment_ca(path), b"bounded")
            with patch.object(efw_cli, "ROOT", Path(folder)):
                isolated = Path(folder) / "docs/references"
                isolated.mkdir(parents=True)
                path.rename(isolated / "test")
                path.symlink_to(isolated / "test")
                with self.assertRaisesRegex(ValueError, "Isolated"):
                    efw_cli.enrollment_ca(path)

    def test_ca_pin(self):
        frame = b"EFW-DICE-ROOT-v1\x00\x03der"
        pin = sha256(b"der").hexdigest()
        check_anchor(frame, pin)
        for bad in (b"", frame[:-1], frame + frame, frame[:-1] + b"x"):
            with self.assertRaises(ValueError):
                check_anchor(bad, pin)
        with self.assertRaises(ValueError):
            check_anchor(frame, None)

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

    def test_command_link(self):
        stock = b"drwxr-xr-x 0/0 123 2026-01-01 12:00 squashfs-root/usr/bin\n"
        link = b"lrwxrwxrwx 0/0 16 2026-01-01 12:00 squashfs-root/usr/bin/openssl -> /efw/bin/openssl\n"
        binary = b"-rwxr-xr-x 0/0 99 2026-01-01 12:00 squashfs-root/efw/bin/openssl\n"
        with patch.object(package, "run", return_value=stock):
            before = package.entries("stock")
        image = stock.replace(b"123", b"321") + link + binary
        with patch.object(package, "run", return_value=image):
            self.assertEqual(before, package.entries("lab", runtime=True))
            with self.assertRaisesRegex(ValueError, "already supplies"):
                package.entries("stock")
        for bad in (binary, link, image.replace(b"/efw/bin/", b"/tmp/"),
                    image.replace(b"-rwxr-xr-x", b"-rw-r--r--")):
            with patch.object(package, "run", return_value=bad):
                with self.assertRaises(ValueError):
                    package.entries("lab", runtime=True)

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
