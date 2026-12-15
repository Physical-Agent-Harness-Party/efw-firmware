"""Exercise unified workflow state transitions without a vendor SDK or Docker."""
from argparse import Namespace
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import efw_cli as cli


class Workflow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        for item in (patch.object(cli, "ROOT", self.root),
                     patch.dict(os.environ, TMPDIR=tmp.name, EFW_WORK=""),
                     redirect_stdout(io.StringIO())):
            item.__enter__()
            self.addCleanup(item.__exit__, None, None, None)

    def sdk(self, tree):
        (tree / ".repo").mkdir(parents=True)
        (tree / "build.sh").touch()
        config = tree / "device/rockchip/.chips/rk3588/06_atk_dlrk3588_auto2mipi_2hdmi_verified_defconfig"
        config.parent.mkdir(parents=True)
        config.touch()

    def test_download_setup_reuse_and_partial_tree(self):
        data = self.root / "archive"
        data.write_bytes(b"fixture")
        pin = {"filename": "sdk.tar.gz", "bytes": 7, "sha256": cli.digest(data)}
        (self.root / "manifest").mkdir()
        (self.root / "manifest/archive.json").write_text(json.dumps(pin))
        cli.private("cache")
        args = Namespace(archive=None, sdk_url="https://example.invalid/sdk")

        def fake(*cmd):
            if cmd[0] == "curl":
                cmd[cmd.index("--output") + 1].write_bytes(data.read_bytes())
                return
            self.assertEqual(cmd[2], "prepare")
            self.assertEqual(cmd[-1], "--keep-pristine")
            self.sdk(cmd[-2] / "atk_dlrk3588_linux6.1")
            self.sdk(cmd[-2] / "profile-06")

        with patch.object(cli, "run", side_effect=fake) as run:
            data.write_bytes(b"damaged")
            with self.assertRaisesRegex(ValueError, "does not match"):
                cli.setup_sdk(args)
            self.assertFalse((self.root / "cache/sdk.tar.gz").exists())
            data.write_bytes(b"fixture")
            cli.setup_sdk(args)
            edited = self.root / "sdk/development/build.sh"
            edited.write_text("my edits")
            cli.setup_sdk(args)
            self.assertEqual(edited.read_text(), "my edits")
            self.assertEqual(run.call_count, 3)
            (self.root / "sdk/pristine/build.sh").unlink()
            with self.assertRaisesRegex(ValueError, "Incomplete"):
                cli.setup_sdk(args)

    def test_only_successful_06_updates_default(self):
        for name in ("development", "pristine"):
            self.sdk(self.root / "sdk" / name)

        def produce(*cmd):
            self.assertIn("--development", cmd)
            self.assertIn("/work/sdk/development", cmd)
            work = Path(cmd[cmd.index("--workspace") + 1]).name
            bundle = self.root / "output" / work / "profile-06/owner"
            bundle.mkdir(parents=True)
            (bundle / "SHA256SUMS").write_text("release")

        with patch.object(cli, "run", side_effect=produce):
            cli.main(["build"])
        state = self.root / "dist" / cli.LATEST
        saved = state.read_bytes()
        with patch.object(cli, "run") as run:
            cli.main(["build", "--profile", "01"])
            self.assertNotIn("--development", run.call_args.args)
            cli.main(["build", "--configure-only"])
            self.assertIn("--configure-only", run.call_args.args)
            run.side_effect = subprocess.CalledProcessError(1, ["docker"])
            with self.assertRaises(subprocess.CalledProcessError):
                cli.main(["build"])
        self.assertEqual(saved, state.read_bytes())
        args = Namespace(bundle=None, manifest_sha256=None)
        bundle, pin = cli.select_bundle(args)
        self.assertEqual(pin, cli.digest(bundle / "SHA256SUMS"))
        (bundle / "SHA256SUMS").write_text("changed")
        with self.assertRaisesRegex(ValueError, "Wrong bundle"):
            cli.select_bundle(args)
        with self.assertRaisesRegex(ValueError, "requires --manifest"):
            cli.main(["export-signing", "--bundle", str(bundle)])

    def test_export_rejects_modified_files_and_extras(self):
        src = self.root / "owner"
        for name, files in (("inputs", cli.INPUTS), ("tools", cli.TOOLS)):
            (src / name).mkdir(parents=True)
            for member in files:
                path = src / name / member
                path.write_bytes(b"example")
                path.chmod(0o755)
        cli.manifest(src)
        pin = cli.digest(src / "SHA256SUMS")
        cli.copy_owner(src, self.root / "copy", pin)
        (src / "inputs/boot.img").write_bytes(b"modified")
        with self.assertRaisesRegex(ValueError, "differ"):
            cli.copy_owner(src, self.root / "tampered", pin)
        (src / "tools/key.pem").write_text("unexpected")
        with self.assertRaisesRegex(ValueError, "Unexpected"):
            cli.copy_owner(src, self.root / "extra", pin)

    def test_source_export_is_preview_by_default(self):
        with patch.object(cli, "run") as run:
            cli.main(["export"])
            self.assertNotIn("--write", run.call_args.args)
            cli.main(["export", "--include", "u-boot/added.h", "--write"])
            self.assertEqual(run.call_args.args[-3:], ("--include", "u-boot/added.h", "--write"))

    def test_dice_forbids_reference_bundle_even_via_alias(self):
        forbidden = self.root / "docs/references/clone"
        forbidden.mkdir(parents=True)
        alias = self.root / "alias"
        alias.symlink_to(forbidden)
        for path in (alias, forbidden):
            with self.assertRaisesRegex(ValueError, "Reference bundles"):
                cli.main(["dice", "firmware", "--bundle", str(path),
                          "--manifest-sha256", "a" * 64])

    def test_dice_repack_is_isolated(self):
        source = self.root / "original"
        for group, members in (("inputs", cli.INPUTS), ("tools", cli.TOOLS)):
            (source / group).mkdir(parents=True)
            for name in members:
                path = source / group / name
                path.write_bytes(b"original")
                path.chmod(0o755)
        cli.manifest(source)
        pin = cli.digest(source / "SHA256SUMS")
        args = ["dice", "firmware", "--bundle", str(source), "--manifest-sha256", pin]
        dest = self.root / "lab"
        dest.mkdir()

        def repack(base, selected, authority, *, factory):
            self.assertIsNone(factory)
            self.assertIsNone(authority)
            self.assertEqual(selected, pin)
            (base / "inputs/uboot.itb").write_bytes(b"upstream")
            return dest

        with patch("dice_probe.build", side_effect=repack):
            cli.main(args)
        self.assertEqual((source / "inputs/uboot.itb").read_bytes(), b"original")
        self.assertEqual((dest / "owner/inputs/uboot.itb").read_bytes(), b"upstream")
        self.assertFalse((self.root / "dist" / cli.LATEST).exists())
        self.assertNotEqual(cli.digest(dest / "owner/SHA256SUMS"), pin)
        (source / "inputs/boot.img").write_bytes(b"changed")
        with patch("dice_probe.build") as build:
            with self.assertRaisesRegex(ValueError, "differ"):
                cli.main(args)
            build.assert_not_called()
