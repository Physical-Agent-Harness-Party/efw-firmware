"""Round-trip an edited vendor file and new source without touching the SDK."""
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import delta
import prepare


class DeltaTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.repo = self.root / "source"
        self.sdk = self.root / "sdk"
        self.project = self.sdk / "boot"
        self.project.mkdir(parents=True)
        (self.repo / "manifest").mkdir(parents=True)
        for name, data in (("projects", [{"path": "boot", "disposition": "vendor-only"}]),
                           ("files", {}), ("derived", [])):
            (self.repo / "manifest" / (name + ".json")).write_bytes(delta.encoded(data))
        for module in (delta, prepare):
            override = patch.object(module, "REPO", self.repo)
            override.start()
            self.addCleanup(override.stop)

    def test_round_trip(self):
        for directory in (self.project, self.repo):
            prepare.git(directory, "init", "-q")
        prepare.git(self.repo, "add", "manifest")
        prepare.git(self.repo, "-c", "user.name=fixture", "-c", "user.email=fixture@example.org",
                    "commit", "-qm", "fixture")
        src = self.project / "main.c"
        src.write_text("original\n")
        src.chmod(0o644)
        prepare.git(self.project, "add", "main.c")
        prepare.git(self.project, "-c", "user.name=fixture", "-c", "user.email=fixture@example.org",
                    "commit", "-qm", "fixture")
        src.write_text("edited\n")
        extra = self.project / "feature.h"
        extra.write_text("new\n")
        extra.chmod(0o644)
        paths = ({"boot/main.c"}, {"boot/feature.h"})
        with patch.object(delta, "inspect_tree", return_value=paths):
            with self.assertRaisesRegex(ValueError, "additional paths"):
                delta.snapshot(self.sdk, [])
            state = delta.snapshot(self.sdk, sorted(paths[0] | paths[1]))
        exports = delta.render(self.sdk, *state)
        with contextlib.redirect_stdout(io.StringIO()):
            delta.export(exports, False)
            self.assertEqual(prepare.load("files"), {})
            manifest = self.repo / "manifest/files.json"
            original = manifest.read_bytes()
            manifest.write_bytes(original + b" ")
            with self.assertRaisesRegex(ValueError, "local changes"):
                delta.export(exports, True)
            manifest.write_bytes(original)
            delta.export(exports, True)
        self.assertEqual(prepare.load("files"), state[0])
        src.write_text("original\n")
        extra.unlink()
        prepare.apply(self.sdk)
        self.assertEqual(src.read_text(), "edited\n")
        self.assertEqual(extra.read_text(), "new\n")

    def test_reject_unsafe_sources(self):
        path = self.project / "feature.h"
        for data in (b"binary\0", b"-----BEGIN " + b"PRIVATE KEY-----"):
            path.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "binary or private"):
                delta.source_bytes(path)
        path.unlink()
        path.symlink_to(self.repo / "manifest/files.json")
        with self.assertRaisesRegex(ValueError, "regular source"):
            delta.source_bytes(path)

    def test_local_destination_boundaries(self):
        (self.repo / ".git").mkdir()
        (self.repo / "sdk").mkdir()
        prepare.check_destination(self.repo / "sdk/development")
        with self.assertRaises(ValueError):
            prepare.check_destination(self.repo / "manifest/new")
        (self.repo / "sdk/.repo").mkdir()
        with self.assertRaises(ValueError):
            prepare.check_destination(self.repo / "sdk/nested")
