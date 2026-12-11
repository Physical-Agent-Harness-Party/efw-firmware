"""Cheap repository-only checks for the published preparation inventory."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import prepare as prep


class InventoryTest(unittest.TestCase):
    def test_projects(self):
        projects = prep.load("projects")
        self.assertEqual(len(projects), 65)
        for field in ("path", "name"):
            self.assertEqual(len({p[field] for p in projects}), len(projects))
        for p in projects:
            self.assertRegex(p["commit"], r"^[0-9a-f]{40}$")
            self.assertTrue(p["revision"].startswith("refs/tags/"))

    def test_every_curated_file_has_one_source(self):
        files = prep.load("files")
        paths = []
        used_patches = set()
        for p in prep.load("projects"):
            if "patch" in p:
                patch = prep.REPO / p["patch"]
                used_patches.add(patch)
                for line in patch.read_text().splitlines():
                    if line.startswith("+++ b/"):
                        paths.append(p["path"] + "/" + line[6:])
        for d in prep.load("derived"):
            used_patches.add(prep.REPO / d["patch"])
            paths.append(d["destination"])
        self.assertEqual(used_patches, set((prep.REPO / "patches").iterdir()))
        for src in (prep.REPO / "overlay").rglob("*"):
            self.assertFalse(src.is_symlink())
            if src.is_file():
                name = str(src.relative_to(prep.REPO / "overlay"))
                paths.append(name)
                with src.open("rb") as f:
                    self.assertEqual(prep.digest(f), files[name]["sha256"])
                self.assertEqual(oct(src.stat().st_mode & 0o777), files[name]["mode"])
        self.assertCountEqual(paths, files.keys())


if __name__ == "__main__":
    unittest.main()
