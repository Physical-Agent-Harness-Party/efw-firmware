"""Check the builder's CLI without copying or compiling an SDK."""
import contextlib
import io
from pathlib import Path
import runpy
import unittest


class Jobs(unittest.TestCase):
    def test_limits(self):
        parser = runpy.run_path(str(Path(__file__).with_name("fw-build")))["parse_args"]
        base = ["--profile", "06", "--prepared", "/unused", "--workspace", "/unused"]
        self.assertEqual(parser(base).jobs, 2)
        for jobs in (1, 24, 32):
            self.assertEqual(parser(base + ["--jobs", str(jobs)]).jobs, jobs)
        for jobs in (0, -1, 33):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parser(base + ["--jobs", str(jobs)])
