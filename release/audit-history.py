#!/usr/bin/env python3
"""Guard the first source-only push. Run from the customization repository."""
import re
import subprocess
import sys
from pathlib import PurePosixPath


def git(*args):
    return subprocess.check_output(["git", *args])


def audit(tip):
    scanned = set()
    failures = set()
    for commit in git("rev-list", tip).decode().splitlines():
        for entry in git("ls-tree", "-rz", "--full-tree", commit).split(b"\0"):
            if not entry:
                continue
            header, raw_path = entry.split(b"\t", 1)
            mode, kind, oid = header.split()
            path = PurePosixPath(raw_path.decode())
            if kind != b"blob" or mode == b"120000":
                failures.add((str(path), "external or symlink entry: review required"))
                continue
            if (path.parts[0] in {"sdk", "cache", "logs", "dist"}
                    or path.suffix.lower() in {".crt", ".pfx", ".priv", ".img", ".key", ".pem", ".p12", ".gz", ".xz", ".zip", ".bin"}
                    or set(path.parts) & {".repo", "output", "keys", "__pycache__"}):
                failures.add((str(path), "disallowed source path"))
            if oid in scanned:
                continue
            scanned.add(oid)
            if int(git("cat-file", "-s", oid)) > 4 * 1024 * 1024:
                failures.add((str(path), "oversize blob"))
                continue
            data = git("cat-file", "blob", oid)
            if b"\0" in data or re.search(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----", data):
                failures.add((str(path), "binary or private-key material"))
    for path, reason in sorted(failures):
        print(f"{path}: {reason}", file=sys.stderr)
    print(f"Inspected {len(scanned)} unique blobs reachable from {tip}.")
    return bool(failures)


if __name__ == "__main__":
    sys.exit(audit(sys.argv[1] if len(sys.argv) == 2 else "HEAD"))
