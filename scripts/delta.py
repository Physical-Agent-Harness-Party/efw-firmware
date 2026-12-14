#!/usr/bin/env python3
"""Inspect development edits or explicitly export them to the source repository."""
import argparse
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

sys.dont_write_bytecode = True
from prepare import REPO, git, inspect_tree, load, require


def source_bytes(path):
    require(path.resolve() == path and path.is_file(), f"not a regular source: {path}")
    require(path.stat().st_size <= 4 * 1024 * 1024, f"oversized source: {path}")
    data = path.read_bytes()
    require(b"\0" not in data and not re.search(rb"-----BEGIN .*PRIVATE KEY-----", data),
            f"binary or private material: {path}")
    return data


def snapshot(root, include):
    tracked, added = inspect_tree(root, development=True)
    # Outputs left unignored by the vendor U-Boot checkout.
    added = added - {"u-boot/" + name for name in (
        "bl31_0x00060000.bin.digest", "bl31_0x00060000.bin.gz",
        "tee.bin.digest", "tee.bin.gz", "examples/standalone/rkspi", "efw-uboot.itb")}
    known = load("files")
    allowed = set(known) | set(include)
    unexpected = (tracked | added) - allowed
    missing = allowed - (tracked | added)
    require(not unexpected, f"review additional paths and pass --include for each: {sorted(unexpected)[:20]}")
    require(not missing, f"missing or reverted changes: {sorted(missing)[:20]}")
    inventory = {}
    for name in [*known, *sorted(allowed - set(known))]:
        rel = Path(name)
        require(re.fullmatch(r"[A-Za-z0-9_./+-]+", name) and not rel.is_absolute()
                and not set(rel.parts) & {"..", ".git", ".repo", "keys", "output", "dl"}
                and rel.suffix.lower() not in {".crt", ".pem", ".key", ".p12", ".pfx", ".bin", ".img"},
                f"unsupported source path: {name}")
        path = root / name
        data = source_bytes(path)
        mode = stat.S_IMODE(path.stat().st_mode)
        require(mode in (0o644, 0o755), f"set source mode to 644 or 755: {name}")
        inventory[name] = {"sha256": hashlib.sha256(data).hexdigest(), "mode": oct(mode)}
    return inventory, tracked, added


def encoded(value):
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode()


def render(root, inventory, tracked, added):
    """Only tracked edits become vendor diffs. New files are explicit overlays."""
    result = {}
    projects = load("projects")
    # Some vendor checkouts are nested. Only the deepest project owns a file.
    owners = {name: max((p["path"] for p in projects if name.startswith(p["path"] + "/")),
                        key=len) for name in inventory}
    derived = load("derived")
    overlays = added - {d["destination"] for d in derived}
    for p in projects:
        prefix = p["path"] + "/"
        paths = sorted(name[len(prefix):] for name in tracked if owners[name] == p["path"])
        if paths:
            if "patch" not in p:
                p["patch"] = "patches/" + p["path"].replace("/", "-") + ".patch"
                p["disposition"] = "patch" if p["disposition"] == "vendor-only" else "patch+" + p["disposition"]
            patch = git(root / p["path"], "diff", "--no-ext-diff", "--no-textconv",
                        "--no-renames", "--full-index", "HEAD", "--", *paths)
            require(patch and b"Binary files " not in patch and p["patch"] not in result,
                    f"unsupported patch: {p['path']}")
            result[p["patch"]] = (patch, 0o644)
        if any(owners[name] == p["path"] for name in overlays) and "overlay" not in p["disposition"]:
            p["disposition"] = "overlay" if p["disposition"] == "vendor-only" else p["disposition"] + "+overlay"
    for item in derived:
        name = item["destination"]
        base = root / item["source"]
        path = root / name
        require(base.stat().st_mode == path.stat().st_mode, f"derived mode drift: {name}")
        rel = name.removeprefix(item["project"] + "/")
        before, after = source_bytes(base), source_bytes(path)
        require(before.endswith(b"\n") and after.endswith(b"\n") and before != after,
                f"derived file requires a nonempty text diff: {name}")
        diff = difflib.diff_bytes(difflib.unified_diff, before.splitlines(True), after.splitlines(True),
                                  ("a/" + rel).encode(), ("b/" + rel).encode(), n=1)
        result[item["patch"]] = (b"".join(diff), 0o644)
    for name in overlays:
        result["overlay/" + name] = (source_bytes(root / name), int(inventory[name]["mode"], 8))
    result["manifest/files.json"] = (encoded(inventory), 0o644)
    if projects != load("projects"):
        result["manifest/projects.json"] = (encoded(projects), 0o644)
    return result


def export(files, write):
    changes = {}
    for name, (data, mode) in files.items():
        path = REPO / name
        require(path.resolve() == path, f"aliased export destination: {path}")
        if path.exists() and path.read_bytes() == data and bool(path.stat().st_mode & 0o100) == bool(mode & 0o100):
            continue
        require(len(data) <= 4 * 1024 * 1024 and not re.search(rb"-----BEGIN .*PRIVATE KEY-----", data),
                f"unsafe export: {name}")
        changes[name] = (data, mode)
    if changes:
        print("\n".join(sorted(changes)))
    else:
        print("No export changes.")
    if not write or not changes:
        return
    require(not git(REPO, "status", "--porcelain", "--untracked-files=all", "--", *changes),
            "export destinations contain local changes; review and save them first")
    for name, (data, mode) in changes.items():
        path = REPO / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--include", action="append", default=[], help="additional SDK-relative source path")
    parser.add_argument("--write", action="store_true", help="write reviewed changes (default previews paths)")
    args = parser.parse_args()
    try:
        root = REPO / "sdk/development"
        require(root.resolve() == root, "aliased development SDK")
        export(render(root, *snapshot(root, args.include)), args.write)
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
