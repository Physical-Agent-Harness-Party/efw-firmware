#!/usr/bin/env python3
"""Reconstruct profile 06 in a new directory, or audit a clean reconstruction."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from archive import unpack

REPO = Path(__file__).resolve().parents[1]


def load(name):
    return json.loads((REPO / "manifest" / (name + ".json")).read_text())


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(stream):
    h = hashlib.sha256()
    for block in iter(lambda: stream.read(4 * 1024 * 1024), b""):
        h.update(block)
    return h.hexdigest()


def git(directory, *args):
    return subprocess.check_output(["git", "--no-optional-locks", "-C", directory, *args],
                                   env=git_env())


def git_env():
    # Do not honor an enclosing Git worktree/index, object replacement or external diff.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_ALLOW_PROTOCOL="file", GIT_LFS_SKIP_SMUDGE="1", PYTHONDONTWRITEBYTECODE="1",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    return env


def names(data):
    return {os.fsdecode(s) for s in data.split(b"\0") if s}


def cache_digest(base):
    # Public metadata only; no source packages are copied to this repository.
    tree = hashlib.sha256()
    count = 0
    for path in sorted(base.rglob("*")):
        require(not path.is_symlink(), f"unexpected cache symlink: {path}")
        if path.is_dir():
            continue
        require(path.is_file(), f"unexpected cache entry: {path}")
        with path.open("rb") as f:
            item = digest(f)
        tree.update(os.fsencode(path.relative_to(base)) + b"\0" + item.encode() + b"\n")
        count += 1
    return {"files": count, "sha256": tree.hexdigest()}


def layout(directory, leaves):
    """Reject extras outside the project checkouts (these paths have no parent Git index)."""
    groups = {}
    for leaf in leaves:
        head, _, tail = leaf.partition("/")
        groups.setdefault(head, set()).add(tail)
    actual = {child.name for child in directory.iterdir()}
    require(actual == set(groups), f"SDK layout drift in {directory}: {actual ^ set(groups)}")
    for head, tails in groups.items():
        if "" not in tails:
            child = directory / head
            require(child.resolve() == child, f"aliased directory: {child}")
            layout(child, tails)


def inspect_tree(root, development=False):
    root = root.resolve(strict=True)
    require((root / ".repo").resolve() == root / ".repo", "external .repo control directory")
    archive = load("archive")
    for name, sha in archive["metadata_sha256"].items():
        with (root / name).open("rb") as f:
            require(digest(f) == sha, f"metadata drift: {name}")
    for path, key in [(".repo/manifests", "manifest_commit"), (".repo/repo", "repo_commit")]:
        require(git(root / path, "rev-parse", "HEAD").decode().strip() == archive[key], path)
        require(not git(root / path, "diff", "--name-only", "HEAD"), f"modified control files: {path}")
    projects = load("projects")
    paths = {p["path"] for p in projects}
    require(sorted(paths) == sorted((root / ".repo/project.list").read_text().splitlines())
            and len(projects) == len(paths) == 65, "project list drift")
    links = load("linkfiles")
    generated = {"common", "output", "rockdev"} & {p.name for p in root.iterdir()} if development else set()
    layout(root, paths | generated | set(links) | {".repo", "README.md", "repo.sh", "使用说明.md"})
    for name, target in links.items():
        require(os.readlink(root / name) == target, f"link drift: {name}")
    tracked, added = set(), set()
    for p in projects:
        path = root / p["path"]
        control = root / ".repo/projects" / (p["path"] + ".git")
        require(control.resolve() == control and (path / ".git").resolve() == control,
                f"unexpected gitdir: {path}")
        require((control / "objects").resolve().is_relative_to(root / ".repo/project-objects"),
                f"external object directory: {path}")
        require(path.resolve() == path and git(path, "rev-parse", "--show-toplevel").decode().strip()
                == str(path), f"not a project checkout: {path}")
        for ref in ("HEAD", p["revision"]):
            require(git(path, "rev-parse", ref + "^{commit}").decode().strip() == p["commit"],
                    f"revision drift: {p['path']} {ref}")
        require(not git(path, "diff", "--cached", "--name-only", "-z"), f"staged edits: {path}")
        modified = names(git(path, "diff", "--no-ext-diff", "--name-only", "-z", "HEAD"))
        exclude_cache = ["--exclude=/dl/"] if p["path"] == "buildroot" else []
        if development:
            exclude_cache.append("--exclude-standard")
        extra = names(git(path, "ls-files", "--others", "-z", *exclude_cache))
        for item in extra:
            full = p["path"] + "/" + item
            if full.startswith("buildroot/dl/"):
                continue
            if full in links or (item.endswith("/") and full[:-1] in paths):
                continue
            added.add(full)
        tracked.update(p["path"] + "/" + item for item in modified)
    if not development:
        require(cache_digest(root / "buildroot/dl") == load("download-cache"), "vendor cache drift")
    return tracked, added


def verify(root, pristine=False):
    root = root.resolve(strict=True)
    files = {} if pristine else load("files")
    tracked, added = inspect_tree(root)
    changes = tracked | added
    require(changes == set(files), f"source path drift: {sorted(changes ^ set(files))[:30]}")
    for name, expected in files.items():
        path = root / name
        require(path.resolve() == path and path.is_file(), f"not a regular source: {name}")
        with path.open("rb") as f:
            require(digest(f) == expected["sha256"], f"source byte drift: {name}")
        require(oct(stat.S_IMODE(path.stat().st_mode)) == expected["mode"], f"mode drift: {name}")
    print(f"Verified 65 project refs, {len(load('linkfiles'))} links, {len(files)} curated paths: {root}",
          flush=True)


def copy_new(source, dest):
    require(dest.parent.resolve() == dest.parent and not os.path.lexists(dest), f"collision: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with source.open("rb") as src, dest.open("xb") as out:
        shutil.copyfileobj(src, out)
    # Git records only the executable bit. A collaborative checkout (umask
    # 0002) must produce the same SDK modes as one created under 0022.
    dest.chmod(0o755 if source.stat().st_mode & stat.S_IXUSR else 0o644)


def apply(root):
    for p in load("projects"):
        if "patch" in p:
            git(root / p["path"], "apply", str(REPO / p["patch"]))
    for d in load("derived"):
        copy_new(root / d["source"], root / d["destination"])
        git(root / d["project"], "apply", str(REPO / d["patch"]))
    for name in load("files"):
        source = REPO / "overlay" / name
        if source.is_file():
            require(source.resolve() == source, f"aliased overlay: {name}")
            copy_new(source, root / name)


def checkout(root):
    # Offline local sync, in the new extraction only. Never call build.sh.
    with tempfile.TemporaryDirectory(dir=root.parent, prefix=".repo-home-") as home:
        subprocess.run([".repo/repo/repo", "sync", "-l", "-j2"], cwd=root, check=True,
                       env={**git_env(), "HOME": home, "XDG_CONFIG_HOME": home, "TMPDIR": home})


def check_destination(destination):
    require(not os.path.lexists(destination), f"destination already exists: {destination}")
    parent = destination.absolute().parent
    require(parent.resolve(strict=True) == parent, "destination parent must not be aliased")
    for ancestor in (parent, *parent.parents):
        if ancestor == REPO and parent.is_relative_to(REPO / "sdk"):
            break
        require(not (ancestor / ".repo").exists() and not (ancestor / ".git").exists(),
                "destination must be outside existing source checkouts")


def replay(pristine, destination):
    pristine = pristine.resolve(strict=True)
    destination = destination.absolute()
    check_destination(destination)
    require(not destination.is_relative_to(pristine), "destination inside pristine tree")
    verify(pristine, pristine=True)
    destination.mkdir(mode=0o700)
    subprocess.run(["cp", "-a", "--reflink=auto", "--", str(pristine) + "/.", destination],
                   check=True)
    destination.chmod(0o700)
    verify(destination, pristine=True)
    apply(destination)
    verify(destination)


def prepare(archive, destination, keep):
    check_destination(destination)
    pin = load("archive")
    with archive.open("rb") as f:
        initial = os.fstat(f.fileno())
        require(stat.S_ISREG(initial.st_mode) and initial.st_size == pin["bytes"] and f.read(4) == b"BZh9",
                "wrong archive size or compression")
        f.seek(0)
        require(digest(f) == pin["sha256"], "wrong archive SHA-256")
        f.seek(0)
        with subprocess.Popen([shutil.which("lbzip2") or "bzip2", "-dc"], stdin=f,
                              stdout=subprocess.PIPE) as dec:
            try:
                root = unpack(dec.stdout, destination)
                while dec.stdout.read(1024 * 1024):
                    pass
            finally:
                dec.stdout.close()
            require(dec.wait() == 0, "decompression failed")
        require(os.fstat(f.fileno()).st_ctime_ns == initial.st_ctime_ns,
                "archive changed during preparation; refusing checkout")
    checkout(root)
    verify(root, pristine=True)
    if keep:
        work = root.parent / "profile-06"
        subprocess.run(["cp", "-a", "--reflink=auto", "--", root, work], check=True)
        root = work
    apply(root)
    verify(root)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prep = commands.add_parser("prepare")
    prep.add_argument("archive", type=Path)
    prep.add_argument("new_directory", type=Path)
    prep.add_argument("--keep-pristine", action="store_true")
    again = commands.add_parser("replay", help="apply current changes to a copy of a pristine SDK")
    again.add_argument("pristine", type=Path)
    again.add_argument("new_directory", type=Path)
    check = commands.add_parser("verify")
    check.add_argument("sdk", type=Path)
    check.add_argument("--pristine", action="store_true")
    args = parser.parse_args()
    if args.command in ("prepare", "replay"):
        # Private 0700 workspace; normalize mode bits inside it for byte/mode replay.
        old_mask = os.umask(0o022)
        try:
            if args.command == "prepare":
                prepare(args.archive, args.new_directory, args.keep_pristine)
            else:
                replay(args.pristine, args.new_directory)
        finally:
            os.umask(old_mask)
    else:
        verify(args.sdk, args.pristine)
