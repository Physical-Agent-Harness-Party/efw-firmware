"""Stream the pinned vendor tar into a NEW, private directory; never follow a link to write."""
import os
from pathlib import Path, PurePosixPath
import shutil
import tarfile

TOP = "atk_dlrk3588_linux6.1"


def unpack(stream, destination):
    destination = Path(destination).resolve()
    destination.mkdir(mode=0o700, exist_ok=False)
    root = destination / TOP
    with tarfile.open(fileobj=stream, mode="r|", bufsize=1024 * 1024) as archive:
        for member in archive:
            name = PurePosixPath(member.name)
            if not name.parts or name.parts[0] != TOP or ".." in name.parts:
                raise ValueError(f"unexpected archive path: {name}")
            path = destination / name
            if path.parent.resolve() != path.parent or os.path.lexists(path):
                raise ValueError(f"aliased or duplicate archive path: {name}")
            if member.isdir():
                path.mkdir(mode=0o755)
            elif member.isreg():
                with archive.extractfile(member) as source, path.open("xb") as out:
                    shutil.copyfileobj(source, out, 1024 * 1024)
                path.chmod(0o755 if member.mode & 0o100 else 0o644)
            elif member.issym() or member.islnk():
                base = path.parent if member.issym() else destination
                target = base / member.linkname
                if os.path.isabs(member.linkname) or not target.resolve().is_relative_to(root):
                    raise ValueError(f"escaping link: {name}")
                if member.issym():
                    path.symlink_to(member.linkname)
                elif target.resolve() == target and target.is_file():
                    os.link(target, path)
                else:
                    raise ValueError(f"unsafe hard link: {name}")
            else:
                raise ValueError(f"unexpected archive member type: {name}")
    return root
