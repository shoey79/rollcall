"""Owner-only files (security and performance review of 1.112.2, S-03).

Rollcall's data folder holds the agents' enrolment key and token hashes, saved settings with their passwords, device
inventories, usernames and security events. Files it writes are readable by its own user only (0600), folders
likewise (0700): set as each file is made, not after, and anything already there put right when the add-on starts."""
import os
import stat
from pathlib import Path

FILE, DIR = 0o600, 0o700


def write(path: Path, data: str | bytes) -> None:
    """Write a file whole and owner-only: to a temporary file made 0600 from the start, then moved into place in one
    step, so a reader sees the old file or the new one, never half of one, and never a moment readable by others."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    raw = data.encode() if isinstance(data, str) else data
    # O_BINARY: on Windows (only the tests run there) a file opened without it turns \n into \r\n as it's written
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), FILE)
    try:
        if hasattr(os, "fchmod"):  # not on Windows, which has no such modes anyway
            os.fchmod(fd, FILE)    # a .tmp left over from before keeps its old mode otherwise
        with os.fdopen(fd, "wb") as f:
            fd = -1
            f.write(raw)
    finally:
        if fd >= 0:
            os.close(fd)
    os.replace(tmp, path)


def tighten(folder: Path) -> int:
    """Make everything in a folder (and the folder) owner-only. Returns how many needed it. Links are left alone."""
    fixed = 0
    folder = Path(folder)
    if not folder.is_dir():
        return 0
    for root, dirs, files in os.walk(folder):
        for name, want in [(root, DIR)] + [(os.path.join(root, d), DIR) for d in dirs] + [(os.path.join(root, f), FILE) for f in files]:
            try:
                st = os.lstat(name)
                if stat.S_ISLNK(st.st_mode):
                    continue
                if stat.S_IMODE(st.st_mode) & 0o077:
                    os.chmod(name, stat.S_IMODE(st.st_mode) & ~0o077 & 0o7777 | (want & 0o700))
                    fixed += 1
            except OSError:
                pass
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
    return fixed
