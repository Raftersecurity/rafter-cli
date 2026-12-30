"""Every change to a file that is not rafter's alone. Twin of node/src/utils/user-file.ts.

A copy of what was there goes to ~/.rafter/backups first, and the new content
is renamed into place, so the file holds the old bytes or the new ones.
"""
from __future__ import annotations

import errno
import hashlib
import os
import re
import secrets
import stat
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

KEEP = 10
#: The names rafter gives its copies; nothing else in the directory is deleted.
_COPY_NAME = re.compile(r"^\d{8}T\d{6}\.\d{6}Z-[0-9a-f]{6}$")
_quiet = False
_last_stamp = 0


class LeftAlone(RuntimeError):
    """The file was not changed; the message names it and says why."""

    def __init__(self, message: str, errno: int | None = None):
        super().__init__(message)
        self.errno = errno


def set_quiet(quiet: bool) -> None:
    global _quiet
    _quiet = quiet


def note(line: str) -> None:
    """To stderr: a hook's stdout is read by the agent."""
    if not _quiet:
        print(line, file=sys.stderr)


def backups_root() -> Path:
    return Path.home() / ".rafter" / "backups"


def copies_dir(original: str) -> Path:
    """Where the copies of the file at ``original`` (a resolved path) are."""
    flat = re.sub(r"[^A-Za-z0-9._-]+", "_", original).strip("_")[-120:]
    digest = hashlib.sha256(original.encode("utf-8", "surrogateescape")).hexdigest()[:12]
    return backups_root() / f"{flat}-{digest}"


def _as_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _give_to_home_owner(path: Path) -> None:
    """Under sudo, what rafter keeps in the home directory stays its owner's,
    so that a later run without sudo can still keep copies."""
    if _as_root():
        owner = os.stat(Path.home())
        os.chown(path, owner.st_uid, owner.st_gid, follow_symlinks=False)


def _private_dir(directory: Path) -> None:
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.is_symlink():
        raise OSError(f"{directory} is a symbolic link")
    os.chmod(directory, 0o700)
    _give_to_home_owner(directory)


def _stamp() -> str:
    """The time in microseconds, later for each call: the names sort by age,
    also where the clock moves in coarse steps."""
    global _last_stamp
    _last_stamp = max(time.time_ns() // 1000, _last_stamp + 1)
    when = datetime.fromtimestamp(_last_stamp // 1_000_000, timezone.utc)
    return f"{when:%Y%m%dT%H%M%S}.{_last_stamp % 1_000_000:06d}Z"


def keep_copy(path: str | os.PathLike, content: bytes) -> Path:
    """Copy ``content``, as it is at ``path``."""
    try:
        return _keep_copy(path, content)
    except OSError as e:
        raise LeftAlone(
            f"Left {path} unchanged: no copy of it could be kept in {backups_root()} ({e.strerror or e})."
        ) from None


def _keep_copy(path: str | os.PathLike, content: bytes) -> Path:
    original = os.path.realpath(path)
    directory = copies_dir(original)
    _private_dir(backups_root().parent)
    _private_dir(backups_root())
    _private_dir(directory)
    index = directory / "original-path"
    if not index.is_symlink():
        index.write_bytes(original.encode("utf-8", "surrogateescape") + b"\n")
        os.chmod(index, 0o600)
        _give_to_home_owner(index)
    copy = directory / f"{_stamp()}-{secrets.token_hex(3)}"
    fd = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(content)
        _give_to_home_owner(copy)
    except OSError:
        copy.unlink(missing_ok=True)
        raise
    # The copy just made stays even when a clock set back makes it look the oldest.
    others = sorted(p for p in directory.iterdir() if _COPY_NAME.match(p.name) and not p.is_symlink() and p != copy)
    for old in others[:-(KEEP - 1)]:
        try:
            old.unlink()
        except OSError:
            pass  # another run removed it
    return copy


def _boundary(path: Path) -> Path | None:
    """The project a link at ``path`` must not lead out of: a repository can
    hold a link that aims a write at ~/.bashrc. Links under the home directory
    that are in no project are the user's own and are followed."""
    home = Path(os.path.realpath(Path.home()))
    for parent in path.parents:
        if (parent / ".git").exists():
            return None if Path(os.path.realpath(parent)) == home else parent
    cwd = Path.cwd()
    return cwd if Path(os.path.realpath(cwd)) != home and cwd in path.parents else None


def _target(path: Path) -> Path:
    """The file to write: what a link at ``path`` leads to, so the link stays."""
    lexical = Path(os.path.abspath(path))
    real = Path(os.path.realpath(lexical))
    if real != lexical:
        boundary = _boundary(lexical)
        if boundary is not None:
            inside = Path(os.path.realpath(boundary))
            if inside not in real.parents:
                raise LeftAlone(f"Left {path} unchanged: it is a link to {real}, outside {boundary}.")
    return real


def _read(path: Path, target: Path) -> bytes | None:
    try:
        return target.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as e:
        raise LeftAlone(f"Left {path} unchanged: it cannot be read ({e.strerror}).") from None


def write_user_file(path: str | os.PathLike, content: str | bytes, *, copy: bool = True, mode: int | None = None) -> bool:
    """Put ``content`` at ``path``. False when it already holds it.

    ``copy=False`` is for content rafter wrote itself. A new file gets the usual
    mode and an existing one keeps its own, unless ``mode`` says otherwise; the
    mode is set before any content is written.
    """
    path = Path(path)
    data = content.encode("utf-8", "surrogateescape") if isinstance(content, str) else content
    target = _target(path)
    old = _read(path, target)
    if old == data:
        if mode is not None and stat.S_IMODE(target.stat().st_mode) != mode:
            os.chmod(target, mode)
        return False
    before = None
    if old is not None:
        before = target.stat()
        if not before.st_mode & 0o222:
            raise LeftAlone(f"Left {path} unchanged: it is read-only.", errno.EACCES)
        if mode is None:
            mode = stat.S_IMODE(before.st_mode)
    saved = keep_copy(path, old) if old is not None and copy else None
    tmp = target.parent / f".{target.name}.{secrets.token_hex(6)}.tmp"
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(tmp, "xb") as f:
            if before is not None and _as_root():
                os.chown(tmp, before.st_uid, before.st_gid)
            if mode is not None:
                os.chmod(tmp, mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, target)
    except OSError as e:
        raise LeftAlone(f"Left {path} unchanged: it could not be written ({e.strerror or e}).", e.errno) from None
    finally:
        tmp.unlink(missing_ok=True)
    if saved:
        note(f"Changed {path}; the previous copy is {saved}")
    return True


def remove_user_file(path: str | os.PathLike, *, copy: bool = True) -> None:
    """Delete ``path``. A link is removed, not what it leads to."""
    path = Path(path)
    if not path.is_symlink() and not path.exists():
        return
    if path.is_file() and not path.stat().st_mode & 0o222:
        raise LeftAlone(f"Left {path} in place: it is read-only.", errno.EACCES)
    saved = None
    if copy and path.is_file():
        saved = keep_copy(path, _read(path, _target(path)) or b"")
    try:
        path.unlink()
    except OSError as e:
        raise LeftAlone(f"Left {path} in place: it could not be removed ({e.strerror or e}).") from None
    if saved:
        note(f"Removed {path}; the previous copy is {saved}")
