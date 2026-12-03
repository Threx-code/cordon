"""Whether a cache file is this user's own, and closed to everyone else.

The caches Cordon keeps (the scan cache, the rule-file match and compile caches, the expander's spill directories)
refuse an entry another user could have written, and a key another user could read. On POSIX that is the owner and the
mode bits. Windows has neither `os.getuid` nor permission bits that mean anything (a file's `st_mode` there is 0o666
whatever its access list says), so there the file's own security descriptor answers (`WindowsAcl`).

These checks once deferred to the profile folder on Windows and called every path private. The cache folder follows
`CORDON_CACHE_DIR` and the profile `USERPROFILE`, so a shared folder another user could write was trusted, and with it
the keys that sign every cached result and pickled rule pack. Each check now takes the path; on Windows a check given
no path, or a descriptor it cannot read, is not private.
"""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from os import stat_result
    from pathlib import Path


class Ownership:
    """The questions the caches ask of a file: its stat on POSIX, its access list on Windows."""

    @staticmethod
    def windows() -> bool:
        return os.name == "nt"

    @staticmethod
    def mine(st: stat_result, path: Path | None = None) -> bool:
        """Owned by the user this process runs as (on Windows: closed to everyone but this user, as `private`)."""
        if Ownership.windows():
            return path is not None and Ownership._windows_private(path)
        return st.st_uid == os.getuid()

    @staticmethod
    def private(st: stat_result, path: Path | None = None) -> bool:
        """Mine, and nobody else can read or write it."""
        if Ownership.windows():
            return path is not None and Ownership._windows_private(path)
        return Ownership.mine(st) and not st.st_mode & 0o077

    @staticmethod
    def others_cannot_write(st: stat_result, path: Path | None = None) -> bool:
        """Mine, and nobody else can write it. On Windows the stricter question (nobody else has any access): an
        access list that lets another user into a cache folder is not one the caches should trust either."""
        if Ownership.windows():
            return path is not None and Ownership._windows_private(path)
        return Ownership.mine(st) and not st.st_mode & 0o022

    @staticmethod
    def make_private(directory: Path) -> bool:
        """Close a folder the caches made to everyone but this user: 0o700 on POSIX, a protected access list of this
        user and SYSTEM on Windows. Whether it was done."""
        if Ownership.windows():
            return Ownership._windows_make_private(directory)
        try:
            directory.chmod(0o700)
        except OSError:
            return False
        return True

    @staticmethod
    def _windows_private(path: Path) -> bool:  # pragma: no cover - only Windows runs this
        from cordon_scanner.foundation.files.windows_acl import WindowsAcl

        return WindowsAcl.private(path)

    @staticmethod
    def _windows_make_private(path: Path) -> bool:  # pragma: no cover - only Windows runs this
        from cordon_scanner.foundation.files.windows_acl import WindowsAcl

        return WindowsAcl.make_private(path)
