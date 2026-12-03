"""A copy of a package bundled inside another package, told apart from the original by its bytes.

A directory of the scanned tree that holds a `package.json` naming a package and a version (and is not an install under
`node_modules`) is a vendored copy of that package. Its digest is the sha256 over its files, each entered by the length and
the text of its path from the directory and the sha256 of its bytes, in path order, so no file name can pass for another
entry. The caller says what digest the original has for a package url: equal is `identical` (the copy is an occurrence of
the original), different is `modified` (the copy derives from it), and a package url the caller has no digest for is
`unknown`, never taken as identical. A copy some of whose files were not read is `partial` and is never compared.
"""

from __future__ import annotations

import hashlib
import os
import stat as stat_module
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar

from cordon_scanner.contracts.digests import ArtifactDigests
from cordon_scanner.foundation.formats.scanned_json import ScannedJson


@dataclass(frozen=True, slots=True)
class VendoredCopy:
    """One vendored copy: where it sits, which package it claims to be, its digest and how that compares with the original."""

    path: str
    purl: str
    digest: str
    state: str

    def to_dict(self) -> dict[str, Any]:
        """What the upload carries: the place, the package url and the digest, and `partial` when the digest covers part of the copy."""
        document: dict[str, Any] = {"path": self.path, "purl": self.purl, "digest": self.digest}
        if self.state == "partial":
            document["partial"] = True
        return document


class VendoredCopies:
    """Finds the vendored copies in a scan's tree."""

    STATES: ClassVar[tuple[str, ...]] = ("identical", "modified", "unknown", "partial")
    # Windows keeps no execute bit; there a file's mode comes from git's record of the checkout.
    NO_EXEC_BIT: ClassVar[bool] = os.name == "nt"
    MAX_FILES: ClassVar[int] = 5000
    MAX_BYTES: ClassVar[int] = 2 << 20
    #: Bytes read in all, and package directories considered: past either, what is left is said (`partial`), not read.
    MAX_TOTAL_BYTES: ClassVar[int] = 256 << 20
    MAX_CANDIDATES: ClassVar[int] = 1000
    MAX_NAME: ClassVar[int] = 214
    MAX_VERSION: ClassVar[int] = 64

    @classmethod
    def of(
        cls,
        files: Mapping[str, bytes],
        known: Mapping[str, str] | None = None,
        partial: frozenset[str] = frozenset(),
        modes: Mapping[str, str] | None = None,
    ) -> tuple[VendoredCopy, ...]:
        """The copies of the tree `files` (path to bytes), nearest the root first, each compared with `known` (purl to digest)."""
        shas = {path: hashlib.sha256(data).hexdigest() for path, data in files.items()}
        manifests = {
            path.rpartition("/")[0]: data
            for path, data in files.items()
            if path.rpartition("/")[2] == "package.json"
        }
        return cls._copies(shas, modes or {}, manifests, known or {}, partial)

    @classmethod
    def of_directory(
        cls,
        root: Path,
        known: Mapping[str, str] | None = None,
        recorded: Mapping[str, str] | None = None,
    ) -> tuple[VendoredCopy, ...]:
        """The copies in a directory tree: each file under a vendored package read once and kept as its digest, in one walk bounded
        in candidates, files, bytes per file and bytes in all.

        What cannot be read whole is said, never guessed: a file that cannot be read (denied, gone, locked by another process),
        one past a bound, a link or a Windows junction makes its package `partial`, and so does a file whose execute bit this
        platform cannot tell. Windows keeps no execute bit (`st_mode` says 755 only for .exe, .bat, .cmd and .com), so there the
        mode is git's record of the checkout, which the caller passes as `recorded` (path -> 755 or 644), and a file it does not
        record has no known mode."""
        from cordon_scanner.foundation.files.walk import Links

        recorded = dict(recorded or {}) if cls.NO_EXEC_BIT else {}
        files: list[tuple[str, Path]] = []
        candidates: set[str] = set()
        unread: set[str] = set()
        for here, dirs, names in os.walk(root):
            current = Path(here)
            kept = []
            for d in sorted(dirs):
                if d in ("node_modules", ".git"):
                    continue
                try:
                    linked = Links.is_link((current / d).lstat())
                except OSError:
                    linked = True
                if linked:
                    unread.add((current / d).relative_to(root).as_posix() + "/")
                    continue
                kept.append(d)
            dirs[:] = kept
            if current != root and "package.json" in names:
                if len(candidates) >= cls.MAX_CANDIDATES:
                    unread.add(current.relative_to(root).as_posix() + "/")
                    dirs[:] = []
                    continue
                candidates.add(current.relative_to(root).as_posix())
            rel = current.relative_to(root).as_posix()
            if current != root and cls._bases(rel + "/-", candidates):
                files.extend((f"{rel}/{n}", current / n) for n in sorted(names))
        shas: dict[str, str] = {}
        modes: dict[str, str] = {}
        manifests: dict[str, bytes] = {}
        total = 0
        # Each candidate's manifest first, so a bound reached later leaves the copy `partial`, never gone.
        files.sort(
            key=lambda item: (
                item[0].rpartition("/")[2] != "package.json"
                or item[0].rpartition("/")[0] not in candidates
            )
        )
        for key, path in files:
            read = cls._read(path)
            data = read[0] if read is not None else None
            if (
                read is None
                or data is None
                or len(shas) >= cls.MAX_FILES
                or total + len(data) > cls.MAX_TOTAL_BYTES
            ):
                unread.add(key)
                continue
            total += len(data)
            base, _, name = key.rpartition("/")
            if name == "package.json" and base in candidates:
                # The manifest names the package even when its mode is unknown: the copy is then `partial`, never gone.
                manifests[base] = data
            mode = recorded.get(key) if cls.NO_EXEC_BIT else cls._mode_of(read[1])
            if mode is None:
                unread.add(key)
                continue
            shas[key] = hashlib.sha256(data).hexdigest()
            modes[key] = mode
        partial = cls._owners(
            {k.rstrip("/") + ("/x" if k.endswith("/") else "") for k in unread}, set(manifests)
        )
        return cls._copies(shas, modes, manifests, known or {}, partial)

    @staticmethod
    def _bases(key: str, candidates: set[str]) -> list[str]:
        """The candidate package directories `key` sits under."""
        return [d for d in VendoredCopies._directories(key) if d in candidates]

    @classmethod
    def _read(cls, path: Path) -> tuple[bytes, os.stat_result] | None:
        """The bytes of a plain file no larger than `MAX_BYTES`, read once and checked to be the file that was examined; None
        for a link, a reparse point, anything larger, or anything that cannot be read."""
        from cordon_scanner.foundation.files.walk import Links

        try:
            before = path.lstat()
            if (
                Links.is_link(before)
                or not stat_module.S_ISREG(before.st_mode)
                or before.st_size > cls.MAX_BYTES
            ):
                return None
            with path.open("rb") as handle:
                after = os.fstat(handle.fileno())
                if not os.path.samestat(before, after):
                    return None
                data = handle.read(cls.MAX_BYTES + 1)
        except OSError:
            return None
        return (data, after) if len(data) <= cls.MAX_BYTES else None

    @staticmethod
    def _mode_of(st: os.stat_result) -> str:
        """`755` for a file with the owner execute bit, else `644`, from the stat of the file that was read."""
        return "755" if st.st_mode & 0o100 else "644"

    @classmethod
    def _copies(
        cls,
        shas: Mapping[str, str],
        modes: Mapping[str, str],
        manifests: Mapping[str, bytes],
        known: Mapping[str, str],
        partial: frozenset[str],
    ) -> tuple[VendoredCopy, ...]:
        """Each manifest that names a package, with the digest of the files under its directory (every file indexed once)."""
        named = {
            root: purl
            for root, data in manifests.items()
            if cls._vendored(root) and (purl := cls._purl(data)) is not None
        }
        entries: dict[str, list[tuple[str, str, str]]] = {root: [] for root in named}
        for path in sorted(shas):
            for root in cls._directories(path):
                if root in entries:
                    entries[root].append(
                        (path[len(root) + 1 :], modes.get(path, "644"), shas[path])
                    )
        found = []
        for root, purl in named.items():
            digest = cls._listing(entries[root])
            original = known.get(purl)
            state = (
                "partial"
                if root in partial or not all(cls._path_ok(p) for p, _, _ in entries[root])
                else "unknown"
                if original is None
                else "identical"
                if original == digest
                else "modified"
            )
            found.append(VendoredCopy(root, purl, digest, state))
        return tuple(sorted(found, key=lambda copy: (copy.path.count("/"), copy.path)))

    @staticmethod
    def _directories(path: str) -> list[str]:
        """Every directory a path sits in, from its own up to the first level."""
        parts = path.split("/")[:-1]
        return ["/".join(parts[: i + 1]) for i in range(len(parts))]

    @classmethod
    def _owners(cls, keys: set[str], roots: set[str]) -> frozenset[str]:
        return frozenset(root for key in keys for root in cls._directories(key) if root in roots)

    @classmethod
    def tree_digest(cls, files: Mapping[str, bytes], modes: Mapping[str, str] | None = None) -> str:
        """The digest of a package's own files, keyed by their path from the package root: equal to `digest` of a copy of the same
        files at any depth, and to `ArtifactDigests.of_tree` (the reference every registry release carries), so a vendored copy of a
        release is told identical to the release. `modes` gives `755` for a file with the owner execute bit, else `644`."""
        return cls._listing(
            [
                (path, (modes or {}).get(path, "644"), hashlib.sha256(data).hexdigest())
                for path, data in files.items()
            ]
        )

    @classmethod
    def digest(
        cls, files: Mapping[str, bytes], root: str, modes: Mapping[str, str] | None = None
    ) -> str:
        """The digest of the files under `root`, as `of` computes it."""
        return cls._listing(
            [
                (
                    path[len(root) + 1 :],
                    (modes or {}).get(path, "644"),
                    hashlib.sha256(data).hexdigest(),
                )
                for path, data in files.items()
                if path.startswith(root + "/")
            ]
        )

    @staticmethod
    def _listing(entries: list[tuple[str, str, str]]) -> str:
        """`ArtifactDigests.of_tree`'s listing from files already hashed: `<path> NUL <mode> NUL <sha256 hex> LF`, by the UTF-8 bytes of the path."""
        ordered = sorted(entries, key=lambda entry: entry[0].encode("utf-8"))
        listing = "".join(f"{path}\0{mode}\0{sha}\n" for path, mode, sha in ordered)
        return ArtifactDigests.of_bytes(listing.encode("utf-8"))

    @staticmethod
    def _path_ok(path: str) -> bool:
        """The path rule of the reference: not empty, not absolute, no backslash, no empty, `.` or `..` piece."""
        return (
            bool(path)
            and not path.startswith("/")
            and "\\" not in path
            and all(piece not in ("", ".", "..") for piece in path.split("/"))
        )

    @staticmethod
    def _vendored(root: str) -> bool:
        """A directory below the root of the tree that is not an install."""
        return bool(root) and "node_modules" not in root.split("/")

    @classmethod
    def _purl(cls, data: bytes) -> str | None:
        try:
            manifest = ScannedJson.loads(data)
        except ValueError:
            return None  # S2: a manifest that is not JSON names no package
        name = manifest.get("name") if isinstance(manifest, dict) else None
        version = manifest.get("version") if isinstance(manifest, dict) else None
        if not isinstance(name, str) or not isinstance(version, str):
            return None
        if not name or not version or len(name) > cls.MAX_NAME or len(version) > cls.MAX_VERSION:
            return None
        return f"pkg:npm/{urllib.parse.quote(name, safe='')}@{urllib.parse.quote(version, safe='')}"
