"""The block Cordon owns inside a file, between `cordon:begin` and `cordon:end`.

The begin marker records the version that wrote the block, a digest of what it wrote, and how the
file looked before (whether Cordon created it, whether it added a final newline), so that:

- a rerun replaces only the block, and leaves an unchanged block byte for byte as it was;
- a hand edit inside the block is noticed (its digest no longer matches) and reported, never
  silently overwritten;
- removing the block restores the file to exactly what it was before Cordon wrote it, and deletes a
  file Cordon created when nothing else was added to it.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import Enum
from typing import ClassVar


class Change(Enum):
    """What applying or removing a block does to a file."""

    CREATE = "create"
    ADD = "add"
    UPDATE = "update"
    UNCHANGED = "unchanged"
    EDITED_BY_HAND = "edited by hand"
    REMOVE = "remove"
    DELETE = "delete"
    ABSENT = "absent"


@dataclass(frozen=True, slots=True)
class Outcome:
    """The file's text after the change (None: the file is to be deleted) and what changed."""

    text: str | None
    change: Change


@dataclass(frozen=True, slots=True)
class _Found:
    start: int
    end: int
    version: str
    digest: str
    flags: frozenset[str]
    body: str


class ManagedBlock:
    """Writes, finds, updates and removes Cordon's block in one file, given its comment marker."""

    BEGIN = "cordon:begin"
    END = "cordon:end"
    CREATED = "created"
    NEWLINE_ADDED = "newline-added"
    NOTE = (
        "Written by `cordon-scanner integrate`. Change it with that command: an edit between these "
        "markers is reported on the next run, not overwritten."
    )

    #: Comment markers that need closing on the same line (`<!--` in Markdown).
    CLOSERS: ClassVar[dict[str, str]] = {"<!--": " -->"}

    def __init__(self, comment: str) -> None:
        self.comment = comment
        self.close = self.CLOSERS.get(comment, "")

    @staticmethod
    def digest(body: str) -> str:
        return hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]

    def wrap(self, body: str, version: str, flags: frozenset[str] = frozenset()) -> str:
        if not body.endswith("\n"):
            body += "\n"
        stamp = f"{self.comment} {self.BEGIN} version={version} sha256={self.digest(body)}"
        if flags:
            stamp += " " + ",".join(sorted(flags))
        c, close = self.comment, self.close
        return f"{stamp}{close}\n{c} {self.NOTE}{close}\n{body}{c} {self.END}{close}\n"

    def find(self, text: str) -> _Found | None:
        lines = text.splitlines(keepends=True)
        begin = f"{self.comment} {self.BEGIN} "
        end = f"{self.comment} {self.END}{self.close}"
        for start, line in enumerate(lines):
            if not line.startswith(begin):
                continue
            for stop in range(start + 1, len(lines)):
                if lines[stop].rstrip("\r\n") == end:
                    parts = [p for p in line.split()[2:] if p != self.close.strip()]
                    fields = dict(part.split("=", 1) for part in parts if "=" in part)
                    flags = frozenset(
                        flag for part in parts if "=" not in part for flag in part.split(",")
                    )
                    # The note line is Cordon's own and outside the digest.
                    body = "".join(lines[start + 2 : stop])
                    return _Found(
                        start,
                        stop,
                        fields.get("version", ""),
                        fields.get("sha256", ""),
                        flags,
                        body,
                    )
            return None
        return None

    def apply(
        self, existing: str | None, body: str, version: str, *, force: bool = False
    ) -> Outcome:
        if not body.endswith("\n"):
            body += "\n"
        if existing is None:
            return Outcome(self.wrap(body, version, frozenset({self.CREATED})), Change.CREATE)
        found = self.find(existing)
        if found is None:
            flags: set[str] = set()
            prefix = existing
            if existing and not existing.endswith("\n"):
                prefix += "\n"
                flags.add(self.NEWLINE_ADDED)
            return Outcome(prefix + self.wrap(body, version, frozenset(flags)), Change.ADD)
        if self.digest(found.body) != found.digest and not force:
            return Outcome(existing, Change.EDITED_BY_HAND)
        if found.body == body and found.version == version:
            return Outcome(existing, Change.UNCHANGED)
        lines = existing.splitlines(keepends=True)
        block = self.wrap(body, version, found.flags)
        return Outcome(
            "".join(lines[: found.start]) + block + "".join(lines[found.end + 1 :]), Change.UPDATE
        )

    def remove(self, existing: str | None) -> Outcome:
        if existing is None:
            return Outcome(None, Change.ABSENT)
        found = self.find(existing)
        if found is None:
            return Outcome(existing, Change.ABSENT)
        lines = existing.splitlines(keepends=True)
        rest = "".join(lines[: found.start]) + "".join(lines[found.end + 1 :])
        if self.CREATED in found.flags and rest == "":
            return Outcome(None, Change.DELETE)
        if self.NEWLINE_ADDED in found.flags and rest.endswith("\n"):
            rest = rest[:-1]
        return Outcome(rest, Change.REMOVE)


__all__ = ["Change", "ManagedBlock", "Outcome"]
