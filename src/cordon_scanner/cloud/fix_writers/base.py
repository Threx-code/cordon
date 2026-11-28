"""The shape every ecosystem's fix writer has: what a fix to that ecosystem must carry, and how it is written into the files
a repository keeps its pins in. One class per ecosystem, in a module of its own, listed once in `FixWriters.TABLE`: a new
ecosystem is a new class and a row, never an edit inside a function.

A writer changes text it was given a reason to change and nothing else: only the one dependency's entries at the old
version, only in the files of that ecosystem, nothing executed. A repository that pins in a way only the ecosystem's own
tool may rewrite is refused with the command a person would run instead."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, Final

from cordon_scanner.cloud import JobRefused

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

#: Lockfiles and manifests are looked for this deep, never inside these.
MAX_DEPTH: Final = 4
SKIP_DIRS: Final = frozenset(
    {"node_modules", ".git", ".venv", "venv", "env", "__pycache__", "vendor", "dist", "build"}
)
MAX_FILES: Final = 200
SHA256: Final = re.compile(r"^[0-9a-f]{64}$")


class FixRefused(JobRefused):
    """This change cannot be made safely here; the message says what to do instead."""


class RepoFiles:
    """Looking for the files a writer edits: bounded in depth and count, never into a link or a vendored folder."""

    @staticmethod
    def find(
        repo: Path, names: tuple[str, ...], pattern: re.Pattern[str] | None = None
    ) -> list[Path]:
        found: list[Path] = []
        stack = [(repo, 0)]
        while stack and len(found) < MAX_FILES:
            directory, depth = stack.pop()
            try:
                entries = sorted(directory.iterdir())
            except OSError:
                continue
            for entry in entries:
                if entry.is_symlink():
                    continue  # never follow a link out of the clone
                if entry.is_dir():
                    if depth < MAX_DEPTH and entry.name not in SKIP_DIRS:
                        stack.append((entry, depth + 1))
                elif entry.name in names or (pattern is not None and pattern.match(entry.name)):
                    found.append(entry)
        return sorted(found)

    @staticmethod
    def read(path: Path) -> list[str]:
        """The file's lines with their own endings (CRLF stays CRLF)."""
        with path.open(encoding="utf-8", newline="") as handle:
            return handle.read().splitlines(keepends=True)

    @staticmethod
    def write(path: Path, lines: list[str]) -> None:
        with path.open("w", encoding="utf-8", newline="") as handle:
            handle.write("".join(lines))

    @staticmethod
    def put(path: Path, text: str) -> None:
        """`text` (read with its line endings as `\\n`) written back in the file's own: a file that uses `\\r\\n` for most of
        its lines stays so, one that does not is written with `\\n`."""
        try:
            raw = path.read_bytes()
        except OSError:
            raw = b""
        crlf = raw.count(b"\r\n")
        newline = "\r\n" if crlf and crlf * 2 >= raw.count(b"\n") else "\n"
        body = text.replace("\r\n", "\n").replace("\n", newline)
        with path.open("w", encoding="utf-8", newline="") as handle:
            handle.write(body)

    @staticmethod
    def ending(line: str) -> str:
        return "\r\n" if line.endswith("\r\n") else "\n"

    @staticmethod
    def dump_json(original: str, document: Any) -> str:
        """JSON written back with the file's own indentation, slashes as they were, and its trailing newline."""
        match = re.search(r"\n([ \t]+)\"", original)
        text = json.dumps(document, indent=match.group(1) if match else "    ", ensure_ascii=False)
        return text + ("\n" if original.endswith("\n") else "")


class FixWriter:
    def __init__(self, private_hosts: frozenset[str] = frozenset()) -> None:
        """`private_hosts`: the registries this runner is configured for, where a package that came from one may have
        its address."""
        self.private_hosts = private_hosts

    #: The scanner's ecosystem id this writer makes fixes for.
    ecosystem: ClassVar[str] = ""
    #: The package names this writer will write into a file.
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        """Refuses a fix whose payload is not exactly what the registry gives for that version."""
        raise NotImplementedError

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        """The files changed. Refuses, with what to do instead, when nothing here pins the dependency at the old
        version."""
        raise NotImplementedError
