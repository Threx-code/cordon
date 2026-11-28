"""renv's hash of a package's DESCRIPTION, the `Hash` of a `renv.lock` entry, ported from `renv_hash_record`:

* the fields are Package, Version, Title, Author, Maintainer, Description, Depends, Imports, Suggests and LinkingTo,
  those of them that the DESCRIPTION has, sorted by name in the C locale;
* each is written `Name: value`, the lines joined with a newline, and every whitespace character removed;
* the hash is the MD5 of that text as `writeLines` writes it (with a trailing newline).

renv adds a package's `Remote*` fields when it came from a remote (a git host, r-universe); a CRAN DESCRIPTION has
none, and one that has any is not hashed here (`None`): which of them renv keeps depends on how it was installed."""

from __future__ import annotations

import hashlib
import re
from typing import ClassVar


class RenvHash:
    FIELDS: ClassVar[tuple[str, ...]] = (
        "Package",
        "Version",
        "Title",
        "Author",
        "Maintainer",
        "Description",
        "Depends",
        "Imports",
        "Suggests",
        "LinkingTo",
    )

    @staticmethod
    def parse(text: str) -> dict[str, str]:
        """The fields of the first record of a Debian-control-format file (DESCRIPTION): a field is `Name: value`,
        a line that starts with a space or a tab continues the one before, a blank line ends the record."""
        fields: dict[str, str] = {}
        last = ""
        for line in text.splitlines():
            if not line.strip():
                if fields:
                    break
                continue
            if line[0] in " \t":
                if last:
                    fields[last] += "\n" + line
                continue
            name, colon, value = line.partition(":")
            if colon and re.fullmatch(r"[A-Za-z0-9@/._-]+", name):
                last = name
                fields[name] = value.strip()
        return fields

    @classmethod
    def of(cls, description: str, remote: dict[str, str] | None = None) -> str | None:
        """The hash renv records for this DESCRIPTION. A package installed from a remote carries `Remote*` fields in its
        record (renv writes them into the lock entry and the installed DESCRIPTION), given here as `remote`; a
        DESCRIPTION that already holds some, with none given, is not hashed (None): which of them renv kept depends on
        how it was installed. `RemoteRef` is left out when it is `HEAD`, as renv does."""
        record = cls.parse(description)
        if remote is None and any(name.startswith("Remote") for name in record):
            return None
        record.update(remote or {})
        kept = [
            name
            for name in record
            if name.startswith("Remote") and not (name == "RemoteRef" and record[name] == "HEAD")
        ]
        names = sorted([*(name for name in cls.FIELDS if name in record), *kept])
        contents = "\n".join(f"{name}: {record[name]}" for name in names)
        contents = re.sub(r"\s", "", contents)
        return hashlib.md5((contents + "\n").encode("utf-8")).hexdigest()  # noqa: S324 - renv's own hash

    #: What ships with R itself: never a dependency a lock records.
    BASE: ClassVar[frozenset[str]] = frozenset(
        {
            "R",
            "base",
            "compiler",
            "datasets",
            "graphics",
            "grDevices",
            "grid",
            "methods",
            "parallel",
            "splines",
            "stats",
            "stats4",
            "tcltk",
            "tools",
            "utils",
        }
    )
    PACKAGE: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z][A-Za-z0-9.]{0,99}$")

    @classmethod
    def requirements(cls, description: str) -> list[str]:
        """The packages a release asks for: those named in `Depends`, `Imports` and `LinkingTo` (versions dropped), without R
        and the packages that ship with it, each once, sorted as renv writes them. A name that is not a package name raises."""
        record = cls.parse(description)
        found: set[str] = set()
        for field in ("Depends", "Imports", "LinkingTo"):
            for item in re.sub(r"\([^()]*\)", "", record.get(field, "")).split(","):
                name = item.strip()
                if not name:
                    continue
                if not cls.PACKAGE.match(name):
                    raise ValueError(f"{name!r} in {field} is not a package name")
                if name not in cls.BASE:
                    found.add(name)
        return sorted(found)
