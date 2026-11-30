"""No source file, test, script or document cites a person's ruling: comments and docstrings state what the code
does and why, never who decided it. The words a package's, a repository's or a key's owner are about the thing
read and are not matched."""

from __future__ import annotations

import re
import subprocess
from typing import ClassVar

from support import ROOT


class OwnerReferences:
    """Lines that cite the project's owner, read from the files git tracks."""

    #: A ruling, a decision or a dated remark attributed to the owner. A package, repository, key or file owner is
    #: written another way (`owner/repo`, `the owner of`, `code-owner rules`) and does not match.
    PATTERN: ClassVar[re.Pattern[str]] = re.compile(
        r"(?<![Cc]ode-)\b[Oo]wner(?:'s)?\s+(?:rule|decision|ruling|call|approved|approval|asked|said|wants|fail-closed|direction"
        r"|choice|order|instruction|directive|exception|no-caps|strict rule|accepted)\b"
        r"|\b[Oo]wner,?\s+(?:20\d\d-\d\d|\d{1,2}\s+[A-Z][a-z]{2}\b|\d\d-\d\d\b)"
        r"|\bthe owner (?:said|asked|ruled|decided|wants|approved|chose|confirmed|accepted)"
        r"|\b(?:per|by) the owner's\b|\breviewed by the owner\b|\(the owner's,"
    )
    PLACES: ClassVar[tuple[str, ...]] = (
        "src",
        "tests",
        "scripts",
        "bench",
        "docs",
        "tutorials",
        "*.md",
    )
    #: This file names the words it looks for.
    SELF: ClassVar[str] = "tests/unit/repository/documentation/test_no_owner_references.py"

    @classmethod
    def found(cls) -> list[str]:
        tracked = subprocess.run(
            ["git", "ls-files", *cls.PLACES], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout.split()
        out = []
        for name in tracked:
            if name == cls.SELF or name.startswith("reviews/"):
                continue
            try:
                text = (ROOT / name).read_text(encoding="utf-8")
            except (UnicodeDecodeError, IsADirectoryError, FileNotFoundError):
                continue
            out += [
                f"{name}:{n}"
                for n, line in enumerate(text.split("\n"), 1)
                if cls.PATTERN.search(line)
            ]
        return out


class TestNoOwnerReferences:
    def test_no_tracked_file_cites_the_owner(self) -> None:
        assert OwnerReferences.found() == []

    def test_the_words_about_a_thing_read_are_not_matched(self) -> None:
        for line in (
            "the owner of the key",
            "code-owner rules and branch protection",
            "`(owner, repo)` of a github.com address",
            "a file with the owner execute bit",
            "notify the owner",
            'an action published by an owner called "."',
        ):
            assert not OwnerReferences.PATTERN.search(line), line

    def test_a_ruling_attributed_to_the_owner_is_matched(self) -> None:
        for line in (
            "(owner's rule).",
            "the owner's decision is worded",
            "(owner, 2026-11-14)",
            "(owner, 4 Nov: a week)",
            "(owner 11-07)",
            "the owner said so",
        ):
            assert OwnerReferences.PATTERN.search(line), line
