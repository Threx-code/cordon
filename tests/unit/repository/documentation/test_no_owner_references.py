"""No source file, test, script or document cites a person's ruling: comments and docstrings state what the code
does and why, never who decided it. The words a package's, a repository's or a key's owner are about the thing
read and are not matched."""

from __future__ import annotations

import io
import re
import subprocess
import tokenize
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


class CommentWords:
    """The comments and docstrings of the tracked Python files of the source, the scripts and the bench, line by line."""

    PLACES: ClassVar[tuple[str, ...]] = ("src", "scripts", "bench")

    @classmethod
    def lines(cls) -> list[tuple[str, int, str]]:
        tracked = subprocess.run(
            ["git", "ls-files", *cls.PLACES], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout.split()
        out: list[tuple[str, int, str]] = []
        for name in tracked:
            if not name.endswith(".py") or name.startswith("bench/results"):
                continue
            try:
                text = (ROOT / name).read_text(encoding="utf-8")
                tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
            except (UnicodeDecodeError, tokenize.TokenError, SyntaxError):
                continue
            for token in tokens:
                comment = token.type == tokenize.COMMENT
                docstring = token.type == tokenize.STRING and token.string.lstrip(
                    "rbuRBUfF"
                ).startswith(('"""', "'''"))
                if comment or docstring:
                    out += [
                        (name, token.start[0] + offset, line)
                        for offset, line in enumerate(token.string.split("\n"))
                    ]
        return out


class TeamReferences:
    """A comment says what the code does and why, never which team or person decided it."""

    PATTERN: ClassVar[re.Pattern[str]] = re.compile(
        r"\b(?:cordon|package|backend|frontend|log-monitor)-(?:\d+|[a-z]\d|eb|f6|de|bc|db|b7|c4|7d)\b"
        r"|\b(?:the lead|lead's|the lead's)\b|\bdata-and-measurement team\b"
    )

    @classmethod
    def found(cls) -> list[str]:
        return [f"{name}:{n}" for name, n, line in CommentWords.lines() if cls.PATTERN.search(line)]


class HistoryDates:
    """A comment does not date its own history ("measured 2026-10-31", "found on 5 Nov"): what it says is true now or the
    comment is wrong. A date that is DATA stays: a protocol version, a format example, a file name, the day an event in the
    data happened. Those are named here, each with the text it is."""

    MONTHS: ClassVar[str] = "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec"
    PATTERN: ClassVar[re.Pattern[str]] = re.compile(
        rf"\b20\d\d-\d\d-\d\d\b|\b\d{{1,2}} (?:{MONTHS})[a-z]*\b|\b1[01]-[0-3]\d\b"
    )
    #: file -> the dates it holds as data.
    DATA: ClassVar[dict[str, frozenset[str]]] = {
        "bench/suites/timesplit.py": frozenset({"2026-10-09"}),
        "bench/tools/image_agreement.py": frozenset({"2026-10-07"}),
        "bench/tools/miss_clusters.py": frozenset({"2026-10-07"}),
        "bench/tools/parse_agreement.py": frozenset({"2026-10-07"}),
        "src/cordon_sandbox/canaries.py": frozenset({"2000-01-01"}),
        "src/cordon_scanner/detect/infra/config_files.py": frozenset({"2026-09-21"}),
        "src/cordon_scanner/engine/pipeline/history.py": frozenset({"2026-06-17"}),
        "src/cordon_scanner/intel/advisories/exploited.py": frozenset({"2026-09-30"}),
        "src/cordon_scanner/intel/advisories/upstream/cocoapods.py": frozenset({"2024-11-12"}),
        "src/cordon_scanner/intel/malware/datadog_malware.py": frozenset({"2026-10-09"}),
        "src/cordon_scanner/intel/registries/record_sources/cocoapods.py": frozenset(
            {"2015-01-09"}
        ),
        "src/cordon_scanner/intel/registries/release_history.py": frozenset({"2026-06-17"}),
        "src/cordon_scanner/mcp/__init__.py": frozenset(
            {"2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}
        ),
        "src/cordon_scanner/mcp/brand.py": frozenset({"2025-11-25"}),
        "src/cordon_scanner/mcp/server.py": frozenset({"2026-07-28", "2025-11-25", "2025-03-26"}),
    }

    @classmethod
    def found(cls) -> list[str]:
        out = []
        for name, n, line in CommentWords.lines():
            for match in cls.PATTERN.finditer(line):
                if match.group(0) not in cls.DATA.get(name, frozenset()):
                    out.append(f"{name}:{n}: {match.group(0)}")
        return out


class TestNoTeamNamesOrHistoryDatesInComments:
    def test_no_comment_names_a_team_or_a_person_who_decided(self) -> None:
        assert TeamReferences.found() == []

    def test_no_comment_dates_its_own_history(self) -> None:
        assert HistoryDates.found() == []

    def test_the_words_it_looks_for_are_matched_and_the_words_about_a_thing_are_not(self) -> None:
        for line in (
            "(cordon-47, 2026-11-07)",
            "package-37's gate",
            "the lead decided",
            "(backend-eb)",
            "lead's grading",
        ):
            assert TeamReferences.PATTERN.search(line), line
        for line in (
            "cordon-scanner is the package",
            "a lead time of four days",
            "package-lock.json",
            "the scanner's own lead",
        ):
            assert not TeamReferences.PATTERN.search(line), line
        for line in ("(measured 2026-10-31)", "found on 5 Nov", "(review 11-09)", "on 14 November"):
            assert HistoryDates.PATTERN.search(line), line
        for line in ("Julia 1.11", "PYSEC-2011-28", "version 2025", "a 4 MB model"):
            assert not HistoryDates.PATTERN.search(line), line

    def test_every_date_kept_as_data_is_still_there(self) -> None:
        present = {
            (name, match.group(0))
            for name, _, line in CommentWords.lines()
            for match in HistoryDates.PATTERN.finditer(line)
        }
        stale = [
            f"{name}: {date}"
            for name, dates in HistoryDates.DATA.items()
            for date in sorted(dates)
            if (name, date) not in present
        ]
        assert stale == []
