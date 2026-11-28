"""The patterns that validate a name or address a fix request carries take time in proportion to its length.

A fix request's package name reaches these validators from outside; a pattern that backtracks exponentially stalls the
service on a name a few dozen characters long, and one that backtracks quadratically stalls it on a long one. Each is run on
the input that is worst for it, a long run that nearly matches and ends in a character that makes it fail, at a short length
(where an exponential pattern is already slow) and at a long one (where a quadratic pattern is)."""

from __future__ import annotations

import re
import time
from typing import ClassVar

import pytest

from cordon_scanner.cloud.fix_builders.composer import NAME as COMPOSER_BUILDER_NAME
from cordon_scanner.cloud.fix_builders.infra.oci import REPOSITORY
from cordon_scanner.cloud.fix_writers.composer import ComposerWriter
from cordon_scanner.cloud.fix_writers.cran import SUBDIR
from cordon_scanner.cloud.fix_writers.infra.image import ImageWriter
from cordon_scanner.ecosystems.packages.nix import FlakeRef

BUDGET = 0.25
SHORT = 26
LONG = 60000


class Hostile:
    #: (label, compiled pattern, how it is applied, the run that repeats, what ends the input, what starts it)
    CASES: tuple[tuple[str, re.Pattern[str], str, str, str, str], ...] = (
        ("composer writer name", ComposerWriter.NAME, "match", "a", "!", ""),
        ("composer builder name", COMPOSER_BUILDER_NAME, "match", "a", "!", ""),
        ("oci repository", REPOSITORY, "match", "a", "!", ""),
        ("oci repository with a path", REPOSITORY, "match", "a/", "!", ""),
        ("cran subdir", SUBDIR, "search", "a/", "!", ""),
        ("image name", ImageWriter.NAME, "search", "a-", "!", ""),
        ("flake forge archive", FlakeRef.FORGE_ARCHIVE, "match", "a/", "x", "https://h/"),
    )

    @classmethod
    def inputs(cls, length: int) -> list[tuple[str, re.Pattern[str], str, str]]:
        return [
            (f"{label} x{length}", pattern, how, head + run * length + tail)
            for label, pattern, how, run, tail, head in cls.CASES
        ]


class TestEachValidatorTakesLinearTime:
    @pytest.mark.parametrize(
        ("label", "pattern", "how", "text"),
        Hostile.inputs(SHORT) + Hostile.inputs(LONG),
        ids=[c[0] for c in Hostile.inputs(SHORT) + Hostile.inputs(LONG)],
    )
    def test_the_worst_input_is_refused_at_once(
        self, label: str, pattern: re.Pattern[str], how: str, text: str
    ) -> None:
        started = time.perf_counter()
        result = getattr(pattern, how)(text)
        elapsed = time.perf_counter() - started
        assert result is None, label
        assert elapsed < BUDGET, f"{label}: {elapsed:.2f}s on {len(text)} characters"


class TestTheFixRequestCapsTheNameBeforeAnyPatternReadsIt:
    OPTIONS: ClassVar[dict[str, object]] = {
        "ecosystem": "composer",
        "name": "",
        "from_version": "1.0.0",
        "to_version": "1.0.1",
        "branch": "cordon/fix-x",
        "commit_message": "Update",
        "payload": {},
    }

    def test_a_name_past_the_longest_any_registry_allows_is_refused_at_once(self) -> None:
        from cordon_scanner.cloud.fixer import FixRefused, FixSpec

        started = time.perf_counter()
        with pytest.raises(FixRefused, match="longer than any registry allows"):
            FixSpec.from_options({**self.OPTIONS, "name": "a" * 100_000})
        assert time.perf_counter() - started < BUDGET

    def test_the_name_that_stalled_a_pattern_is_refused_at_once(self) -> None:
        from cordon_scanner.cloud.fixer import FixRefused, FixSpec

        started = time.perf_counter()
        with pytest.raises(FixRefused):
            FixSpec.from_options({**self.OPTIONS, "name": "a" * 28 + "!"})
        assert time.perf_counter() - started < BUDGET
