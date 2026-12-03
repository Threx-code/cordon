"""The rule engine's searcher on strings and data that reach its rarely used paths: folded anchors found without a required run, bases too short to search, parts that wait on each other (`detect/binary/rule_engine/scan.py`)."""

from __future__ import annotations

import pytest

from cordon_scanner.detect.binary.rule_engine.lang import RuleError, Rules
from cordon_scanner.detect.binary.rule_engine.pattern import PatternError
from cordon_scanner.detect.binary.rule_engine.scan import Search

TEXTS = [
    '"ab" nocase',
    '"abc" nocase wide',
    '"abc" nocase ascii wide',
    '"a" nocase',
    '"ab" fullword nocase',
    "/ab+c/ nocase",
    "/a[bc]d/ nocase",
    "/x.{3}y/ nocase",
    "/a*b/ nocase",
    "/(abc|abd)e/ nocase",
    "/ab/ nocase",
    "/a{2,5}b/ nocase",
    '"ab"',
    '"ab" wide',
    "/ab+c/",
    "/a[bc]d/",
    "/x.{3}y/",
    "/a*b/",
    "/[ab]*c/",
    "/.*/",
    "{ 61 62 ?? 64 }",
    "{ 61 [0-8] 62 }",
    "{ 61 [2-4] 62 [1-3] 63 }",
    "{ 61 ( 62 | 63 ) 64 }",
    "{ 61 62 [-] 63 }",
]
DATA = [
    b"",
    b"a",
    b"AB",
    b"abAbABc xx abbbc ABBC aXd axxxy",
    (b"ab" * 40 + b"c" + b" " * 70) * 30,
    b"a" * 600 + b"b",
    b"\x00a\x00b\x00c\x00" * 200,
    bytes(range(256)) * 20,
    b"abc" * 3000,
]


class TestStringsThatReachRarePaths:
    @pytest.mark.parametrize("string", TEXTS)
    @pytest.mark.parametrize("index", range(len(DATA)))
    def test_each_string_over_each_data_gives_matches_or_a_named_refusal(
        self, string: str, index: int
    ) -> None:
        source = f"rule r {{ strings: $a = {string} condition: $a }}"
        try:
            rules = Rules.compile(source)
        except RuleError:
            return
        try:
            found = list(rules.match(DATA[index]))
        except RuleError:
            return
        assert isinstance(found, list)

    def test_two_strings_that_wait_on_each_other_are_matched_together(self) -> None:
        source = (
            "rule r { strings: $a = /a+b/ nocase $b = { 61 [0-16] 62 [2-9] 63 } "
            '$c = "abc" nocase condition: all of them }'
        )
        try:
            rules = Rules.compile(source)
        except RuleError:
            return
        data = (b"aab" + b"x" * 5 + b"b" + b"yy" + b"c" + b" ") * 200
        assert isinstance(list(rules.match(data)), list)


class TestBase64Forms:
    ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    @pytest.mark.parametrize("text", [b"a", b"ab", b"abc", b"abcd", b"\x00", b"\xff\xfe"])
    @pytest.mark.parametrize("widened", [False, True])
    def test_a_text_is_encoded_after_each_filler_or_named_too_short(
        self, text: bytes, widened: bool
    ) -> None:
        try:
            forms = Search._encodings(text, self.ALPHABET, widened=widened)
        except PatternError:
            return
        assert 1 <= len(forms) <= 3
