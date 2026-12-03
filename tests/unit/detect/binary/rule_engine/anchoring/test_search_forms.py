"""Strings searched in their less common forms: base64 and base64wide encodings whose alphabet holds regex
metacharacters and zero bytes, a case-folded regular expression's required run,
and text read wide, case-folded or xored. Each finds exactly where the encoded or transformed text is."""

from __future__ import annotations

import base64

import pytest

from cordon_scanner.detect.binary.rule_engine.lang import Rules


class Forms:
    """Helpers for test_search_forms.py: one string definition as a rule, and where it matched."""

    @staticmethod
    def starts(definition: str, data: bytes) -> list[int]:
        rules = Rules.compile(f"rule r {{ strings: $a = {definition} condition: $a }}")
        return [at for match in rules.match(data, timeout=20) for at, _, _ in match.strings]


class TestEncodedForms:
    TEXT = b"\xfb\xff?>~ program"

    def test_base64_with_metacharacters_in_its_alphabet_is_found(self) -> None:
        encoded = base64.b64encode(b"\xfb\xff?>~ program")
        assert b"+" in encoded or b"/" in encoded
        data = b"xx" + encoded + b"yy"
        assert Forms.starts('"\\xfb\\xff?>~ program" base64', data)

    def test_base64wide_is_found_with_its_zero_bytes(self) -> None:
        encoded = base64.b64encode(b"This program cannot")
        wide = bytes(b for c in encoded for b in (c, 0))
        assert Forms.starts('"This program cannot" base64wide', b".." + wide)


class TestTransformedText:
    @pytest.mark.parametrize(
        ("definition", "data", "expected"),
        [
            ('"hello" wide nocase', b"..H\0E\0L\0L\0O\0", [2]),
            ('"hello" ascii wide nocase', b"..HELLO", [2]),
            ('"hello" xor wide', bytes(b ^ 7 for b in b"h\0e\0l\0l\0o\0"), [0]),
            ('"hello" xor', bytes(b ^ 7 for b in b"..hello"), [2]),
            ("/hello[0-9]/ nocase", b"..HELLO7", [2]),
            ("/hello[0-9]/ nocase", b"..HELLO", []),
        ],
    )
    def test_each_form_is_found_where_it_is(
        self, definition: str, data: bytes, expected: list[int]
    ) -> None:
        assert Forms.starts(definition, data) == expected
