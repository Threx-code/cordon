"""Edges of the text helpers: version dates, UTF-16 decoding, key-value lines and articles."""

from __future__ import annotations

import pytest

from cordon_scanner.foundation.text.confusion_versions import ConfusionVersions
from cordon_scanner.foundation.text.encoding import TextEncoding
from cordon_scanner.foundation.text.match_shape import MatchShape
from cordon_scanner.foundation.text.prose import Prose


class TestDatedMajor:
    @pytest.mark.parametrize("major", ["202606", "20261111", "199001", "210012"])
    def test_a_real_date_is_one(self, major: str) -> None:
        assert ConfusionVersions.dated(major) is True

    @pytest.mark.parametrize(
        "major",
        [
            "202613",
            "202600",
            "20260632",
            "20260600",
            "198912",
            "210101",
            "99999999",
            "12345",
        ],
    )
    def test_what_is_not_a_date_is_not_one(self, major: str) -> None:
        assert ConfusionVersions.dated(major) is False


class TestUtf16:
    def test_a_utf16_file_is_read_as_utf8(self) -> None:
        raw = "iex (iwr http://a.test)".encode("utf-16")
        assert TextEncoding.as_utf8(raw) == b"iex (iwr http://a.test)"

    def test_a_mark_followed_by_an_invalid_pair_leaves_the_bytes_alone(self) -> None:
        raw = b"\xff\xfe" + b"a\x00" + b"\x00\xd8" + b"b\x00"
        assert TextEncoding.as_utf8(raw) == raw

    def test_a_big_endian_mark_decodes_as_utf16(self) -> None:
        raw = b"\xfe\xff" + "hello".encode("utf-16-be")
        assert TextEncoding.decoded(raw, raw) == "hello"

    def test_a_utf8_mark_is_dropped_from_the_text(self) -> None:
        raw = b"\xef\xbb\xbfhello"
        assert TextEncoding.decoded(raw, raw) == "hello"

    def test_bytes_that_are_not_text_decode_with_replacement_characters(self) -> None:
        raw = b"ok \xff\xfe\xfa"
        assert TextEncoding.decoded(raw, raw).startswith("ok ")


class TestKeyValueShape:
    @pytest.mark.parametrize("line", ["name: value", "a.b-c/d: two words", "key: x y z"])
    def test_a_short_key_and_a_short_value_is_a_key_value_line(self, line: str) -> None:
        assert MatchShape.key_value(line) is True

    @pytest.mark.parametrize(
        "line",
        [
            "no colon here",
            ": value",
            "two words: value",
            "key: ",
            "key: one two three four five",
            "ke y: value",
            "a$b: value",
        ],
    )
    def test_anything_else_is_not(self, line: str) -> None:
        assert MatchShape.key_value(line) is False


class TestArticle:
    @pytest.mark.parametrize(
        ("word", "article"),
        [
            ("e", "an"),
            ("x", "a"),
            ("8", "a"),
            ("", "a"),
            ("o", "an"),
            ("apple", "an"),
            ("shell", "a"),
        ],
    )
    def test_a_word_too_short_to_judge_is_read_by_its_first_letter(
        self, word: str, article: str
    ) -> None:
        assert Prose.article(word) == article
