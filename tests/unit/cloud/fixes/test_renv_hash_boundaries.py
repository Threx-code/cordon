"""renv's hash of a DESCRIPTION given the `Remote*` fields of an installed package: which of them are written into the text
that is hashed, worked out here from the rule rather than from the code."""

from __future__ import annotations

import hashlib

import pytest

from cordon_scanner.cloud.fix_builders.renv_hash import RenvHash

DESCRIPTION = "Package: pkg\nVersion: 1.0\nTitle: A Title\n"


class Expected:
    @staticmethod
    def md5(lines: list[str]) -> str:
        text = "".join("\n".join(lines).split()) + "\n"
        return hashlib.md5(text.encode()).hexdigest()  # noqa: S324 - renv's own hash


class TestRemoteFields:
    def test_a_remote_field_is_written_after_the_plain_ones_in_name_order(self) -> None:
        remote = {"RemoteUsername": "u", "RemoteType": "github"}
        expected = Expected.md5(
            [
                "Package: pkg",
                "RemoteType: github",
                "RemoteUsername: u",
                "Title: A Title",
                "Version: 1.0",
            ]
        )
        assert RenvHash.of(DESCRIPTION, remote) == expected

    def test_a_ref_of_head_is_left_out_and_any_other_ref_is_kept(self) -> None:
        plain = Expected.md5(
            ["Package: pkg", "RemoteType: github", "Title: A Title", "Version: 1.0"]
        )
        assert (
            RenvHash.of(DESCRIPTION, {"RemoteType": "github", "RemoteRef": "HEAD"})
            == plain
        )
        kept = Expected.md5(
            [
                "Package: pkg",
                "RemoteRef: main",
                "RemoteType: github",
                "Title: A Title",
                "Version: 1.0",
            ]
        )
        assert (
            RenvHash.of(DESCRIPTION, {"RemoteType": "github", "RemoteRef": "main"})
            == kept
        )

    def test_a_field_that_is_not_a_remote_one_is_not_added_from_the_given_fields(
        self,
    ) -> None:
        assert RenvHash.of(DESCRIPTION, {"Other": "x"}) == Expected.md5(
            ["Package: pkg", "Title: A Title", "Version: 1.0"]
        )

    def test_head_is_only_left_out_of_a_remote_ref(self) -> None:
        text = DESCRIPTION + "RemoteRefs: HEAD\n"
        assert RenvHash.of(text, {}) == Expected.md5(
            ["Package: pkg", "RemoteRefs: HEAD", "Title: A Title", "Version: 1.0"]
        )

    @pytest.mark.parametrize("value", ["HEAD", "main"])
    def test_a_description_that_already_has_remote_fields_is_hashed_only_when_they_are_given(
        self, value: str
    ) -> None:
        text = DESCRIPTION + f"RemoteRef: {value}\n"
        assert RenvHash.of(text) is None
        assert RenvHash.of(text, {}) is not None


class TestParsingADescription:
    def test_the_first_record_alone_is_read_and_blank_lines_before_it_are_skipped(
        self,
    ) -> None:
        assert RenvHash.parse(
            "\n \nPackage: a\nVersion: 1\n\nPackage: b\nVersion: 2\n"
        ) == {"Package": "a", "Version": "1"}

    def test_an_indented_line_continues_the_field_before_it_with_a_newline_and_one_before_any_field_is_dropped(
        self,
    ) -> None:
        text = " stray\nPackage: a\nDescription: first\n second\n\tthird\nTitle: t\n"
        assert RenvHash.parse(text) == {
            "Package": "a",
            "Description": "first\n second\n\tthird",
            "Title": "t",
        }

    @pytest.mark.parametrize("line", ["junk", "bad name: x", ": x", "a b"])
    def test_a_line_that_is_not_a_field_is_not_one(self, line: str) -> None:
        assert RenvHash.parse(f"Package: a\n{line}\nVersion: 1\n") == {
            "Package": "a",
            "Version": "1",
        }

    def test_a_field_name_may_hold_the_characters_a_description_uses(self) -> None:
        assert RenvHash.parse("Authors@R: x\nRemote/Type: y\nA.b_c-d: z\n") == {
            "Authors@R": "x",
            "Remote/Type": "y",
            "A.b_c-d": "z",
        }

    def test_a_value_is_stripped_and_may_hold_a_colon(self) -> None:
        assert RenvHash.parse("URL:   https://x.example/a  \n") == {
            "URL": "https://x.example/a"
        }
