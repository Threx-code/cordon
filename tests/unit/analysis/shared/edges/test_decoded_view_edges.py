"""Decoded views of text that stops early, holds an escape no reader accepts, or nests f-strings.

Code-only fixtures: names, paths and calls, nothing that runs."""

from __future__ import annotations

import pytest

from cordon_scanner.analysis.shared.decoded_view import DecodedView, _FString, _Python
from cordon_scanner.analysis.shared.deobfuscator import Deobfuscator


class TestSegments:
    def test_each_respelt_piece_maps_its_view_span_to_its_raw_span(self) -> None:
        view = DecodedView.of("p = '\\x2e'\n", "python")
        assert view.text == "p = '.'\n"
        assert view.segments == [(4, 7, 4, 10)]
        assert view.to_raw(5, 6) == (4, 10)


class TestSplittingAnFString:
    def test_a_literal_with_no_f_prefix_is_not_one(self) -> None:
        assert _FString.split("'abc'") is None

    def test_a_source_that_does_not_end_in_its_quote_is_not_one(self) -> None:
        assert _FString.split("f'abc") is None

    def test_an_unclosed_field_is_not_one(self) -> None:
        assert _FString.split("f'a{b'") is None

    def test_a_quote_and_an_escape_inside_a_field_stay_in_the_field(self) -> None:
        source = "f\"{x['a\\\\b']}\""
        assert _FString.split(source) == ("f", '"', [("field", "{x['a\\\\b']}")])

    def test_a_field_between_literals_splits_in_order(self) -> None:
        assert _FString.split("f'a{b}c'") == (
            "f",
            "'",
            [("lit", "a"), ("field", "{b}"), ("lit", "c")],
        )


class TestDecodingAnFString:
    def test_an_f_string_with_no_escape_has_nothing_to_respell(self) -> None:
        assert _FString.decoded("'abc'") is None
        assert _FString.decoded("f'abc{x}'") is None

    def test_a_raw_f_string_is_left_as_written(self) -> None:
        assert _FString.decoded("rf'\\x41{x}'") is None

    def test_an_escape_python_refuses_leaves_the_literal_as_written(self) -> None:
        assert _FString.decoded("f'\\xZZ{x}'") is None

    def test_a_bytes_style_prefix_is_read_as_latin_1(self) -> None:
        assert _FString.decoded("bf'\\x41'") == "bf'A'"

    def test_literal_parts_are_decoded_and_fields_kept(self) -> None:
        assert _FString.decoded("f'\\x41{x}\\x42'") == "f'A{x}B'"


class TestAPythonViewOfBrokenText:
    def test_a_run_of_literals_still_open_where_the_tokens_stop_is_decoded(
        self,
    ) -> None:
        view = DecodedView.of("x = ('\\x41' ", "python")
        assert "'A'" in view.text
        assert view.partial

    def test_an_f_string_never_closed_leaves_the_rest_raw(self) -> None:
        view = DecodedView.of("x = f'{y", "python")
        assert view.text == "x = f'{y"
        assert view.partial

    def test_a_nested_f_string_is_one_literal(self) -> None:
        text = "y = f\"a{f'b{c}'}d\"\n"
        view = DecodedView.of(text, "python")
        assert view.text == text
        assert not view.partial

    def test_an_escape_python_refuses_stays_as_written_alone_or_in_a_run(self) -> None:
        for text in ("x = '\\xZZ'\n", "x = '\\xZZ' 'b'\n"):
            assert DecodedView.of(text, "python").text == text


class TestAScriptView:
    def test_a_template_never_closed_is_decoded_to_the_end(self) -> None:
        assert (
            DecodedView.of("const s = `a\\x41b", "javascript").text == "const s = `aAb"
        )

    def test_a_regex_never_closed_ends_at_its_line_and_the_next_literal_is_decoded(
        self,
    ) -> None:
        view = DecodedView.of('x = /abc\nvar s = "\\x41";', "javascript")
        assert view.text == 'x = /abc\nvar s = "A";'


class TestAGoView:
    def test_a_surrogate_code_point_is_not_a_character_and_stays_escaped(self) -> None:
        text = 's := "\\ud800"'
        assert DecodedView.of(text, "go").text == text

    def test_bytes_that_are_not_utf8_stay_escaped(self) -> None:
        text = 's := "\\xff"'
        assert DecodedView.of(text, "go").text == text

    def test_a_code_point_is_written_as_its_character(self) -> None:
        assert DecodedView.of('s := "\\u00e9\\x41"', "go").text == 's := "\u00e9A"'


class TestARecoveryThatRunsOutOfBudget:
    def test_a_view_over_budget_leaves_the_raw_result(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.analysis.shared.decoded_view import ViewOverBudget

        def over(text: str, language: str | None) -> tuple[str, ...]:
            raise ViewOverBudget("too big")

        monkeypatch.setattr(DecodedView, "readings", staticmethod(over))
        assert Deobfuscator.recover("var a = 1;", "javascript") is None

    def test_a_language_with_no_reversal_recovers_nothing(self) -> None:
        assert Deobfuscator.recover("var a = 1;", "python") is None
        assert Deobfuscator.recover("var a = 1;", None) is None


class TestRawPositions:
    def test_a_position_before_the_first_respelt_piece_is_its_own_raw_position(
        self,
    ) -> None:
        view = DecodedView.of("ab = '\\x41'\n", "python")
        assert view.to_raw(0, 2) == (0, 2)

    def test_a_position_after_the_last_piece_is_shifted_by_what_it_re_spelt(
        self,
    ) -> None:
        view = DecodedView.of("p = '\\x2e'\nq = 1\n", "python")
        assert view.to_raw(8, 9) == (11, 12)


class TestALongRunOfLiterals:
    def test_a_run_past_the_bound_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.analysis.shared.decoded_view import ViewOverBudget

        monkeypatch.setattr(DecodedView, "MAX_RUN", 2)
        with pytest.raises(ViewOverBudget, match="a run of more than 2 literals"):
            DecodedView.of("x = 'a' 'b' 'c'\n", "python")


class TestWritingAValueAsALiteralBody:
    def test_the_quote_and_the_backslash_are_escaped(self) -> None:
        assert _Python.body("a'b\\c", "'") == "a\\'b\\\\c"

    def test_a_line_break_is_escaped_in_a_single_quoted_literal_only(self) -> None:
        assert _Python.body("a\nb", "'") == "a\\nb"
        assert _Python.body("a\nb", "'''") == "a\nb"

    def test_an_unprintable_character_is_written_as_an_escape(self) -> None:
        assert _Python.body("a\x01b\tc", "'") == "a\\x01b\tc"
