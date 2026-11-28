"""What the statement scanner refuses and the Python 2 constructs it names, including the way other Pythons tokenise them (`analysis/python/statements.py`)."""

from __future__ import annotations

import tokenize

import pytest

from cordon_scanner.analysis.python.statements import PythonTwo, StatementScan


class _Kit:
    @staticmethod
    def token(kind: int, text: str, start: int) -> tokenize.TokenInfo:
        return tokenize.TokenInfo(kind, text, (1, start), (1, start + len(text)), "")


class TestUnfinishedText:
    @pytest.mark.parametrize(
        ("text", "why"),
        [
            ("x = (1,\n", "a bracket left open"),
            ('x = "abc', "a string left open"),
            ('x = """never closed\n', "a string left open"),
            ('x = f"{a', "an f-string field left open"),
        ],
    )
    def test_text_that_stops_inside_a_bracket_a_string_or_a_field_is_refused_by_name(
        self, text: str, why: str
    ) -> None:
        with pytest.raises(ValueError, match=why):
            StatementScan(text).run()

    def test_a_statement_that_runs_to_the_end_of_the_text_has_its_start_found(self) -> None:
        assert StatementScan("x = 1\ny = 2").run() == [0, 6]
        assert StatementScan("x = 1").statement_head(5) is None


class TestOtherTokenisers:
    def test_a_python_that_splits_the_not_equal_operator_into_two_touching_tokens_still_names_it(
        self,
    ) -> None:
        less = _Kit.token(tokenize.OP, "<", 0)
        more = _Kit.token(tokenize.OP, ">", 1)
        assert PythonTwo._at(more, less, False, 0, "a<>b") == "the <> operator"

    def test_two_separate_operators_are_not_the_old_operator(self) -> None:
        less = _Kit.token(tokenize.OP, "<", 0)
        more = _Kit.token(tokenize.OP, ">", 3)
        assert PythonTwo._at(more, less, False, 0, "a < > b") is None

    def test_a_python_that_splits_an_octal_literal_into_a_zero_and_digits_still_names_it(
        self,
    ) -> None:
        zero = _Kit.token(tokenize.NUMBER, "0", 0)
        digits = _Kit.token(tokenize.NUMBER, "777", 1)
        assert PythonTwo._at(digits, zero, False, 0, "0777") == "an octal literal written 0777"

    def test_a_zero_and_digits_with_a_gap_between_them_are_two_numbers(self) -> None:
        zero = _Kit.token(tokenize.NUMBER, "0", 0)
        digits = _Kit.token(tokenize.NUMBER, "777", 2)
        assert PythonTwo._at(digits, zero, False, 0, "0 777") is None
