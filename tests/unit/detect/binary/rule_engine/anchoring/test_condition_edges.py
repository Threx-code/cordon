"""Rule conditions at their edges: a value that is undefined when the rule runs (an occurrence past the last,
a shift by a negative count) makes its expression undefined and the test false, never an error or a wrong
number; and what a rule cannot mean -- a constant that overflows or divides by zero, `$` outside a loop, a loop
over a range or list with two variables, an identifier that names nothing -- is refused when it is compiled."""

from __future__ import annotations

import pytest

from cordon_scanner.detect.binary.rule_engine.lang import RuleError, Rules

DATA = b"a.b.a"
STRINGS = 'strings: $a = "a" $b = "b"'


class Conditions:
    """Helpers for test_condition_edges.py: one condition as a rule over DATA."""

    @staticmethod
    def rule(condition: str) -> str:
        # Both strings mentioned, so neither is refused as unused; `or true` leaves the answer to `condition`.
        return f"rule r {{ {STRINGS} condition: ({condition}) and ($a or $b or true) }}"

    @staticmethod
    def holds(condition: str, externals: dict[str, object] | None = None) -> bool:
        return bool(Rules.compile(Conditions.rule(condition), externals).match(DATA, timeout=20))


class TestUndefinedValuesMakeATestFalse:
    @pytest.mark.parametrize(
        ("condition", "expected"),
        [
            ("(1 << 64) == 0 and (1 >> 64) == 0", True),
            ("(#a << 64) == 0 and (#a >> 64) == 0", True),
            ("(1 << (#b - 2)) == 0", False),
            ("(8 >> (#b - 2)) == 0", False),
            ("$a in (0..@a[9])", False),
            ("$a in (1..4)", True),
            ("#a in (0..@a[9]) == 0", False),
            ("#a in (1..4) == 1", True),
            ("@a[9] + 1 == 1", False),
            ("1 + @a[9] == 1", False),
            ("-#a == -2", True),
            ("-@a[9] == 0", False),
            ("~#a == -3", True),
            ("~@a[9] == 0", False),
            ("#a == @a[9]", False),
            ("50% of them", True),
            ("@a[9] of them", False),
            ("0 of ($b)", False),
            ("none of ($b)", False),
            ("any of them at @a[9]", False),
            ("any of ($a, $b) at 2", True),
            ("for any of ($a, $b) : ($ at 2)", True),
            ("for all of ($a, $b) : ($ at 0)", False),
            ("for any i in (1..@a[9]) : (i == 2)", False),
        ],
    )
    def test_each_condition_answers_as_the_reference_does(
        self, condition: str, expected: bool
    ) -> None:
        assert Conditions.holds(condition) is expected

    def test_a_string_external_is_compared_as_bytes(self) -> None:
        assert Conditions.holds('name == "x"', {"name": "x"})


class TestWhatARuleCannotMeanIsRefused:
    @pytest.mark.parametrize(
        ("condition", "reason"),
        [
            ("-(-9223372036854775807 - 1) == 0", "overflow"),
            ("1 \\ 0 == 0", "division by zero"),
            ("(1 << -1) == 0", "negative shift"),
            ("$ at 0", "undefined string"),
            ("for any i, j in (1..2) : (i == j)", "one variable"),
            ("for any i, j in (1, 2) : (i == j)", "one variable"),
            ('for any i in (1, "a") : (i == 1)', "integers, or strings"),
            ("nosuch.field == 1", "undefined identifier"),
            ('-"a" == 1', "-"),
            ('"a" matches /a/ and 1 matches /a/', "matches needs a string"),
            ("for any i in (3..1) : (i == 2)", "lower bound is above"),
        ],
    )
    def test_each_is_a_rule_error(self, condition: str, reason: str) -> None:
        with pytest.raises(RuleError, match=reason):
            Rules.compile(Conditions.rule(condition))
