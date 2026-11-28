"""The small readers inside the string-array deobfuscator: literals, arrays, the checksum and wrappers."""

from __future__ import annotations

import math

import pytest

from cordon_scanner.analysis.shared import deobfuscation
from cordon_scanner.analysis.shared.deobfuscation import Checksum, JsLiterals, Resolver


class TestEscapes:
    @pytest.mark.parametrize(
        ("written", "read"),
        [
            (r"\x41", "A"),
            ("\\" + "u0041", "A"),
            (r"\u{1F600}", "\U0001f600"),
            (r"\u{FFFFFF}", "\U0010ffff"),
            (r"\101", "A"),
            (r"\0", "\0"),
            (r"\n\t", "\n\t"),
            ("\\\n", ""),
            (r"\q", "q"),
        ],
    )
    def test_an_escape_reads_as_javascript_reads_it(
        self, written: str, read: str
    ) -> None:
        assert JsLiterals.unescape(written) == read


class TestQuote:
    @pytest.mark.parametrize(
        ("value", "written"),
        [
            ("a'b", r"'a\'b'"),
            ("a\\b", "'a\\\\b'"),
            ("a\nb", r"'a\nb'"),
            ("a\rb", r"'a\rb'"),
            ("a\x01b", r"'a\x01b'"),
            ("a\x7fb", r"'a\x7fb'"),
            ("café", "'café'"),
        ],
    )
    def test_a_value_is_written_so_it_reads_back(
        self, value: str, written: str
    ) -> None:
        assert JsLiterals.quote(value) == written

    def test_what_is_quoted_unescapes_to_the_value(self) -> None:
        value = "it's\n\x01 a\\b\r"
        assert JsLiterals.unescape(JsLiterals.quote(value)[1:-1]) == value


class TestArray:
    def test_strings_in_any_quote_are_read_with_the_index_after_the_bracket(
        self,
    ) -> None:
        text = "['a', \"b\" ,`c`] tail"
        assert JsLiterals.array(text, 0) == (["a", "b", "c"], text.index("]") + 1)

    def test_an_escaped_quote_does_not_end_the_element(self) -> None:
        assert JsLiterals.array("['a\\'b']", 0) == (["a'b"], 8)

    @pytest.mark.parametrize(
        "text",
        ["[1]", "['a'", "['abc", "[ ", "[`a${x}`]", "[`a${x`"],
    )
    def test_an_array_that_is_not_all_strings_or_never_closes_is_refused(
        self, text: str
    ) -> None:
        assert JsLiterals.array(text, 0) is None

    def test_more_elements_than_the_bound_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(deobfuscation, "MAX_ARRAY", 2)
        assert JsLiterals.array("['a','b']", 0) is not None
        assert JsLiterals.array("['a','b','c']", 0) is None


class TestChecksumReading:
    def test_the_calls_are_listed_with_their_literal_arguments(self) -> None:
        checksum = Checksum("-parseInt(f(0x1, 'a\\x41'))/0x2 ")
        assert checksum.calls == [("f", (1.0, "aA"))]

    def test_an_unclosed_call_is_refused(self) -> None:
        with pytest.raises(ValueError, match="unbalanced call"):
            Checksum("parseInt(f(0x1")

    def test_a_call_not_wrapped_in_parseint_is_refused(self) -> None:
        with pytest.raises(ValueError, match=r"not parseInt\(call\)"):
            Checksum("parseInt(f(0x1)+2")

    def test_text_that_is_not_an_expression_is_refused(self) -> None:
        with pytest.raises(ValueError, match="not a checksum"):
            Checksum("abc")

    def test_closing_finds_the_matching_bracket_past_a_string(self) -> None:
        text = "(a, ')', (b))"
        assert Checksum.closing(text, 0) == len(text) - 1
        assert Checksum.closing("(abc", 0) is None

    def test_arguments_split_only_at_top_level_commas(self) -> None:
        assert Checksum.split_args("0x1, 'a,b', g(1, 2) ,") == [
            "0x1",
            " 'a,b'",
            " g(1, 2) ",
        ]


class TestChecksumValue:
    def test_a_numeric_expression_has_javascript_number_semantics(self) -> None:
        assert Checksum.number("-0x32a+-0xe3*-0x19+0x1300") == 9729.0

    @pytest.mark.parametrize("text", ["1/0", "0/0", "-1/0"])
    def test_a_number_that_is_not_finite_is_refused(self, text: str) -> None:
        with pytest.raises(ValueError, match="not a finite number"):
            Checksum.number(text)

    def test_division_by_zero_follows_the_sign(self) -> None:
        none = lambda fn, args: None  # noqa: E731
        assert Checksum("1/0", calls=False).value(none) == math.inf
        assert Checksum("-1/0", calls=False).value(none) == -math.inf
        assert Checksum("1/-0", calls=False).value(none) == -math.inf
        assert math.isnan(Checksum("0/0", calls=False).value(none))

    def test_a_unary_sign_and_brackets_group(self) -> None:
        assert Checksum("-(2+3)*+2", calls=False).value(lambda fn, args: None) == -10.0

    @pytest.mark.parametrize(
        ("text", "message"),
        [
            ("1 2", "trailing tokens"),
            ("(1+2", "unbalanced"),
            ("1+", "unexpected end"),
            ("1+*2", "unexpected token"),
        ],
    )
    def test_a_malformed_expression_is_refused(self, text: str, message: str) -> None:
        with pytest.raises(ValueError, match=message):
            Checksum(text, calls=False).value(lambda fn, args: None)

    def test_a_call_is_valued_by_parsing_the_string_it_returns(self) -> None:
        checksum = Checksum("parseInt(f(0x1))+parseInt(f(0x2))")
        assert (
            checksum.value(lambda fn, args: {1.0: "-0x10", 2.0: "7px"}[args[0]]) == -9.0
        )

    def test_a_string_with_no_leading_number_is_not_a_number(self) -> None:
        assert math.isnan(Checksum.parse_int("px"))
        assert Checksum.parse_int(" -12px") == -12.0


class TestResolverEvaluate:
    def test_a_bound_name_is_its_value(self) -> None:
        assert Resolver.evaluate("a", {"a": 3.0}) == 3.0

    def test_a_string_literal_is_unescaped(self) -> None:
        assert Resolver.evaluate("'k\\x41'", {}) == "kA"

    def test_an_expression_over_bound_names_is_computed(self) -> None:
        assert Resolver.evaluate("a - -0x2b", {"a": 1.0}) == 44.0

    def test_a_name_that_is_unbound_or_a_string_is_not_evaluated(self) -> None:
        assert Resolver.evaluate("a + 1", {}) is None
        assert Resolver.evaluate("a + 1", {"a": "text"}) is None

    def test_a_wrapper_chain_deeper_than_the_bound_resolves_nothing(self) -> None:
        wrappers = {"w": ([], "w", [])}
        resolver = Resolver("d", 0, "plain", ["a"], wrappers)
        assert resolver.resolve("w", (0.0,)) is None

    def test_a_wrapper_forwards_arguments_computed_from_its_parameters(self) -> None:
        wrappers = {"w": (["a", "b"], "d", ["a - 0x1"])}
        resolver = Resolver("d", 0, "plain", ["a", "b"], wrappers)
        assert resolver.resolve("w", (2.0, 9.0)) == "b"
        assert resolver.resolve("w", ("x", 9.0)) is None
        assert resolver.resolve("unknown", (0.0,)) is None
        assert resolver.resolve("d", ()) is None
        assert resolver.resolve("d", (5.0,)) is None
