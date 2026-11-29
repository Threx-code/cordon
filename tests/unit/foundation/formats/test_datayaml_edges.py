"""The data YAML reader (`foundation/formats/datayaml.py`) at its edges: directives and comments, quoted keys and values with escapes, flow
collections, sequences and mappings that are malformed, and the refusal each gets with its line number."""

from __future__ import annotations

from typing import Any

import pytest

from cordon_scanner.foundation.formats.datayaml import DataYaml, DataYamlError


class Load:
    @staticmethod
    def of(text: str) -> Any:
        return DataYaml.load(text, source="f.yaml")

    @staticmethod
    def refused(text: str) -> str:
        with pytest.raises(DataYamlError) as caught:
            DataYaml.load(text, source="f.yaml")
        return str(caught.value)


class TestWhatIsSkipped:
    def test_a_directive_a_comment_and_document_markers_change_nothing(self) -> None:
        text = "%YAML 1.2\n---\n# a comment\na: 1\n...\n"
        assert Load.of(text) == {"a": "1"}

    def test_an_empty_document_is_none(self) -> None:
        assert Load.of("") is None
        assert Load.of("# only a comment\n") is None


class TestQuotedValuesAndKeys:
    def test_escapes_in_a_double_quoted_value_are_read(self) -> None:
        assert Load.of('a: "x\\ty\\n\\u00e9\\x41\\U0001F600\\\\ \\/ \\" \\0 \\ "\n') == {
            "a": "x\ty\né" + "A" + "\U0001f600" + '\\ / " \0  '
        }

    def test_an_escape_that_is_not_hex_is_left_as_written(self) -> None:
        assert Load.of('a: "\\uZZZZ"\n') == {"a": "\\uZZZZ"}

    def test_an_unknown_escape_keeps_its_backslash(self) -> None:
        assert Load.of('a: "\\q"\n') == {"a": "\\q"}

    def test_a_single_quoted_value_doubles_its_quote(self) -> None:
        assert Load.of("a: 'it''s'\n") == {"a": "it's"}

    def test_a_quoted_key_with_a_colon_and_a_value(self) -> None:
        assert Load.of("\"a: b\": 1\n'c': 2\n") == {"a: b": "1", "c": "2"}

    def test_a_quoted_key_left_open_is_refused(self) -> None:
        assert "unterminated" in Load.refused('"a: 1\nb: 2\n')

    def test_a_quoted_key_with_no_colon_after_it_is_refused(self) -> None:
        assert "expected ':' after a quoted key" in Load.refused('"a" b\n')

    def test_a_quoted_value_that_never_ends_is_refused_with_its_line(self) -> None:
        assert "f.yaml:1" in Load.refused('a: "abc\n')


class TestWhatReadsAsAKey:
    def test_a_line_with_no_colon_is_not_a_key(self) -> None:
        assert Load.refused("a: 1\njust text\n").startswith("f.yaml:2: expected 'key: value'")

    def test_a_line_with_nothing_before_its_colon_is_not_a_key(self) -> None:
        assert "expected 'key: value'" in Load.refused(": 1\n")

    def test_a_complex_key_is_refused(self) -> None:
        assert "complex keys are not read" in Load.refused("? a\n: b\n")


class TestIndentation:
    def test_a_line_indented_more_than_its_mapping_is_refused(self) -> None:
        assert "f.yaml:2: mapping values are not allowed here" in Load.refused("a: 1\n  b: 2\n")

    def test_a_line_indented_less_than_the_document_start_is_refused(self) -> None:
        assert "unexpected indentation" in Load.refused("  a: 1\nb: 2\n")

    def test_a_dash_indented_past_its_sequence_continues_the_item(self) -> None:
        assert Load.of("a:\n  - 1\n    - 2\n") == {"a": ["1 - 2"]}

    def test_a_dash_at_the_top_after_a_mapping_is_refused(self) -> None:
        assert "f.yaml:2: unexpected indentation" in Load.refused("a: 1\n- x\n")


class TestSequences:
    def test_a_sequence_of_mappings_and_scalars(self) -> None:
        text = "a:\n  - x\n  - k: 1\n    j: 2\n  -\n    - n\n  - m\n"
        assert Load.of(text) == {"a": ["x", {"k": "1", "j": "2"}, ["n"], "m"]}

    def test_a_dash_with_nothing_under_it_is_none(self) -> None:
        assert Load.of("a:\n  -\n  - 1\n") == {"a": [None, "1"]}

    def test_a_sequence_at_the_same_indent_as_its_key(self) -> None:
        assert Load.of("a:\n- 1\n- 2\nb: 3\n") == {"a": ["1", "2"], "b": "3"}

    def test_a_key_with_nothing_under_it_is_none(self) -> None:
        assert Load.of("a:\nb: 1\n") == {"a": None, "b": "1"}

    def test_a_quoted_key_inside_a_sequence_item_opens_a_mapping(self) -> None:
        assert Load.of('- "a": 1\n  b: 2\n') == [{"a": "1", "b": "2"}]

    def test_a_flow_collection_item_is_not_a_mapping(self) -> None:
        assert Load.of("- [a, b]\n- {c: d}\n") == [["a", "b"], {"c": "d"}]

    def test_a_dash_item_holding_text_with_a_colon_is_a_mapping(self) -> None:
        assert Load.of("- a: b\n") == [{"a": "b"}]


class TestFlowCollections:
    def test_values_are_booleans_nulls_and_strings(self) -> None:
        assert Load.of("a: [true, False, null, ~, x, 'y']\n") == {
            "a": [True, False, None, None, "x", "y"]
        }

    def test_an_empty_flow_item_between_commas_is_skipped_in_a_mapping(self) -> None:
        assert Load.of("a: {x: 1, , y: 2}\n") == {"a": {"x": "1", "y": "2"}}

    def test_a_flow_mapping_key_may_be_quoted(self) -> None:
        assert Load.of("a: {'k: 1': v, \"j\": w}\n") == {"a": {"k: 1": "v", "j": "w"}}

    def test_a_flow_key_with_no_value_is_none(self) -> None:
        assert Load.of("a: {k}\n") == {"a": {"k": None}}

    def test_a_flow_sequence_that_does_not_close_is_refused(self) -> None:
        assert "f.yaml:" in Load.refused("a: [1, 2\nb: 3\n")

    def test_a_flow_mapping_that_does_not_close_is_refused(self) -> None:
        assert "f.yaml:" in Load.refused("a: {x: 1\nb: 3\n")

    def test_a_flow_value_wrapped_over_lines_is_joined(self) -> None:
        assert Load.of("a: [1,\n  2,\n  3]\n") == {"a": ["1", "2", "3"]}


class TestAnEscapedQuoteInAFlowCollection:
    def test_a_comma_after_an_escaped_quote_still_splits_the_items(self) -> None:
        assert Load.of('a: ["x\\"y", z, "w"]\n') == {"a": ['x"y', "z", "w"]}

    def test_an_escaped_backslash_before_the_closing_quote_ends_the_string(self) -> None:
        assert Load.of('a: ["x\\\\", z]\n') == {"a": ["x\\", "z"]}

    def test_a_flow_mapping_value_with_an_escaped_quote_is_one_value(self) -> None:
        assert Load.of('a: {k: "v\\", w", j: 1}\n') == {"a": {"k": 'v", w', "j": "1"}}


class TestTheTupleTag:
    def test_a_block_sequence_below_the_tag_is_read_deeper_or_at_the_same_indent(self) -> None:
        assert Load.of("a: !!python/tuple\n    - 1\n    - 2\n") == {"a": ["1", "2"]}

    def test_a_sequence_ends_where_the_next_key_begins(self) -> None:
        assert Load.of("a: !!python/tuple\n  - 1\nb: 2\n") == {"a": ["1"], "b": "2"}

    def test_a_nested_sequence_below_the_tag_is_read(self) -> None:
        assert Load.of("a: !!python/tuple\n  - - 1\n") == {"a": [["1"]]}

    @pytest.mark.parametrize(
        "text", ["a: !!python/tuple\nb: 2\n", "a: !!python/tuple\n  b: 1\n", "a: !!python/tuple\n"]
    )
    def test_anything_but_a_block_sequence_below_it_is_refused(self, text: str) -> None:
        assert "is read only on a block sequence" in Load.refused(text)


class TestShapesAfterAValue:
    def test_a_line_indented_past_a_flow_value_is_refused(self) -> None:
        assert "f.yaml:2: unexpected indentation" in Load.refused("a: [1]\n  b: 2\n")

    def test_text_after_a_closed_flow_sequence_is_refused(self) -> None:
        assert "f.yaml:1: unterminated flow sequence" in Load.refused("a: [1] x\n")

    def test_text_after_a_closed_flow_mapping_is_refused(self) -> None:
        assert "f.yaml:1: unterminated flow mapping" in Load.refused("a: {b: 1} x\n")

    def test_a_quoted_scalar_over_two_lines_is_folded_with_a_space(self) -> None:
        assert Load.of("a: 'x\n  y'\n") == {"a": "x y"}

    def test_a_sequence_item_that_never_closes_its_quote_is_refused(self) -> None:
        assert "f.yaml:1: unterminated quoted string" in Load.refused("- 'x\n  y\n")

    def test_an_empty_quoted_item_is_an_empty_string_and_a_bare_dash_is_none(self) -> None:
        assert Load.of("- ''\n- \n") == ["", None]
