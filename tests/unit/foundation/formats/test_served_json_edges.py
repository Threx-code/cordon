"""The scanned JSON a worker decoded and the parent serves (`foundation/formats/served_json.py`): how deep a document nests, how a document
too deep for text crosses as flat tokens and comes back, what the parent refuses to hold, and what a read of a document it was not given does."""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest

from cordon_scanner.foundation.formats.served_json import (
    DOCUMENT_DEPTH,
    DocumentUnavailable,
    ServedJson,
)

KNOWN = {"JSON"}
SAMPLE = {"a": [1, 2.5, "s", True, False, None, {"b": []}], "c": {}}


class Fresh:
    """A test of the store starts and ends with no scan serving."""

    @pytest.fixture(autouse=True)
    def fresh_store(self) -> Iterator[None]:
        ServedJson.end()
        yield
        ServedJson.end()

    @staticmethod
    def entry(data: str, form: Any, error: str = "") -> list[Any]:
        return [ServedJson.key(data), "JSON", form, error]


entry = Fresh.entry


class TestHowDeepADocumentNests(Fresh):
    @pytest.mark.parametrize(
        ("text", "depth"),
        [
            ("1", 0),
            ("[]", 1),
            ('{"a":[{"b":[]}]}', 4),
            ('["[[[[", "}}}}"]', 1),
            (r'["a\"[[[", [1]]', 2),
            (r'["\\", [[1]]]', 3),
        ],
    )
    def test_brackets_inside_strings_do_not_count(self, text: str, depth: int) -> None:
        assert ServedJson.depth(text) == depth
        assert ServedJson.deeper_than(text, depth) is False
        if depth:
            assert ServedJson.deeper_than(text, depth - 1) is True

    def test_a_string_that_never_ends_hides_what_follows_it(self) -> None:
        assert ServedJson.deeper_than('["abc[[[[[', 3) is False

    def test_a_backslash_run_ends_a_string_only_when_even(self) -> None:
        assert ServedJson.deeper_than('["x\\\\", [[[1]]]]', 3) is True
        assert ServedJson.deeper_than('["x\\\\\\", [[[1]]]]', 1) is False

    def test_the_decoders_limit_is_the_documented_one(self) -> None:
        assert DOCUMENT_DEPTH == 512


class TestADocumentCrossingAsText(Fresh):
    def test_a_shallow_value_crosses_as_its_own_compact_json(self) -> None:
        assert ServedJson.encode(SAMPLE) == json.dumps(SAMPLE, separators=(",", ":"))

    def test_non_ascii_text_crosses_unescaped(self) -> None:
        assert ServedJson.encode({"k": "é"}) == '{"k":"é"}'

    def test_a_value_past_the_depth_crosses_as_tokens(self) -> None:
        value: Any = []
        for _ in range(DOCUMENT_DEPTH + 5):
            value = [value]
        encoded = ServedJson.encode(value)
        assert isinstance(encoded, list)
        assert encoded[0] == ["a"] and encoded.count(["a"]) == DOCUMENT_DEPTH + 6

    def test_a_value_too_deep_for_the_encoder_crosses_as_tokens(self) -> None:
        value: Any = []
        for _ in range(200_000):
            value = [value]
        assert isinstance(ServedJson.encode(value), list)

    def test_the_exact_depth_stays_text(self) -> None:
        value: Any = []
        for _ in range(DOCUMENT_DEPTH - 1):
            value = [value]
        assert isinstance(ServedJson.encode(value), str)


class TestFlatTokens(Fresh):
    def test_every_kind_of_value_has_its_token(self) -> None:
        tokens = ServedJson.flatten(
            {
                "s": "x",
                "i": 3,
                "f": 1.5,
                "n": float("nan"),
                "p": float("inf"),
                "m": float("-inf"),
                "t": True,
                "F": False,
                "z": None,
                "l": [],
                "o": {},
            }
        )
        assert tokens == [
            ["o"],
            ["k", "s"], ["s", "x"],
            ["k", "i"], ["i", 3],
            ["k", "f"], ["f", 1.5],
            ["k", "n"], ["x", "nan"],
            ["k", "p"], ["x", "inf"],
            ["k", "m"], ["x", "-inf"],
            ["k", "t"], ["t"],
            ["k", "F"], ["F"],
            ["k", "z"], ["z"],
            ["k", "l"], ["a"], ["c"],
            ["k", "o"], ["o"], ["c"],
            ["c"],
        ]  # fmt: skip

    def test_a_scalar_at_the_top_is_one_token(self) -> None:
        assert ServedJson.flatten("x") == [["s", "x"]]
        assert ServedJson.flatten(None) == [["z"]]

    def test_a_bool_is_not_an_integer_token(self) -> None:
        assert ServedJson.flatten([True, 1]) == [["a"], ["t"], ["i", 1], ["c"]]

    def test_flattened_values_rebuild_exactly(self) -> None:
        for value in (SAMPLE, [], {}, "x", 7, [[[]]], {"a": {"b": {"c": [None]}}}):
            assert ServedJson.rebuild(ServedJson.flatten(value)) == (True, value)

    def test_non_finite_floats_rebuild(self) -> None:
        ok, value = ServedJson.rebuild(
            ServedJson.flatten([float("inf"), float("-inf"), float("nan")])
        )
        assert (
            ok and value[0] == float("inf") and value[1] == float("-inf") and value[2] != value[2]
        )

    def test_a_value_nested_far_past_the_decoders_limit_rebuilds_without_recursion(self) -> None:
        value: Any = []
        for _ in range(50_000):
            value = [value]
        ok, rebuilt = ServedJson.rebuild(ServedJson.flatten(value))
        assert ok
        depth = 0
        while rebuilt:
            rebuilt = rebuilt[0]
            depth += 1
        assert depth == 50_000


class TestTokensThatAreOutOfPlace(Fresh):
    @pytest.mark.parametrize(
        "tokens",
        [
            [],
            [["z"], ["z"]],
            [["z"], ["a"]],
            [["o"], ["a"]],
            [["a"]],
            [["c"]],
            [["a"], ["k", "x"], ["c"]],
            [["o"], ["k", "x"], ["c"]],
            [["o"], ["z"], ["c"]],
            [["o"], ["k", "x"], ["k", "y"], ["z"], ["c"]],
            [["a"], ["k", "x"], ["z"], ["c"]],
            [["k", "x"], ["z"]],
            [["o", 1]],
            [["a", 1], ["c"]],
            [["c", 1]],
            [["k"]],
            [["k", 5], ["z"]],
            [["t", 1]],
            [["s"]],
            [["s", 1]],
            [["i", "1"]],
            [["i", True]],
            [["f", 1]],
            [["x", "nope"]],
            [["q"]],
            [[]],
            [["s", "a", "b"]],
            ["z"],
            [5],
            [[5]],
        ],
    )
    def test_each_is_refused(self, tokens: list[Any]) -> None:
        assert ServedJson.rebuild(tokens)[0] is False

    def test_a_value_that_does_not_close_is_refused(self) -> None:
        assert ServedJson.rebuild([["a"], ["z"]])[0] is False

    def test_a_scalar_after_the_root_is_closed_is_refused(self) -> None:
        assert ServedJson.rebuild([["a"], ["c"], ["z"]])[0] is False


class TestHoldingTheWorkersDocuments(Fresh):
    def test_documents_of_the_declared_shape_are_held(self) -> None:
        text = '{"a":1}'
        assert (
            ServedJson.hold(
                [entry(text, text), entry("[", None, "JSONDecodeError"), entry("t", [["z"]])], KNOWN
            )
            == ""
        )

    @pytest.mark.parametrize(
        "documents",
        [
            None,
            "x",
            {},
            [None],
            [[]],
            [["a" * 64, "JSON", None]],
            [["a" * 63, "JSON", None, ""]],
            [[5, "JSON", None, ""]],
            [["a" * 64, "XML", None, ""]],
            [["a" * 64, "JSON", 5, ""]],
            [["a" * 64, "JSON", None, 5]],
            [["a" * 64, "JSON", None, "e" * 129]],
        ],
    )
    def test_anything_else_is_refused_and_nothing_is_kept(self, documents: Any) -> None:
        text = "1"
        ServedJson.hold([entry(text, text)], KNOWN)
        assert ServedJson.hold(documents, KNOWN) == "a document entry of the wrong shape"
        ServedJson.activate()
        assert ServedJson.loads(text, "p") == 1

    def test_an_error_name_of_the_most_length_is_held(self) -> None:
        assert ServedJson.hold([["a" * 64, "JSON", None, "e" * 128]], KNOWN) == ""

    def test_a_second_hold_replaces_the_first(self) -> None:
        ServedJson.hold([entry("1", "1")], KNOWN)
        ServedJson.hold([entry("2", "2")], KNOWN)
        ServedJson.activate()
        assert ServedJson.loads("2", "p") == 2
        with pytest.raises(DocumentUnavailable):
            ServedJson.loads("1", "p")


class TestReadingADocument(Fresh):
    def test_outside_a_serving_scan_the_decoder_reads_it(self) -> None:
        assert ServedJson.active() is False
        assert ServedJson.loads('{"a": [1]}', "p") == {"a": [1]}
        assert ServedJson.loads(b'{"a": [1]}', "p") == {"a": [1]}

    def test_a_scan_reads_what_the_worker_sent_not_what_the_bytes_say(self) -> None:
        ServedJson.hold([entry('{"a": 1}', '{"worker":true}')], KNOWN)
        ServedJson.activate()
        assert ServedJson.active() is True
        assert ServedJson.loads('{"a": 1}', "p") == {"worker": True}

    def test_each_read_is_a_fresh_copy(self) -> None:
        ServedJson.hold([entry("{}", '{"a":[]}')], KNOWN)
        ServedJson.activate()
        first = ServedJson.loads("{}", "p")
        first["a"].append(1)
        assert ServedJson.loads("{}", "p") == {"a": []}

    def test_bytes_and_text_of_the_same_content_are_the_same_document(self) -> None:
        ServedJson.hold([entry("[1]", "[1]")], KNOWN)
        ServedJson.activate()
        assert ServedJson.loads(b"[1]", "p") == ServedJson.loads("[1]", "p") == [1]
        assert ServedJson.loads(bytearray(b"[1]"), "p") == [1]

    def test_a_lone_surrogate_in_text_is_keyed_without_failing(self) -> None:
        assert ServedJson.key("\ud800") == ServedJson.key(b"\xed\xa0\x80")

    def test_a_document_the_worker_could_not_parse_is_a_parse_failure_with_its_reason(self) -> None:
        ServedJson.hold([entry("[", None, "JSONDecodeError")], KNOWN)
        ServedJson.activate()
        with pytest.raises(DocumentUnavailable, match=r"not JSON \(JSONDecodeError\)"):
            ServedJson.loads("[", "p")

    def test_a_document_the_worker_did_not_send_is_missing_and_named(self) -> None:
        ServedJson.hold([], KNOWN)
        ServedJson.activate()
        with pytest.raises(DocumentUnavailable, match="returned no JSON document for this file"):
            ServedJson.loads("[1]", "pkg/a.json")
        assert ServedJson.missing() == {"pkg/a.json": "JSON document"}
        assert ServedJson.missing() == {}

    def test_the_first_ask_for_a_path_is_the_one_kept(self) -> None:
        ServedJson.activate()
        for path, data in (("p", "1"), ("p", "2")):
            with pytest.raises(DocumentUnavailable):
                ServedJson.loads(data, path)
        assert ServedJson.missing() == {"p": "JSON document"}

    def test_flat_tokens_are_rebuilt(self) -> None:
        ServedJson.hold([entry("x", ServedJson.flatten(SAMPLE))], KNOWN)
        ServedJson.activate()
        assert ServedJson.loads("x", "p") == SAMPLE

    def test_malformed_tokens_are_a_missing_document(self) -> None:
        ServedJson.hold([entry("x", [["a"]])], KNOWN)
        ServedJson.activate()
        with pytest.raises(DocumentUnavailable):
            ServedJson.loads("x", "p")
        assert ServedJson.missing() == {"p": "JSON document (malformed tokens)"}

    def test_text_nested_past_the_limit_is_never_decoded(self) -> None:
        deep = "[" * (DOCUMENT_DEPTH + 1) + "]" * (DOCUMENT_DEPTH + 1)
        ServedJson.hold([entry("x", deep)], KNOWN)
        ServedJson.activate()
        with pytest.raises(DocumentUnavailable):
            ServedJson.loads("x", "p")
        assert ServedJson.missing() == {"p": f"JSON document nested past {DOCUMENT_DEPTH}"}

    def test_text_nested_to_the_limit_is_decoded(self) -> None:
        text = "[" * DOCUMENT_DEPTH + "]" * DOCUMENT_DEPTH
        ServedJson.hold([entry("x", text)], KNOWN)
        ServedJson.activate()
        assert ServedJson.loads("x", "p") is not None

    def test_activating_forgets_what_was_missing_before(self) -> None:
        ServedJson.activate()
        with pytest.raises(DocumentUnavailable):
            ServedJson.loads("1", "p")
        ServedJson.activate()
        assert ServedJson.missing() == {}

    def test_ending_a_scan_ends_serving(self) -> None:
        ServedJson.activate()
        ServedJson.end()
        assert ServedJson.active() is False


class TestServingScannedJson(Fresh):
    def test_inside_the_block_scanned_json_reads_come_from_the_store(self) -> None:
        from cordon_scanner.foundation.formats.scanned_json import ScannedJson

        ServedJson.hold([entry('{"a": 1}', '{"served":1}')], KNOWN)
        ServedJson.activate()
        with ServedJson.serving("here"):
            assert ScannedJson.loads('{"a": 1}') == {"served": 1}
        assert ScannedJson.loads('{"a": 1}') == {"a": 1}

    def test_a_document_missing_inside_the_block_is_named_by_the_block(self) -> None:
        from cordon_scanner.foundation.formats.scanned_json import ScannedJson

        ServedJson.activate()
        with ServedJson.serving("pkg/where.json"), pytest.raises(DocumentUnavailable):
            ScannedJson.loads("[]")
        assert ServedJson.missing() == {"pkg/where.json": "JSON document"}

    def test_outside_a_serving_scan_the_block_changes_nothing(self) -> None:
        from cordon_scanner.foundation.formats.scanned_json import ScannedJson

        with ServedJson.serving("x"):
            assert ScannedJson.loads("[1]") == [1]
