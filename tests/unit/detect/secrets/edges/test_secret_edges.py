"""The secret readers on inputs that end a scan early: attributes cut short, comments with no end, findings with no span (`detect/secrets`)."""

from __future__ import annotations

import types

from cordon_scanner.detect.secrets.assembly import SecretAssembly
from cordon_scanner.detect.secrets.detector import SecretDetector
from cordon_scanner.detect.secrets.secrets import SourceSpans


class TestWhereAnItemBegins:
    def test_a_line_comment_is_skipped_to_the_next_line(self) -> None:
        assert SourceSpans._item_start(b"// hi\nfn x", 0) == 6

    def test_a_line_comment_with_no_end_runs_to_the_limit(self) -> None:
        assert SourceSpans._item_start(b"// no newline", 0) == len(b"// no newline")

    def test_a_block_comment_is_skipped(self) -> None:
        assert SourceSpans._item_start(b"/* x */fn", 0) == 7

    def test_a_block_comment_with_no_end_runs_to_the_limit(self) -> None:
        assert SourceSpans._item_start(b"/* open", 0) == len(b"/* open")

    def test_another_attribute_that_never_closes_is_where_the_item_begins(self) -> None:
        assert SourceSpans._item_start(b"#[derive(", 0) == 0

    def test_nothing_but_whitespace_ends_where_the_text_ends(self) -> None:
        assert SourceSpans._item_start(b"   ", 0) == 3


class TestMatchingBrackets:
    def test_a_position_that_is_not_an_opener_has_no_match(self) -> None:
        assert SourceSpans._matching(b"x", 0) == -1

    def test_an_opener_that_never_closes_has_no_match(self) -> None:
        assert SourceSpans._matching(b"(abc", 0) == -1


class TestOtherUnits:
    def test_a_unit_that_is_not_a_file_is_not_read(self) -> None:
        assert SecretDetector().inspect(object(), None) == ()  # type: ignore[arg-type]

    def test_findings_with_no_span_are_all_kept(self) -> None:
        def finding() -> types.SimpleNamespace:
            return types.SimpleNamespace(rule_id="r", evidence=types.SimpleNamespace(span=None))

        findings = [finding(), finding()]
        assert SecretAssembly.one_per_credential(findings) == findings  # type: ignore[arg-type]
