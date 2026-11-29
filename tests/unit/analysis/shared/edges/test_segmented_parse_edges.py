"""Where a large file is cut, how far a literal runs, and what a piece reads back as."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from cordon_scanner.analysis.shared import ast_providers
from cordon_scanner.analysis.shared.segmented_parse import (
    Segment,
    Segments,
    SegmentView,
    WholeFileCalls,
)
from cordon_scanner.foundation.files.windows import BytesWindows, WindowSource


class Kit:
    """Helpers the tests below share."""

    @staticmethod
    def reader(data: bytes) -> Callable[[int, int], bytes]:
        return lambda offset, length: data[offset : offset + length]


class TestAViewOfASegment:
    SEGMENT = Segment(2, 10, 0, 0, ())

    def test_a_slice_reads_from_the_segment_start(self) -> None:
        view = SegmentView(Kit.reader(b"0123456789abcdef"), self.SEGMENT)
        assert view[1:4] == b"345"

    def test_a_slice_with_no_stop_reads_nothing(self) -> None:
        assert SegmentView(Kit.reader(b"0123456789abcdef"), self.SEGMENT)[1:] == b""

    def test_a_slice_past_the_node_bound_is_cut_there(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(SegmentView, "NODE_TEXT", 3)
        assert SegmentView(Kit.reader(b"0123456789abcdef"), self.SEGMENT)[0:8] == b"234"

    def test_the_inside_of_a_masked_literal_reads_as_filler(self) -> None:
        segment = Segment(0, 12, 0, 0, ((4, 8),))
        assert SegmentView(Kit.reader(b"ab'secret'cdef"), segment)[0:12] == b"ab'sxxxxt'cd"

    def test_the_parser_reads_a_chunk_from_an_offset_and_nothing_past_the_end(
        self,
    ) -> None:
        view = SegmentView(Kit.reader(b"0123456789abcdef"), self.SEGMENT)
        assert view.read(0) == b"23456789"
        assert view.read(3) == b"56789"
        assert view.read(8) == b""


class TestWhereAStatementEndsInTheTail:
    def test_a_division_is_not_a_regular_expression(self) -> None:
        text = "a = b / c; d;"
        assert Segments._statement_ends(text, 0) == (len(text), -1, "")

    def test_a_slash_after_an_operator_opens_a_regular_expression(self) -> None:
        assert Segments._statement_ends("a = /bc; d;", 0) == (None, 4, "re")

    def test_a_slash_inside_a_character_class_does_not_close_the_expression(
        self,
    ) -> None:
        assert Segments._statement_ends("x = /[/", 0) == (None, 4, "re")
        assert Segments._statement_ends("x = /[/]/; y", 0) == (
            len("x = /[/]/;"),
            -1,
            "",
        )

    def test_a_regular_expression_ends_at_its_line(self) -> None:
        assert Segments._statement_ends("x = /ab\ny;", 0) == (
            len("x = /ab\ny;"),
            -1,
            "",
        )

    def test_a_block_comment_hides_its_semicolons_and_closes(self) -> None:
        text = "/* ; */ a;"
        assert Segments._statement_ends(text, 0) == (len(text), -1, "")

    def test_text_that_ends_inside_a_block_comment_says_where_it_opened(self) -> None:
        assert Segments._statement_ends("a; /* x", 0) == (2, 3, "/*")


class TestFindingTheEndOfALiteral:
    def test_an_escaped_quote_does_not_close_a_string(self) -> None:
        data = b'ab\\"cd"ef'
        assert Segments._closing(Kit.reader(data), 0, len(data), '"') == 6

    def test_a_quote_after_an_escaped_backslash_closes_it(self) -> None:
        data = b'a\\\\"b'
        assert Segments._closing(Kit.reader(data), 0, len(data), '"') == 3

    def test_a_literal_that_never_closes_runs_to_the_end(self) -> None:
        data = b"abc"
        assert Segments._closing(Kit.reader(data), 0, len(data), '"') == 3

    def test_a_read_that_returns_nothing_ends_the_search_at_the_size(self) -> None:
        assert Segments._closing(Kit.reader(b""), 0, 10, "*/") == 10

    def test_a_comment_end_is_found_in_a_later_chunk(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(Segments, "SIZE", 4)
        data = b"aaaaaaaaaa*/b"
        assert Segments._closing(Kit.reader(data), 0, len(data), "*/") == 10


class TestCountingLinesAcrossASegment:
    def test_the_line_and_column_follow_the_newlines_read(self) -> None:
        data = b"ab\ncd\nef"
        assert Segments._advance(Kit.reader(data), 0, len(data), 0, 0) == (2, 2)

    def test_a_read_that_returns_nothing_leaves_them_as_they_were(self) -> None:
        assert Segments._advance(Kit.reader(b""), 0, 10, 3, 4) == (3, 4)

    def test_a_cut_that_does_not_move_forward_ends_the_walk(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            Segments, "_next_cut", staticmethod(lambda read, start, size: (start, ()))
        )
        assert list(Segments.of(Kit.reader(b"abc"), 3 + 1)) == []


class TestAPieceThatIsNotTheFilesOwnBytes:
    @staticmethod
    def provider() -> ast_providers.AstProvider:
        found = ast_providers.AstProviders.ast_provider_for("javascript")
        assert found is not None
        return found

    def test_a_file_that_cannot_be_read_again_is_parsed_as_the_piece_is(self) -> None:
        class Gone(WindowSource):
            @property
            def size(self) -> int:  # type: ignore[override]
                return 10

            def reader(self):  # type: ignore[no-untyped-def]
                raise OSError("gone")

        assert WholeFileCalls.view(self.provider(), Gone(), 0, b"run(1);") is None

    def test_a_file_changed_since_it_was_read_is_parsed_as_the_piece_is(self) -> None:
        from cordon_scanner.foundation.files.windows import WindowSourceChanged

        class Changed(WindowSource):
            @property
            def size(self) -> int:  # type: ignore[override]
                return 10

            def reader(self):  # type: ignore[no-untyped-def]
                raise WindowSourceChanged("replaced")

        assert WholeFileCalls.view(self.provider(), Changed(), 0, b"run(1);") is None

    def test_only_the_last_few_files_calls_are_kept(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(WholeFileCalls, "KEPT", 2)
        provider = self.provider()
        sources = [BytesWindows(f"run({n});\n".encode()) for n in range(4)]
        for source in sources:
            WholeFileCalls.view(provider, source, 0, source.data)
        assert len(WholeFileCalls._cache) <= 2


class TestWhereALineCommentEnds:
    def test_a_line_comment_hides_its_marks_and_closes_at_its_line(self) -> None:
        text = "a; // x ; 'y\nb;"
        assert Segments._statement_ends(text, 0) == (len(text), -1, "")

    def test_text_that_ends_inside_a_line_comment_says_where_it_opened(self) -> None:
        assert Segments._statement_ends("a; // x ;", 0) == (2, 3, "//")

    def test_a_quote_inside_a_block_comment_does_not_end_it(self) -> None:
        text = "/* ' */ a;"
        assert Segments._statement_ends(text, 0) == (len(text), -1, "")


class TestAMaskOutsideTheBytesRead:
    def test_bytes_beside_a_mask_are_read_as_they_are(self) -> None:
        view = SegmentView(Kit.reader(b"0123456789abcdef"), Segment(0, 12, 0, 0, ((8, 9),)))
        assert view[1:4] == b"123"

    def test_a_mask_inside_the_bytes_read_is_filler(self) -> None:
        view = SegmentView(Kit.reader(b"0123456789abcdef"), Segment(0, 12, 0, 0, ((2, 3),)))
        assert view[1:4] == b"1x3"


class TestAFilesCallsAskedForTwice:
    def test_the_second_ask_is_answered_without_parsing_the_file_again(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        found = ast_providers.AstProviders.ast_provider_for("javascript")
        assert found is not None
        resolved: list[int] = []
        original = found.resolve_parts

        def counted(parts):  # type: ignore[no-untyped-def]
            resolved.append(1)
            return original(parts)

        monkeypatch.setattr(found, "resolve_parts", counted)
        source = BytesWindows(b"run(1);\n")
        first = WholeFileCalls.view(found, source, 0, source.data)
        second = WholeFileCalls.view(found, source, 0, source.data)
        assert first == second
        assert len(resolved) == 1


class TestAQuoteInsideARegularExpression:
    def test_it_is_part_of_the_expression_not_a_string(self) -> None:
        text = 'x = /a"b/; y;'
        assert Segments._statement_ends(text, 0) == (len(text), -1, "")
