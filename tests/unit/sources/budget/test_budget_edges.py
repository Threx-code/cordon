"""The byte budgets an archive is read under at their edges: identical-block runs past their ceiling, a total past the uncompressed
budget, each compression the reader opens, a read after the deadline, a stream that expands past what the budget allows, and the
in-memory reader's seek and read."""

from __future__ import annotations

import lzma
import sys
import time
import types

import pytest

from cordon_scanner.foundation.errors import ArchiveError
from cordon_scanner.foundation.limits import DEFAULT_LIMITS
from cordon_scanner.sources.archive import ExtractionResult
from cordon_scanner.sources.base import Rejection
from cordon_scanner.sources.budget import (
    READ_CHUNK,
    BudgetExceeded,
    ByteBudget,
    _BudgetedStream,
    _BytesReader,
)


class TestIdenticalBlockRuns:
    def test_a_member_past_its_ceiling_is_refused_as_padding(self) -> None:
        limits = DEFAULT_LIMITS.merged(max_elided_member_bytes=10)
        result = ExtractionResult()
        assert ByteBudget.over_elided(result, limits, "m", 100) is True
        assert result.truncated is True
        assert [(r.name, r.reason) for r in result.rejected] == [("m", Rejection.PADDED)]

    def test_a_member_within_its_ceilings_is_not(self) -> None:
        result = ExtractionResult()
        assert ByteBudget.over_elided(result, DEFAULT_LIMITS, "m", 1) is False
        assert result.rejected == []


class TestTheTotalBudget:
    def test_a_read_past_the_total_is_refused_as_a_size(self) -> None:
        limits = DEFAULT_LIMITS.merged(max_uncompressed_bytes=100)
        result = ExtractionResult(total_uncompressed=50)
        assert ByteBudget.over_budget(result, limits, "m", 60) is True
        assert result.truncated is True
        assert [(r.name, r.reason) for r in result.rejected] == [("m", Rejection.SIZE)]

    def test_a_read_within_it_is_not_refused(self) -> None:
        result = ExtractionResult(total_uncompressed=50)
        assert ByteBudget.over_budget(result, DEFAULT_LIMITS, "m", 60) is False


class TestOpeningACompressedStream:
    def test_an_xz_stream_is_inflated_as_it_is_read(self) -> None:
        stream = _BudgetedStream.open(
            lzma.compress(b"x" * 100), limits=DEFAULT_LIMITS, deadline=None, path="a.tar.xz"
        )
        assert stream.read() == b"x" * 100

    def test_a_zstd_stream_is_read_by_the_standard_librarys_reader_when_it_has_one(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stand_in = types.ModuleType("compression.zstd")
        stand_in.ZstdFile = lambda raw, mode: "reader"  # type: ignore[attr-defined]
        package = types.ModuleType("compression")
        package.zstd = stand_in  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "compression", package)
        monkeypatch.setitem(sys.modules, "compression.zstd", stand_in)
        assert _BudgetedStream._zstd(_BytesReader(b""), 10) == "reader"


class TestReadingUnderTheLimits:
    def test_a_read_after_the_deadline_is_refused(self) -> None:
        stream = _BudgetedStream.open(
            b"x" * 10, limits=DEFAULT_LIMITS, deadline=time.monotonic() - 1, path="a.tar"
        )
        with pytest.raises(ArchiveError, match=r"the time budget ran out"):
            stream.read(1)

    def test_a_read_with_no_size_takes_one_chunk(self) -> None:
        data = b"y" * (READ_CHUNK + 5)
        stream = _BudgetedStream.open(data, limits=DEFAULT_LIMITS, deadline=None, path="a.tar")
        assert len(stream.read()) == READ_CHUNK

    def test_a_stream_that_expands_past_the_budget_is_refused(self) -> None:
        limits = DEFAULT_LIMITS.merged(max_uncompressed_bytes=10)
        stream = _BudgetedStream.open(b"z" * 1000, limits=limits, deadline=None, path="a.tar")
        with pytest.raises(BudgetExceeded, match=r"expands past the 10-byte budget"):
            stream.read(100)


class TestTheInMemoryReader:
    def test_the_whole_value_and_a_read_of_the_rest_are_what_was_given(self) -> None:
        reader = _BytesReader(b"abcdef")
        assert reader.getvalue() == b"abcdef"
        assert reader.read(2) == b"ab"
        assert reader.read(-1) == b"cdef"
        assert reader.tell() == 6

    def test_a_seek_is_from_the_start_the_here_or_the_end_and_never_past_either(self) -> None:
        reader = _BytesReader(b"abcdef")
        assert reader.seek(2) == 2
        assert reader.seek(2, 1) == 4
        assert reader.seek(-1, 2) == 5
        assert reader.seek(-99, 1) == 0
        assert reader.seekable() is True
