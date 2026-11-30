"""Each byte ceiling an archive is read under, tried one byte inside it and one byte past it: the declared size, the identical-block
runs, the expansion cap and the total, as the stream meters them, and the readers that hand the bytes over."""

from __future__ import annotations

import bz2
import gzip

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


class Bytes:
    BLOCK = 4096

    @staticmethod
    def distinct(blocks: int) -> bytes:
        """`blocks` 4 KB blocks, no two alike."""
        return b"".join(i.to_bytes(4, "little") * 1024 for i in range(blocks))

    @staticmethod
    def alike(blocks: int) -> bytes:
        return b"\x07" * (Bytes.BLOCK * blocks)

    @staticmethod
    def stream(data: bytes, **limits: int) -> _BudgetedStream:
        return _BudgetedStream.open(
            data, limits=DEFAULT_LIMITS.merged(**limits), deadline=None, path="a.tar"
        )


class TestADeclaredSize:
    def test_one_exactly_at_the_budget_is_read(self) -> None:
        limits = DEFAULT_LIMITS.merged(max_uncompressed_bytes=100)
        result = ExtractionResult()
        assert ByteBudget.declared_over_budget(result, limits, "m", 100) is False
        assert result.rejected == []

    def test_one_past_the_budget_is_refused_as_a_size(self) -> None:
        limits = DEFAULT_LIMITS.merged(max_uncompressed_bytes=100)
        result = ExtractionResult()
        assert ByteBudget.declared_over_budget(result, limits, "m", 101) is True
        assert result.truncated is True
        assert [(r.name, r.reason) for r in result.rejected] == [("m", Rejection.SIZE)]

    @pytest.mark.parametrize("cap", [1, 100])
    def test_one_past_what_the_archive_may_expand_to_is_padding(self, cap: int) -> None:
        limits = DEFAULT_LIMITS.merged(max_uncompressed_bytes=50)
        result = ExtractionResult(expansion_cap=cap)
        assert ByteBudget.declared_over_budget(result, limits, "m", 101) is True
        assert [r.reason for r in result.rejected] == [Rejection.PADDED]

    def test_one_that_equals_the_expansion_cap_is_a_size_not_padding(self) -> None:
        limits = DEFAULT_LIMITS.merged(max_uncompressed_bytes=50)
        result = ExtractionResult(expansion_cap=101)
        ByteBudget.declared_over_budget(result, limits, "m", 101)
        assert [r.reason for r in result.rejected] == [Rejection.SIZE]


class TestIdenticalBlockCeilings:
    def test_a_member_and_an_archive_exactly_at_their_ceilings_pass(self) -> None:
        limits = DEFAULT_LIMITS.merged(max_elided_member_bytes=5, max_elided_bytes=10)
        result = ExtractionResult(elided=5)
        assert ByteBudget.over_elided(result, limits, "m", 5) is False

    def test_a_member_one_past_its_ceiling_is_refused(self) -> None:
        limits = DEFAULT_LIMITS.merged(max_elided_member_bytes=5, max_elided_bytes=100)
        assert ByteBudget.over_elided(ExtractionResult(), limits, "m", 6) is True

    def test_an_archive_one_past_its_ceiling_is_refused(self) -> None:
        limits = DEFAULT_LIMITS.merged(max_elided_member_bytes=100, max_elided_bytes=10)
        result = ExtractionResult(elided=8)
        assert ByteBudget.over_elided(result, limits, "m", 3) is True
        assert result.truncated is True
        assert [r.reason for r in result.rejected] == [Rejection.PADDED]

    def test_what_the_archive_already_holds_is_added_not_taken_away(self) -> None:
        limits = DEFAULT_LIMITS.merged(max_elided_member_bytes=100, max_elided_bytes=10)
        assert ByteBudget.over_elided(ExtractionResult(elided=8), limits, "m", 5) is True


class TestTheExpansionCapAndTheTotal:
    def test_a_read_exactly_at_the_cap_is_kept(self) -> None:
        result = ExtractionResult(total_uncompressed=10, elided=4, expansion_cap=20)
        assert ByteBudget.over_budget(result, DEFAULT_LIMITS, "m", 20, 6) is False

    def test_a_read_one_past_the_cap_is_refused_as_padding(self) -> None:
        result = ExtractionResult(total_uncompressed=10, elided=4, expansion_cap=19)
        assert ByteBudget.over_budget(result, DEFAULT_LIMITS, "m", 20, 6) is True
        assert result.truncated is True
        assert [(r.name, r.reason) for r in result.rejected] == [("m", Rejection.PADDED)]

    def test_a_cap_of_one_is_a_cap(self) -> None:
        result = ExtractionResult(expansion_cap=1)
        assert ByteBudget.over_budget(result, DEFAULT_LIMITS, "m", 5) is True

    def test_bytes_not_called_elided_are_all_charged(self) -> None:
        result = ExtractionResult(expansion_cap=9)
        assert ByteBudget.over_budget(result, DEFAULT_LIMITS, "m", 10) is True

    def test_a_total_exactly_at_the_budget_is_kept(self) -> None:
        limits = DEFAULT_LIMITS.merged(max_uncompressed_bytes=100)
        result = ExtractionResult(total_uncompressed=40)
        assert ByteBudget.over_budget(result, limits, "m", 60) is False

    def test_a_total_one_past_the_budget_is_refused_as_a_size(self) -> None:
        limits = DEFAULT_LIMITS.merged(max_uncompressed_bytes=100)
        result = ExtractionResult(total_uncompressed=40)
        assert ByteBudget.over_budget(result, limits, "m", 61) is True
        assert [r.reason for r in result.rejected] == [Rejection.SIZE]


class TestTheStreamsMeter:
    def test_a_stream_exactly_at_the_budget_is_read_and_one_byte_more_is_not(self) -> None:
        assert Bytes.stream(b"a" * 100, max_uncompressed_bytes=100).read(1000) == b"a" * 100
        with pytest.raises(BudgetExceeded) as caught:
            Bytes.stream(b"a" * 101, max_uncompressed_bytes=100).read(1000)
        assert caught.value.padded is False

    def test_a_run_of_identical_blocks_at_its_ceiling_is_read_and_one_block_more_is_not(
        self,
    ) -> None:
        assert len(Bytes.stream(Bytes.alike(3), max_elided_bytes=4096).read(1 << 20)) == 12288
        with pytest.raises(BudgetExceeded) as caught:
            Bytes.stream(Bytes.alike(4), max_elided_bytes=4096).read(1 << 20)
        assert caught.value.padded is True

    def test_a_ceiling_of_one_byte_is_still_a_ceiling(self) -> None:
        with pytest.raises(BudgetExceeded):
            Bytes.stream(Bytes.alike(4), max_elided_bytes=1).read(1 << 20)

    def test_no_ceiling_for_identical_blocks_means_none_are_metered(self) -> None:
        stream = Bytes.stream(Bytes.alike(8), max_elided_bytes=0)
        assert len(stream.read(1 << 20)) == 8 * 4096

    def test_a_compressed_stream_exactly_at_its_cap_is_read_and_one_past_is_not(self) -> None:
        data = gzip.compress(b"a" * 100)
        at = _BudgetedStream.open(data, limits=DEFAULT_LIMITS, deadline=None, path="a", cap=100)
        assert at.read(1000) == b"a" * 100
        past = _BudgetedStream.open(data, limits=DEFAULT_LIMITS, deadline=None, path="a", cap=99)
        with pytest.raises(BudgetExceeded) as caught:
            past.read(1000)
        assert caught.value.padded is True

    def test_a_cap_of_one_is_a_cap_for_a_compressed_stream(self) -> None:
        data = gzip.compress(b"a" * 100)
        stream = _BudgetedStream.open(data, limits=DEFAULT_LIMITS, deadline=None, path="a", cap=1)
        with pytest.raises(BudgetExceeded):
            stream.read(1000)

    def test_a_stream_that_is_not_compressed_has_no_expansion_cap(self) -> None:
        stream = _BudgetedStream.open(
            b"a" * 100, limits=DEFAULT_LIMITS, deadline=None, path="a", cap=1
        )
        assert stream.read(1000) == b"a" * 100

    def test_no_cap_given_means_no_cap(self) -> None:
        data = gzip.compress(b"a" * 100)
        stream = _BudgetedStream.open(data, limits=DEFAULT_LIMITS, deadline=None, path="a")
        assert stream.read(1000) == b"a" * 100

    def test_a_damaged_stream_is_an_os_error(self) -> None:
        good = bytearray(gzip.compress(Bytes.distinct(40)))
        good[10:14] = b"\xff" * 4
        stream = _BudgetedStream.open(
            bytes(good), limits=DEFAULT_LIMITS, deadline=None, path="a.tgz"
        )
        with pytest.raises(OSError, match="damaged"):
            while stream.read(1 << 20):
                pass

    def test_a_late_read_is_refused(self) -> None:
        stream = _BudgetedStream.open(b"a", limits=DEFAULT_LIMITS, deadline=0.0, path="a")
        with pytest.raises(ArchiveError, match="time budget"):
            stream.read(1)


class TestHowMuchOneReadHandsOver:
    def test_a_read_with_no_size_hands_over_one_chunk(self) -> None:
        stream = Bytes.stream(Bytes.distinct(40))
        assert len(stream.read()) == READ_CHUNK

    def test_a_read_with_no_size_given_as_none_does_too(self) -> None:
        stream = Bytes.stream(Bytes.distinct(40))
        assert len(stream.read(None)) == READ_CHUNK  # type: ignore[arg-type]

    def test_a_read_of_nothing_hands_over_nothing(self) -> None:
        assert Bytes.stream(Bytes.distinct(2)).read(0) == b""

    def test_a_chunk_is_a_chunk(self) -> None:
        assert READ_CHUNK == 65536

    def test_a_read_is_cut_at_sixteen_chunks(self) -> None:
        stream = Bytes.stream(Bytes.distinct(300))
        assert len(stream.read(READ_CHUNK * 16 + 5)) == READ_CHUNK * 16


class TestTheCompressionsItOpens:
    def test_a_gzip_stream_is_inflated(self) -> None:
        assert Bytes.stream(gzip.compress(b"a" * 50)).read(100) == b"a" * 50

    def test_a_bzip2_stream_is_inflated(self) -> None:
        assert Bytes.stream(bz2.compress(b"a" * 50)).read(100) == b"a" * 50

    def test_a_bzip2_header_is_three_bytes(self) -> None:
        assert Bytes.stream(b"BZ" + b"a" * 50).read(100) == b"BZ" + b"a" * 50


class TestTheExceptionAndTheReader:
    def test_it_names_what_was_exceeded_and_is_padding_only_when_told(self) -> None:
        assert BudgetExceeded("m").padded is False
        assert BudgetExceeded("m", padded=True).padded is True
        assert BudgetExceeded("m", hint="h").hint == "h"

    def test_a_reader_with_no_size_reads_to_the_end(self) -> None:
        reader = _BytesReader(b"abcdef")
        assert reader.read(2) == b"ab"
        assert reader.read() == b"cdef"

    def test_a_reader_asked_for_nothing_returns_nothing(self) -> None:
        reader = _BytesReader(b"abcdef")
        assert reader.read(0) == b""
        assert reader.tell() == 0
