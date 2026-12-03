"""The archive reader at its edges: the ratio of an empty result, nesting past the limit, hidden zip members that are stored or
corrupt, a tar read after its deadline or past its member limits, runs of identical blocks past their ceiling, a zip link whose
target cannot be read, and a stopped stream that ends in an archive error."""

from __future__ import annotations

import io
import stat
import tarfile
import time
import types
import zipfile

import pytest

from cordon_scanner.foundation.errors import ArchiveError
from cordon_scanner.foundation.limits import DEFAULT_LIMITS
from cordon_scanner.sources import archive as archive_module
from cordon_scanner.sources.archive import ArchiveReader, ExtractionResult
from cordon_scanner.sources.base import Rejection


class Built:
    @staticmethod
    def tarball(*members: tuple[str, bytes]) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tar:
            for name, data in members:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        return buffer.getvalue()

    @staticmethod
    def reasons(result: ExtractionResult) -> list[Rejection]:
        return [r.reason for r in result.rejected]


class TestTheRatio:
    def test_nothing_compressed_has_no_ratio(self) -> None:
        assert ExtractionResult().ratio == 0.0

    def test_the_ratio_is_what_was_expanded_over_what_was_read(self) -> None:
        assert ExtractionResult(total_compressed=2, total_uncompressed=10).ratio == 5.0


class TestNesting:
    def test_an_archive_nested_past_the_limit_is_refused(self) -> None:
        with pytest.raises(ArchiveError, match=r"nesting exceeds"):
            ArchiveReader.extract(b"x", path="a.zip", depth=DEFAULT_LIMITS.max_archive_depth + 1)


class TestHiddenZipMembers:
    def test_a_stored_member_is_its_bytes(self) -> None:
        result = ExtractionResult()
        assert ArchiveReader._hidden_payload(b"stored", 0, "n", DEFAULT_LIMITS, result) == b"stored"

    def test_a_deflated_member_that_is_not_deflate_data_is_unread(self) -> None:
        result = ExtractionResult()
        assert (
            ArchiveReader._hidden_payload(b"\xff\xff\xff", 8, "n", DEFAULT_LIMITS, result) is None
        )


class TestATarUnderLimits:
    def test_a_tar_read_after_its_deadline_keeps_what_it_read_and_says_so(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        now = time.monotonic()
        monkeypatch.setattr(
            archive_module, "time", types.SimpleNamespace(monotonic=lambda: now + 2000)
        )
        data = Built.tarball(("a.txt", b"x"), ("b.txt", b"y"))
        result = ArchiveReader.extract(data, path="a.tar", deadline=now + 1000)
        assert result.truncated is True
        assert Rejection.BUDGET in Built.reasons(result)

    def test_a_member_that_would_take_the_total_past_its_budget_is_refused_unread(self) -> None:
        limits = DEFAULT_LIMITS.merged(max_uncompressed_bytes=40000)
        data = Built.tarball(("a.bin", b"x" * 22000), ("b.bin", b"y" * 22000))
        result = ArchiveReader.extract(data, path="a.tar", limits=limits)
        assert [m.name for m in result.members] == ["a.bin"]
        assert result.truncated is True and Rejection.SIZE in Built.reasons(result)

    def test_runs_of_identical_blocks_past_their_ceiling_are_refused_as_padding(self) -> None:
        limits = DEFAULT_LIMITS.merged(max_elided_member_bytes=4096)
        data = Built.tarball(("zeros.bin", b"\x00" * (1 << 20)))
        result = ArchiveReader.extract(data, path="a.tar", limits=limits)
        assert result.members == []
        assert Rejection.PADDED in Built.reasons(result)

    def test_a_stream_that_stopped_on_an_archive_error_is_recorded_as_entries(self) -> None:
        result = ExtractionResult()
        ArchiveReader._tar_stopped(ArchiveError("too many entries"), "a.tar", result)
        assert (result.truncated, Built.reasons(result)) == (True, [Rejection.ENTRIES])


class TestAZipLink:
    def test_a_link_whose_target_cannot_be_read_has_no_target(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
            info = zipfile.ZipInfo("link")
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, "target-path")
        raw = bytearray(buffer.getvalue())
        raw[raw.index(b"target-path")] ^= 0xFF
        result = ArchiveReader.extract(bytes(raw), path="a.zip")
        assert result.members == []
