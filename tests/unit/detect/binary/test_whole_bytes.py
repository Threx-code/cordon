"""The binary readers read the whole file, not its first max_file_bytes (notes/74-binary-readers-read-the-
whole-file.md). A binary padded past 10 MiB, its import table after the padding, passed every binary
rule. Inert inputs only: `kits.paddedkit` builds headers, padding and an import table naming calls, with
no code; nothing here runs.
"""

from __future__ import annotations

import gc
import tracemalloc
from pathlib import Path
from typing import ClassVar

import pytest

from cordon_scanner import Scanner
from cordon_scanner.detect.base import FileUnit
from cordon_scanner.detect.binary import whole_bytes
from cordon_scanner.detect.binary.imports import ImportReader
from cordon_scanner.detect.binary.whole_bytes import WholeBytes
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.content import FileContent
from cordon_scanner.foundation.limits import Limits
from kits.paddedkit import PAD, PaddedKit
from support import requires_forked_workers

INJECTION = "SUSPECT.BINARY.PROCESS_INJECTION.001"


class WholeKit:
    @staticmethod
    def unit(path: Path, limits: Limits | None = None) -> FileUnit:
        content = FileContent.load(path, path.name, limits or Limits())
        assert isinstance(content, FileContent)
        return FileUnit(content=content, language=None, opens=str(path))

    @staticmethod
    def rules(path: Path) -> set[tuple[str, str]]:
        report = Scanner(Config.default().with_overrides(use_cache=False, offline=True)).scan(path)
        return {(f.rule_id, f.severity.name) for f in report.findings}


class TestTheWholeCopy:
    def test_a_file_under_the_limit_is_its_content(self, tmp_path) -> None:
        path = tmp_path / "small.exe"
        path.write_bytes(PaddedKit.pe(pad=0))
        unit = WholeKit.unit(path)
        whole = WholeBytes.of(unit)
        assert whole.data is unit.content.raw and whole.gap == ""

    def test_a_padded_binary_is_read_to_its_end(self, tmp_path) -> None:
        path = tmp_path / "padded.exe"
        path.write_bytes(PaddedKit.pe())
        unit = WholeKit.unit(path)
        assert unit.content.truncated and ImportReader.read(unit.content.raw) is None
        whole = WholeBytes.of(unit)
        assert whole.gap == "" and len(whole.data) == unit.content.size
        table = ImportReader.read(whole.data)
        assert table is not None and "WriteProcessMemory" in table.symbols

    def test_an_elf_padded_the_same_way_is_read_too(self, tmp_path) -> None:
        path = tmp_path / "padded.elf"
        path.write_bytes(PaddedKit.elf(["ptrace"], ["libc.so.6"]))
        unit = WholeKit.unit(path)
        table = ImportReader.read(WholeBytes.of(unit).data)
        assert table is not None and "ptrace" in table.symbols

    def test_past_the_stream_limit_the_prefix_is_read_and_the_gap_said(self, tmp_path) -> None:
        path = tmp_path / "padded.exe"
        path.write_bytes(PaddedKit.pe())
        limits = Limits(max_file_bytes=1 << 20, max_stream_bytes=2 << 20)
        whole = WholeBytes.of(WholeKit.unit(path, limits))
        assert len(whole.data) == 2 << 20 and "past limits.max_stream_bytes" in whole.gap

    def test_a_copy_is_never_taken_past_its_own_ceiling_whatever_the_stream_limit(
        self, tmp_path, monkeypatch
    ) -> None:
        """The text windows read a file to its end up to `max_stream_bytes` (4 GiB), a bounded read a window
        at a time; a whole copy in memory for the binary readers has a ceiling of its own."""
        path = tmp_path / "padded.exe"
        path.write_bytes(PaddedKit.pe())
        monkeypatch.setattr(WholeBytes, "COPY_CEILING", 2 << 20)
        limits = Limits(max_file_bytes=1 << 20, max_stream_bytes=1 << 30)
        unit = WholeKit.unit(path, limits)
        assert unit.content.size > 2 << 20
        whole = WholeBytes.of(unit)
        assert len(whole.data) == 2 << 20 and "whole-copy ceiling" in whole.gap
        assert "max_stream_bytes" not in whole.gap

    def test_the_default_ceiling_is_the_old_stream_limit(self) -> None:
        assert WholeBytes.COPY_CEILING == 512 << 20

    def test_a_file_that_shrinks_after_it_was_opened_is_a_gap_not_a_crash(self, tmp_path) -> None:
        path = tmp_path / "padded.exe"
        path.write_bytes(PaddedKit.pe())
        unit = WholeKit.unit(path)
        with path.open("r+b") as handle:
            handle.truncate(PAD // 2)
        whole = WholeBytes.of(unit)
        assert whole.data is unit.content.raw and "changed while it was read" in whole.gap

    def test_without_the_headroom_for_the_copy_it_is_not_taken(self, tmp_path, monkeypatch) -> None:
        path = tmp_path / "padded.exe"
        path.write_bytes(PaddedKit.pe())
        unit = WholeKit.unit(path)
        monkeypatch.setattr(WholeBytes, "headroom", staticmethod(lambda: 1 << 20))
        whole = WholeBytes.of(unit)
        assert whole.data is unit.content.raw and "memory headroom" in whole.gap


class TestInAScan:
    def test_the_padded_injector_is_found(self, tmp_path) -> None:
        (tmp_path / "tool.exe").write_bytes(PaddedKit.pe())
        rules = {rule for rule, _ in WholeKit.rules(tmp_path)}
        assert INJECTION in rules

    def test_the_same_binary_unpadded_is_found_as_before(self, tmp_path) -> None:
        (tmp_path / "tool.exe").write_bytes(PaddedKit.pe(pad=0))
        assert INJECTION in {rule for rule, _ in WholeKit.rules(tmp_path)}

    @requires_forked_workers
    def test_a_reader_failing_on_the_whole_copy_reads_the_prefix_and_says_so(
        self, tmp_path, monkeypatch
    ) -> None:
        (tmp_path / "tool.exe").write_bytes(PaddedKit.pe())
        real = ImportReader.read

        def fails_when_long(data):
            if len(data) > 10 << 20:
                raise ValueError("a reader that cannot take the long buffer")
            return real(data)

        monkeypatch.setattr(ImportReader, "read", staticmethod(fails_when_long))
        rules = WholeKit.rules(tmp_path)
        assert ("OPERATIONAL.FILE.TRUNCATED", "INFO") in rules
        assert INJECTION not in {rule for rule, _ in rules}  # the prefix holds no import table

    def test_the_copy_is_not_kept_once_the_scan_returns(self, tmp_path) -> None:
        (tmp_path / "tool.exe").write_bytes(PaddedKit.pe())
        scanner = Scanner(Config.default().with_overrides(use_cache=False, offline=True))
        scanner.scan(tmp_path)  # warm imports and tables, so they are not counted below
        gc.collect()
        tracemalloc.start()
        try:
            before = tracemalloc.get_traced_memory()[0]
            report = scanner.scan(tmp_path)
            del report
            gc.collect()
            after, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert peak - before > PAD, "the readers were given the whole file"
        assert after - before < PAD // 4, "and nothing held the copy once the scan returned"


class TestTheGapFinding:
    def test_it_names_the_reader_and_why(self, tmp_path) -> None:
        path = tmp_path / "padded.exe"
        path.write_bytes(PaddedKit.pe())
        finding = WholeBytes.gap_finding(
            WholeKit.unit(path), "rule engine", "it could not be matched whole"
        )
        assert finding.rule_id == "OPERATIONAL.FILE.TRUNCATED"
        assert "rule engine" in finding.message and "could not be matched whole" in finding.message

    @pytest.mark.parametrize("attr", ["MARGIN", "GAP_RULE"])
    def test_its_constants_are_declared(self, attr) -> None:
        assert hasattr(whole_bytes.WholeBytes, attr)


class TestWhereTheWholeCopyComesFrom:
    def test_a_file_gone_before_the_copy_is_said_unreadable_or_unreachable(self, tmp_path) -> None:
        path = tmp_path / "padded.exe"
        path.write_bytes(PaddedKit.pe())
        unit = WholeKit.unit(path)
        path.unlink()
        whole = WholeBytes.of(unit)
        assert whole.data is unit.content.raw
        assert "could not be read" in whole.gap or "could not be reached" in whole.gap

    def test_with_nowhere_to_read_it_from_the_prefix_is_kept(self, tmp_path) -> None:
        path = tmp_path / "padded.exe"
        path.write_bytes(PaddedKit.pe())
        unit = WholeKit.unit(path)
        content = unit.content
        content.window_source = None
        content.spill = None
        nowhere = FileUnit(content=content, language=None, opens=None)
        whole = WholeBytes.of(nowhere)
        assert whole.data is content.raw and "could not be reached on disk" in whole.gap


class Rlimits:
    """The `resource` module as the address-space limit is read through it, put in place of the real one: Windows has none,
    and what the product does with a limit is the same where one exists."""

    INFINITY = -1

    @staticmethod
    def install(monkeypatch: pytest.MonkeyPatch, soft: int) -> None:
        import sys
        from types import SimpleNamespace

        fake = SimpleNamespace(
            RLIMIT_AS=9, RLIM_INFINITY=Rlimits.INFINITY, getrlimit=lambda which: (soft, Rlimits.INFINITY)
        )
        monkeypatch.setitem(sys.modules, "resource", fake)


class TestTheHeadroom:
    def test_an_address_space_limit_counts_against_what_is_used(self, monkeypatch) -> None:
        Rlimits.install(monkeypatch, 1 << 40)
        monkeypatch.setattr(WholeBytes, "_address_space", staticmethod(lambda: 1 << 30))
        room = WholeBytes.headroom()
        assert room is not None and room <= (1 << 40) - (1 << 30)

    def test_an_address_space_that_cannot_be_read_is_none(self, monkeypatch) -> None:
        class Unreadable:
            def __init__(self, *args: object) -> None:
                pass

            def read_text(self, *args: object, **kwargs: object) -> str:
                raise OSError("no proc")

        monkeypatch.setattr(whole_bytes, "Path", Unreadable)
        assert WholeBytes._address_space() is None


class TestTheContainerMemoryLimit:
    """The memory a container may still use is its limit less what it uses now (cgroup v2); `max` means no limit."""

    class Cgroup:
        """Stands in for `Path` over the two cgroup files."""

        FILES: ClassVar[dict[str, str]] = {}

        def __init__(self, name: str) -> None:
            self.name = name

        def read_text(self, *args: object, **kwargs: object) -> str:
            if self.name not in self.FILES:
                raise OSError("no such cgroup file")
            return self.FILES[self.name]

    @staticmethod
    def unlimited_address_space(monkeypatch: pytest.MonkeyPatch) -> None:
        Rlimits.install(monkeypatch, Rlimits.INFINITY)

    def test_a_limit_less_what_is_in_use_is_the_headroom(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.unlimited_address_space(monkeypatch)
        self.Cgroup.FILES = {
            "/sys/fs/cgroup/memory.max": "1048576\n",
            "/sys/fs/cgroup/memory.current": "262144\n",
        }
        monkeypatch.setattr(whole_bytes, "Path", self.Cgroup)
        assert WholeBytes.headroom() == 786432

    def test_a_container_with_no_limit_has_no_headroom_to_report(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.unlimited_address_space(monkeypatch)
        self.Cgroup.FILES = {"/sys/fs/cgroup/memory.max": "max\n"}
        monkeypatch.setattr(whole_bytes, "Path", self.Cgroup)
        assert WholeBytes.headroom() is None


class TestWholeCopyEdges:
    """`WholeBytes.of` and `_read` on stand-in units: a streamed copy is used as it is, a copy that
    does not begin with the prefix already read is refused, and a file is read from where it opens."""

    @staticmethod
    def unit(raw: bytes, **content: object) -> object:
        from types import SimpleNamespace

        fields = {
            "truncated": True,
            "raw": raw,
            "streamed": None,
            "window_source": None,
            "spill": None,
        }
        fields.update(content)
        return SimpleNamespace(content=SimpleNamespace(**fields), opens=None)

    def test_a_streamed_copy_is_used_up_to_the_bound(self, monkeypatch) -> None:
        from cordon_scanner.detect.binary.whole_bytes import WholeBytes

        monkeypatch.setattr(WholeBytes, "bounded", staticmethod(lambda content: (4, "")))
        whole = WholeBytes.of(self.unit(b"ab", streamed=b"abcdef"))  # type: ignore[arg-type]
        assert (whole.data, whole.gap) == (b"abcd", "")

    def test_a_copy_that_does_not_begin_with_the_prefix_is_refused(self, monkeypatch) -> None:
        from cordon_scanner.detect.binary.whole_bytes import WholeBytes

        monkeypatch.setattr(WholeBytes, "bounded", staticmethod(lambda content: (4, "")))
        monkeypatch.setattr(WholeBytes, "headroom", staticmethod(lambda: None))
        monkeypatch.setattr(WholeBytes, "_read", staticmethod(lambda unit, want: b"xxxx"))
        whole = WholeBytes.of(self.unit(b"ab"))  # type: ignore[arg-type]
        assert (whole.data, whole.gap) == (b"ab", "it changed while it was read")

    def test_a_file_is_read_from_where_it_opens(self, tmp_path) -> None:
        from types import SimpleNamespace

        from cordon_scanner.detect.binary.whole_bytes import WholeBytes

        path = tmp_path / "f.bin"
        path.write_bytes(b"0123456789")
        unit = SimpleNamespace(
            content=SimpleNamespace(window_source=None, spill=None), opens=str(path)
        )
        assert WholeBytes._read(unit, 4) == b"0123"  # type: ignore[arg-type]
