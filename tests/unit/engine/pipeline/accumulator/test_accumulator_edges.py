"""The accumulator at its edges: a flood of findings past the cap, native files whose whole digest is not known or past the number
kept, and reuse keys of files read from a stream or from a file that cannot be opened."""

from __future__ import annotations

import types
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.engine.pipeline.accumulator import Accumulator
from cordon_scanner.foundation.models import Severity
from cordon_scanner.foundation.results import OperationalFinding


class Built:
    @staticmethod
    def finding(path: str) -> Any:
        return OperationalFinding.build(
            path=path,
            rule_id="OPERATIONAL.TEST.ONE",
            message="m",
            remediation="r",
            severity=Severity.LOW,
        )

    @staticmethod
    def native(sha: str, *, truncated: bool = False) -> Any:
        return types.SimpleNamespace(
            size=100,
            is_binary=True,
            raw=b"\x7fELF" + b"\x00" * 100,
            sha256=sha,
            truncated=truncated,
            whole_sha256=None,
            streamed=None,
            spill=None,
        )

    @staticmethod
    def code(*, streamed: bytes | None) -> Any:
        return types.SimpleNamespace(
            size=5,
            is_binary=False,
            raw=b"x = 1",
            sha256="ee",
            truncated=True,
            whole_sha256=None,
            streamed=streamed,
            spill=None,
            shebang="",
            text_head=lambda limit: "x = 1",
        )


class TestAFloodOfFindings:
    def test_findings_past_the_cap_are_dropped_the_scan_says_so_once_and_adding_stops(self) -> None:
        acc = Accumulator(finding_cap=1)
        acc.add([Built.finding("a"), Built.finding("b"), Built.finding("c")])
        assert len(acc.findings) == 1
        assert acc.capped is True and acc.complete is False
        assert acc.append(Built.finding("d")) is False


class TestNativeFiles:
    def test_a_cut_native_file_with_no_whole_digest_makes_the_list_partial(self) -> None:
        acc = Accumulator()
        acc.scanned("lib/a.so", Built.native("aa", truncated=True))
        assert acc.binaries_complete is False

    def test_a_native_file_past_the_number_kept_makes_the_list_partial(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(Accumulator, "MAX_BINARIES", 1)
        acc = Accumulator()
        acc.scanned("lib/a.so", Built.native("aa"))
        acc.scanned("lib/b.so", Built.native("bb"))
        assert acc.binaries == {"aa"} and acc.binaries_complete is False


class TestReuseKeys:
    def test_a_file_read_as_a_stream_is_keyed_by_the_stream(self) -> None:
        acc = Accumulator(reuse_keys=True)
        acc._reuse("pkg/a.py", Built.code(streamed=b"x = 1"))
        assert acc.reuse_complete is True

    def test_a_file_that_cannot_be_opened_makes_the_reuse_keys_partial(
        self, tmp_path: Path
    ) -> None:
        acc = Accumulator(reuse_keys=True)
        acc._reuse("pkg/a.py", Built.code(streamed=None), str(tmp_path / "missing.py"))
        assert acc.reuse_complete is False
