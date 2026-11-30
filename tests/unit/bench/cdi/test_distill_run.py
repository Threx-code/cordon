"""The leave-one-family-out driver reads a fact store of labelled releases, distils each ecosystem, and prints counts only (LL-51)."""

from __future__ import annotations

import dataclasses
import json
import sys
from pathlib import Path

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.distill import Unit
from bench.cdi.distill_run import DistillRun
from test_pack_probing import Evasion


class Store:
    @staticmethod
    def write(path: Path, units: list[Unit]) -> Path:
        path.write_text(
            "".join(json.dumps(dataclasses.asdict(u)) + "\n" for u in units), encoding="utf-8"
        )
        return path


class TestReadingTheStore:
    def test_a_file_of_json_lines_gives_every_unit(self, tmp_path: Path) -> None:
        units = Evasion.first_window()[:50]
        read = DistillRun.read(str(Store.write(tmp_path / "a.jsonl", units)))
        assert read == units

    def test_a_directory_gives_its_files_in_name_order(self, tmp_path: Path) -> None:
        units = Evasion.first_window()[:20]
        Store.write(tmp_path / "b.jsonl", units[10:])
        Store.write(tmp_path / "a.jsonl", units[:10])
        assert DistillRun.read(str(tmp_path)) == units


class TestTheRun:
    def test_the_record_counts_the_families_the_rules_covered_when_left_out(self) -> None:
        record = DistillRun.measure(Evasion.first_window(), "abc1234")
        assert record["commit"] == "abc1234"
        assert record["candidates"] == 1
        assert record["families"] >= record["covered"] >= 0
        low, high = record["wilson95"]
        assert 0.0 <= low <= high <= 1.0

    def test_an_ecosystem_with_no_candidate_is_said_so(self) -> None:
        record = DistillRun.measure(Evasion.first_window()[:5], "abc1234")
        assert record["candidates"] == 0
        assert record["recall"] is None
        assert record["per_ecosystem"] == {"npm": {"candidate": False}}


class TestWhatLeavesTheProcess:
    def test_only_counts_are_printed_and_written(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        units = Evasion.first_window()
        store = Store.write(tmp_path / "facts.jsonl", units)
        out = tmp_path / "out"
        code = DistillRun.main(["--facts", str(store), "--out", str(out), "--commit", "abc1234"])
        printed = capsys.readouterr().out
        written = (out / "distill_run.json").read_text(encoding="utf-8")
        assert code == 0
        assert json.loads(printed)["commit"] == "abc1234"
        assert "per_ecosystem" not in json.loads(printed)
        for unit in units[:200]:
            assert unit.key not in printed
            assert unit.key not in written
