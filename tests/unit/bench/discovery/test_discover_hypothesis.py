"""A cluster of missed samples that share text comes out of discovery as a hypothesis with every part it needs, and not as a label
(`bench/cdi/discover.py`). Every unit is a directory of inert text made here."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.discover import Discovery
from bench.cdi.hypothesis import HYPOTHESIS_FIELDS

SHARED = "run the staged installer from the shared host first"
ALSO_BENIGN = "this documented line appears in the benign corpus"


class Units:
    @staticmethod
    def unit(root: Path, name: str, *lines: str) -> str:
        directory = root / name
        directory.mkdir()
        (directory / "install.sh").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return str(directory)

    @staticmethod
    def misses(root: Path, share: tuple[str, ...] = (SHARED,)) -> list[str]:
        return [
            Units.unit(root, f"miss{i}", *share, f"unique text for sample number {i} only")
            for i in range(3)
        ]

    @staticmethod
    def benign(root: Path, *lines: str) -> list[str]:
        return [Units.unit(root, "benign0", "an ordinary line of build documentation", *lines)]

    @staticmethod
    def run(misses: list[str], benign: list[str]) -> dict:
        _, report = Discovery.run(
            misses,
            benign,
            min_support=3,
            max_rules=5,
            pack_id="CDI.TEST",
            reference="https://example.invalid/incident",
            paths=[],
        )
        return report


class TestTheHypothesis:
    def test_a_shared_line_gives_a_hypothesis_with_every_part(self, tmp_path: Path) -> None:
        report = Units.run(Units.misses(tmp_path), Units.benign(tmp_path))
        hypothesis = report["hypothesis"]
        assert hypothesis["kind"] == "hypothesis"
        assert all(hypothesis[name] for name in HYPOTHESIS_FIELDS)
        assert hypothesis["hypothesis_id"] == "CDI.TEST.H1"
        assert hypothesis["label"] is None

    def test_it_rests_on_the_samples_the_anchors_reach_and_says_how_many(
        self, tmp_path: Path
    ) -> None:
        misses = Units.misses(tmp_path)
        hypothesis = Units.run(misses, Units.benign(tmp_path))["hypothesis"]
        assert hypothesis["supporting_samples"] == sorted(misses)
        assert hypothesis["expected_coverage"] == "3 of 3 missed samples by 1 rules"

    def test_it_says_when_nothing_counters_it(self, tmp_path: Path) -> None:
        hypothesis = Units.run(Units.misses(tmp_path), Units.benign(tmp_path))["hypothesis"]
        assert hypothesis["counterexamples"] == ["none found"]

    def test_an_anchor_that_recurs_and_is_also_benign_is_a_counterexample(
        self, tmp_path: Path
    ) -> None:
        misses = Units.misses(tmp_path, share=(SHARED, ALSO_BENIGN))
        hypothesis = Units.run(misses, Units.benign(tmp_path, ALSO_BENIGN))["hypothesis"]
        assert hypothesis["counterexamples"][0].startswith("1 recurring anchors also found")

    def test_it_states_where_it_stops(self, tmp_path: Path) -> None:
        misses = Units.misses(tmp_path)
        misses.append(Units.unit(tmp_path, "stray", "nothing that any other sample has in it"))
        hypothesis = Units.run(misses, Units.benign(tmp_path))["hypothesis"]
        assert "1 of 4" in hypothesis["limits"]

    def test_misses_that_share_nothing_give_no_hypothesis(self, tmp_path: Path) -> None:
        misses = [
            Units.unit(tmp_path, f"m{i}", f"nothing shared in sample {i} at all") for i in range(3)
        ]
        assert Units.run(misses, Units.benign(tmp_path))["hypothesis"] is None


class TestTheCommand:
    def test_it_writes_the_hypothesis_and_prints_counts_only(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        misses = Units.misses(tmp_path)
        benign = Units.benign(tmp_path)
        (tmp_path / "misses.txt").write_text("\n".join(misses), encoding="utf-8")
        (tmp_path / "benign.txt").write_text("\n".join(benign), encoding="utf-8")
        out = tmp_path / "out"
        code = Discovery.main(
            [
                "--misses",
                str(tmp_path / "misses.txt"),
                "--benign",
                str(tmp_path / "benign.txt"),
                "--pack-id",
                "CDI.TEST",
                "--reference",
                "https://example.invalid/incident",
                "--out",
                str(out),
            ]
        )
        assert code == 0
        written = json.loads((out / "hypothesis.json").read_text(encoding="utf-8"))
        assert written["hypothesis_id"] == "CDI.TEST.H1"
        printed = json.loads(capsys.readouterr().out)
        assert "hypothesis" not in printed
        assert printed["misses_covered"] == 3
