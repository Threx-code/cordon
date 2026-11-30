"""The split driver reads the manifest of a development and a held-out split, prints the claim and lineage checks, and prints counts only."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.split_run import SplitRun

SKILL = [
    ["SUSPECT.AGENT.SKILL_INSTRUCTIONS.001", "high", "high", "suspicious", "a/SKILL.md", 3, "agent"]
]
OTHER = [["MALWARE.DROPPER.001", "critical", "high", "malicious", "b/setup.py", 9, "dropper"]]


class Manifest:
    @staticmethod
    def rows(
        split: str, label: str, count: int, family: str = "fam-secret-{}", of: int = 12
    ) -> list[dict[str, Any]]:
        return [
            {
                "unit": f"{split}-{label}-{i}",
                "split": split,
                "label": label,
                "family": family.format(i % of) if label == "malware" else "",
            }
            for i in range(count)
        ]

    @staticmethod
    def write(path: Path, rows: list[dict[str, Any]]) -> Path:
        path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        return path

    @staticmethod
    def sound() -> list[dict[str, Any]]:
        return [
            *Manifest.rows("held", "malware", 240),
            *Manifest.rows("held", "legitimate", 3_000),
            *Manifest.rows("dev", "malware", 300),
        ]


class TestTheClaim:
    def test_a_split_above_every_floor_and_diverse_enough_is_claimable_though_short_of_the_plan(
        self,
    ) -> None:
        record = SplitRun.measure(Manifest.sound(), "abc1234")
        assert (
            record["claimable"] is True
            and record["size_refusals"] == 0
            and record["diversity_refusals"] == 0
        )
        assert record["short_of_plan"] == 2
        assert record["families"] == 12 and record["largest_family_share"] == pytest.approx(
            0.0833, abs=1e-4
        )

    def test_a_malware_split_below_185_and_a_legitimate_one_below_3000_are_each_a_refusal(
        self,
    ) -> None:
        rows = [
            *Manifest.rows("held", "malware", 184),
            *Manifest.rows("held", "legitimate", 2_999),
            *Manifest.rows("dev", "malware", 300),
        ]
        record = SplitRun.measure(rows, "abc1234")
        assert record["size_refusals"] == 2 and record["claimable"] is False
        assert not record["malware_floor_met"] and not record["legitimate_floor_met"]

    def test_one_campaign_above_a_fifth_fewer_than_ten_families_and_a_small_dev_split_each_fail(
        self,
    ) -> None:
        rows = [
            *Manifest.rows("held", "malware", 240, of=1),
            *Manifest.rows("held", "legitimate", 3_000),
            *Manifest.rows("dev", "malware", 100),
        ]
        record = SplitRun.measure(rows, "abc1234")
        assert record["diversity_refusals"] == 3 and record["claimable"] is False
        assert record["largest_family_share"] == 1.0 and record["dev_at_least_held"] is False

    def test_exactly_a_fifth_passes(self) -> None:
        held = [
            {
                "unit": f"h{i}",
                "split": "held",
                "label": "malware",
                "family": "big" if i < 50 else f"f{i % 10}",
            }
            for i in range(250)
        ]
        rows = [
            *held,
            *Manifest.rows("held", "legitimate", 3_000),
            *Manifest.rows("dev", "malware", 250),
        ]
        record = SplitRun.measure(rows, "abc1234")
        assert record["largest_family_share"] == 0.2 and record["diversity_refusals"] == 0

    def test_a_catalogue_smaller_than_the_plan_sets_the_plan_size(self) -> None:
        rows = [
            *Manifest.rows("held", "malware", 600),
            *Manifest.rows("held", "legitimate", 3_000),
            *Manifest.rows("dev", "malware", 600),
        ]
        assert SplitRun.measure(rows, "abc1234", catalogue=3_000)["short_of_plan"] == 0
        assert SplitRun.measure(rows, "abc1234")["short_of_plan"] == 1

    def test_an_empty_manifest_has_no_largest_share(self) -> None:
        assert SplitRun.measure([], "abc1234")["largest_family_share"] is None


class TestTheLineage:
    @staticmethod
    def scan(name: str, sha: str, findings: list[list[Any]]) -> dict[str, Any]:
        return {"file": name, "sha256": sha, "exit": 1, "findings": findings, "seconds": 1.0}

    def test_a_held_out_unit_with_a_training_units_content_is_counted_even_under_another_sha256(
        self,
    ) -> None:
        rows = [
            {
                "unit": "t",
                "split": "dev",
                "label": "malware",
                "family": "x",
                "scan": self.scan("t", "s1", SKILL),
            },
            {
                "unit": "h1",
                "split": "held",
                "label": "malware",
                "family": "y",
                "scan": self.scan("h1", "s2", SKILL),
            },
            {
                "unit": "h2",
                "split": "held",
                "label": "malware",
                "family": "z",
                "scan": self.scan("h2", "s3", OTHER),
            },
        ]
        lineage = SplitRun.measure(rows, "abc1234")["lineage"]
        assert lineage == {"units": 1, "by_content": 1, "by_sha256": 0, "missed_by_sha256": 1}


class TestWhatLeavesTheProcess:
    def test_only_numbers_and_yes_or_no_are_printed_and_written(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        Manifest.write(tmp_path / "m.jsonl", Manifest.sound())
        code = SplitRun.main(
            [
                "--manifest",
                str(tmp_path / "m.jsonl"),
                "--out",
                str(tmp_path / "o"),
                "--commit",
                "abc1234",
            ]
        )
        printed = capsys.readouterr().out
        written = (tmp_path / "o" / "split_run.json").read_text(encoding="utf-8")
        assert (
            code == 0
            and "fam-secret" not in printed + written
            and "held-malware" not in printed + written
        )
        assert json.loads(printed)["claimable"] is True

    def test_a_directory_of_files_is_read_in_name_order(self, tmp_path: Path) -> None:
        rows = Manifest.sound()
        Manifest.write(tmp_path / "b.jsonl", rows[100:])
        Manifest.write(tmp_path / "a.jsonl", rows[:100])
        assert SplitRun.read(str(tmp_path)) == rows
