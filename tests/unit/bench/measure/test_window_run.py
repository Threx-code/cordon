"""The window driver reads a captured window's units, prints the recall counts of the window report, and prints counts only."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO))

from bench.cdi.window import RescoreRefused
from bench.cdi.window_run import WindowRun

NAMES = {"unit-secret-name", "ClassSecretName", "family-secret"}


class Units:
    @staticmethod
    def row(unit: str, by: list[str], caught: str, **more: Any) -> dict[str, Any]:
        return {"unit": unit, "labelled_by": by, "caught_by": caught, **more}

    @staticmethod
    def window() -> list[dict[str, Any]]:
        return [
            Units.row(
                "unit-secret-name",
                ["upstream"],
                "content_human",
                attack_class="ClassSecretName",
                first_of_family=True,
            ),
            Units.row(
                "b",
                ["readers"],
                "content_learned",
                attack_class="ClassSecretName",
                first_of_family=False,
                label_delay_days=2,
                caught_without_machine=False,
                hours_to_catch=5,
                watched_hours=100,
            ),
            Units.row("c", ["upstream"], "advisory", attack_class="other", watched_hours=30),
            Units.row("d", ["upstream"], "none", attack_class="other", watched_hours=200),
            Units.row("e", ["teacher"], "none"),
            Units.row("f", ["teacher"], "content_human"),
            Units.row("g", [], "none"),
        ]

    @staticmethod
    def write(path: Path, rows: list[dict[str, Any]]) -> Path:
        path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        return path

    @staticmethod
    def measure(rows: list[dict[str, Any]] | None = None, **more: Any) -> dict[str, Any]:
        units = WindowRun.read(str(Units.write(Path(more.pop("where")), rows or Units.window())))
        return WindowRun.measure(
            units,
            head="abc1234",
            facts_version="f1",
            starts_on="2026-11-01",
            ends_on="2026-11-07",
            **more,
        )


class TestTheCounts:
    def test_the_denominator_is_the_confirmed_units_and_the_teacher_only_ones_are_counted_apart(
        self, tmp_path: Path
    ) -> None:
        record = Units.measure(where=tmp_path / "w.jsonl")
        assert record["units"] == 7 and record["denominator"] == 4
        assert record["teacher_only"] == {"excluded": 2, "already_blocked": 1, "new_learning": 1}
        assert record["unlabelled_unknown"] == 1

    def test_content_recall_and_advisory_catches_stand_apart_and_the_machine_share_excludes_advisories(
        self, tmp_path: Path
    ) -> None:
        record = Units.measure(where=tmp_path / "w.jsonl")
        assert (record["content_recall"]["k"], record["content_recall"]["n"]) == (2, 4)
        assert (record["advisory_catches"]["k"], record["advisory_catches"]["n"]) == (1, 4)
        assert (record["machine_share"]["k"], record["machine_share"]["n"]) == (1, 2)
        assert record["advisory_counts_as_learning"] is False

    def test_the_first_of_a_family_is_apart_from_its_siblings(self, tmp_path: Path) -> None:
        record = Units.measure(where=tmp_path / "w.jsonl")
        assert (record["first_of_family_recall"]["k"], record["first_of_family_recall"]["n"]) == (
            1,
            1,
        )
        assert (record["sibling_recall"]["k"], record["sibling_recall"]["n"]) == (1, 1)
        assert record["family_position_unknown"] == 2

    def test_a_class_the_training_set_lacks_is_counted_as_new(self, tmp_path: Path) -> None:
        record = Units.measure(where=tmp_path / "w.jsonl", train_classes=frozenset({"other"}))
        assert record["classes"] == 2 and record["new_classes"] == 1

    def test_with_no_training_classes_nothing_is_flagged(self, tmp_path: Path) -> None:
        assert Units.measure(where=tmp_path / "w.jsonl")["new_classes"] == 0

    def test_an_empty_window_has_no_recall_not_a_zero(self, tmp_path: Path) -> None:
        record = Units.measure([Units.row("e", ["teacher"], "none")], where=tmp_path / "w.jsonl")
        assert record["denominator"] == 0 and record["content_recall"] is None

    def test_the_label_delay_and_the_never_captured_share_are_recorded(
        self, tmp_path: Path
    ) -> None:
        record = Units.measure(where=tmp_path / "w.jsonl", never_captured=3)
        assert record["label_delay_n"] == 1 and record["label_delay_median_days"] == 2
        assert record["never_captured"] == 3 and record["never_captured_share"] == pytest.approx(
            0.3
        )

    def test_the_directory_of_files_is_read_in_name_order(self, tmp_path: Path) -> None:
        rows = Units.window()
        Units.write(tmp_path / "b.jsonl", rows[3:])
        Units.write(tmp_path / "a.jsonl", rows[:3])
        assert [u.unit for u in WindowRun.read(str(tmp_path))] == [r["unit"] for r in rows]


class TestAFrozenWindow:
    def test_the_same_head_and_facts_score_it_again(self, tmp_path: Path) -> None:
        first = Units.measure(where=tmp_path / "w.jsonl")
        again = Units.measure(where=tmp_path / "w.jsonl", frozen=first["frozen"])
        assert again["frozen"] == first["frozen"]

    def test_a_later_head_is_refused(self, tmp_path: Path) -> None:
        first = Units.measure(where=tmp_path / "w.jsonl")
        units = WindowRun.read(str(tmp_path / "w.jsonl"))
        with pytest.raises(RescoreRefused):
            WindowRun.measure(
                units,
                head="later",
                facts_version="f1",
                starts_on="a",
                ends_on="b",
                frozen=first["frozen"],
            )


class TestWhatLeavesTheProcess:
    def test_only_counts_are_printed_and_written(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        Units.write(tmp_path / "w.jsonl", Units.window())
        code = WindowRun.main(
            [
                "--units",
                str(tmp_path / "w.jsonl"),
                "--out",
                str(tmp_path / "o"),
                "--head",
                "abc1234",
                "--facts-version",
                "f1",
                "--starts-on",
                "2026-11-01",
                "--ends-on",
                "2026-11-07",
            ]
        )
        printed = capsys.readouterr().out
        written = (tmp_path / "o" / "window_run.json").read_text(encoding="utf-8")
        assert code == 0
        assert not any(name in printed or name in written for name in NAMES)
        assert json.loads(printed)["denominator"] == 4

    def test_a_later_head_prints_a_refusal_and_exits_two(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        Units.write(tmp_path / "w.jsonl", Units.window())
        args = [
            "--units",
            str(tmp_path / "w.jsonl"),
            "--out",
            str(tmp_path / "o"),
            "--facts-version",
            "f1",
            "--starts-on",
            "a",
            "--ends-on",
            "b",
        ]
        assert WindowRun.main([*args, "--head", "one"]) == 0
        capsys.readouterr()
        code = WindowRun.main(
            [*args, "--head", "two", "--frozen", str(tmp_path / "o" / "window_run.json")]
        )
        assert code == 2 and json.loads(capsys.readouterr().out) == {
            "kind": "WindowRun",
            "refused": "rescore",
        }


class TestTheMachineShareAndTheTimeToCatch:
    def test_a_learned_catch_counts_as_machine_made_only_when_the_human_rules_alone_miss_it(
        self, tmp_path: Path
    ) -> None:
        rows = [
            Units.row("a", ["upstream"], "content_learned", caught_without_machine=False),
            Units.row("b", ["upstream"], "content_learned", caught_without_machine=True),
            Units.row("c", ["upstream"], "content_learned"),
            Units.row("d", ["upstream"], "content_human"),
        ]
        record = Units.measure(rows, where=tmp_path / "w.jsonl")
        assert (record["machine_share"]["k"], record["machine_share"]["n"]) == (1, 4)
        assert record["machine_share_unmeasured"] == 1

    def test_the_catches_within_a_day_and_a_week_are_counted_among_the_units_watched_that_long(
        self, tmp_path: Path
    ) -> None:
        record = Units.measure(where=tmp_path / "w.jsonl")
        assert record["watched"] == 3
        assert (record["within_24h"]["k"], record["within_24h"]["n"]) == (1, 3)
        assert (record["within_7d"]["k"], record["within_7d"]["n"]) == (1, 2)
        assert (
            record["uncaught_at_end_of_watch"]["k"],
            record["uncaught_at_end_of_watch"]["n"],
        ) == (2, 3)
