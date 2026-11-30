"""The no-change proof compares two scans row by row, leaves the wall-clock out, and names what differs."""

from __future__ import annotations

import json
from pathlib import Path

from bench.proof.proofdiff import ProofDiff


class Rows:
    @staticmethod
    def write(path: Path, rows: list[dict]) -> Path:
        path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
        return path

    @staticmethod
    def row(name: str, seconds: float = 1.0, findings: list[dict] | None = None, **fields) -> dict:
        return {"file": name, "exit": 0, "seconds": seconds, "findings": findings or [], **fields}


class TestComparing:
    def test_two_scans_that_differ_only_in_seconds_are_identical(self, tmp_path: Path) -> None:
        parent = Rows.write(tmp_path / "a.jsonl", [Rows.row("x", 1.0), Rows.row("y", 2.0)])
        after = Rows.write(tmp_path / "b.jsonl", [Rows.row("x", 9.0), Rows.row("y", 0.1)])
        result = ProofDiff.compare(ProofDiff.load(parent), ProofDiff.load(after))
        assert (result["common"], result["identical"], result["differing"]) == (2, 2, [])

    def test_findings_are_a_multiset_so_their_order_does_not_matter(self, tmp_path: Path) -> None:
        first, second = {"rule": "A", "line": 1}, {"rule": "B", "line": 2}
        parent = Rows.write(tmp_path / "a.jsonl", [Rows.row("x", findings=[first, second])])
        after = Rows.write(tmp_path / "b.jsonl", [Rows.row("x", findings=[second, first])])
        assert ProofDiff.compare(ProofDiff.load(parent), ProofDiff.load(after))["differing"] == []

    def test_a_changed_finding_or_exit_is_named_by_unit_and_field(self, tmp_path: Path) -> None:
        parent = Rows.write(
            tmp_path / "a.jsonl", [Rows.row("x", findings=[{"rule": "A"}]), Rows.row("y")]
        )
        after = Rows.write(
            tmp_path / "b.jsonl", [Rows.row("x", findings=[{"rule": "B"}]), Rows.row("y", exit=1)]
        )
        result = ProofDiff.compare(ProofDiff.load(parent), ProofDiff.load(after))
        assert result["differing"] == ["x", "y"]
        assert result["by_field"] == {"findings": 1, "exit": 1}

    def test_a_unit_in_one_scan_only_is_counted_apart_from_the_common_ones(
        self, tmp_path: Path
    ) -> None:
        parent = Rows.write(tmp_path / "a.jsonl", [Rows.row("x"), Rows.row("gone")])
        after = Rows.write(
            tmp_path / "b.jsonl", [Rows.row("x"), Rows.row("new"), Rows.row("newer")]
        )
        result = ProofDiff.compare(ProofDiff.load(parent), ProofDiff.load(after))
        assert (result["common"], result["only_parent"], result["only_after"]) == (1, 1, 2)

    def test_a_blank_line_in_a_scan_is_skipped(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        path.write_text(json.dumps(Rows.row("x")) + "\n\n", encoding="utf-8")
        assert list(ProofDiff.load(path)) == ["x"]


class TestTheCommand:
    def test_it_prints_counts_only_and_writes_the_differing_keys(
        self, tmp_path: Path, capsys
    ) -> None:
        parent = Rows.write(tmp_path / "a.jsonl", [Rows.row("x"), Rows.row("y")])
        after = Rows.write(tmp_path / "b.jsonl", [Rows.row("x"), Rows.row("y", exit=2)])
        out = tmp_path / "differing.txt"
        assert ProofDiff.main([str(parent), str(after), str(out)]) == 0
        printed = capsys.readouterr().out
        lines = printed.splitlines()
        assert (
            len(lines) == 2 and lines[1] == "identical 1 differing 1 by field {'exit': 1}"
        )  # counts: no unit named
        assert out.read_text(encoding="utf-8") == "y\n"

    def test_with_no_differing_unit_the_file_is_empty(self, tmp_path: Path) -> None:
        both = Rows.write(tmp_path / "a.jsonl", [Rows.row("x")])
        out = tmp_path / "differing.txt"
        ProofDiff.main([str(both), str(both), str(out)])
        assert out.read_text(encoding="utf-8") == ""

    def test_with_too_few_arguments_it_says_how_it_is_used(self, capsys) -> None:
        assert ProofDiff.main(["only-one"]) == 2
        assert "PARENT.jsonl" in capsys.readouterr().out
