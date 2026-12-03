"""The slice run: dev, validation, held-out benign, held-out malicious and the adversarial set, each judged, with a missing slice
reported as insufficient evidence and the adversarial recall held against dev's."""

from __future__ import annotations

from pathlib import Path

from bench.cdi.gate import SLICES, Gate
from bench.cdi.test_gate import MAL, GateKit

BLOCKED = (1, MAL, 1.0)
CLEAN = (0, [], 1.0)


class Slices:
    @staticmethod
    def entry(
        tmp_path: Path, name: str, slice_name: str | None, kind: str, on_blocked: int, n: int = 5
    ) -> dict:
        off = {f"{name}{i}": (BLOCKED if kind == "malware" else CLEAN) for i in range(n)}
        on = {
            f"{name}{i}": (BLOCKED if kind == "malware" and i < on_blocked else CLEAN)
            for i in range(n)
        }
        entry = {
            "name": name,
            "kind": kind,
            "area": "pypi",
            "off": GateKit.scans(tmp_path / f"{name}-off", off),
            "on": GateKit.scans(tmp_path / f"{name}-on", on),
        }
        if slice_name is not None:
            entry["slice"] = slice_name
        return entry

    @staticmethod
    def spec(tmp_path: Path, adversarial_blocked: int = 5, skip: str | None = None) -> dict:
        layout = {
            "dev": "malware",
            "validation": "malware",
            "held_benign": "benign",
            "held_malicious": "malware",
            "adversarial": "malware",
        }
        sets = [
            Slices.entry(
                tmp_path,
                name,
                name,
                kind,
                adversarial_blocked if name == "adversarial" else 5,
            )
            for name, kind in layout.items()
            if name != skip
        ]
        return {"candidate_id": "cand:1", "slices": True, "sets": sets}


class TestTheSliceRun:
    def test_the_five_slices_are_the_ones_the_row_names(self) -> None:
        assert set(SLICES) == {"dev", "validation", "held_benign", "held_malicious", "adversarial"}

    def test_all_five_run_and_the_adversarial_set_keeps_its_recall(self, tmp_path: Path) -> None:
        run, decision = Gate.evaluate(Slices.spec(tmp_path))
        assert decision["gates"]["slices"]["result"] == "pass"
        assert run["metrics"]["slices"]["adversarial"] == {"sets": 1, "n": 5, "blocked_on": 5}

    def test_a_missing_slice_is_insufficient_evidence_and_not_a_pass(self, tmp_path: Path) -> None:
        _, decision = Gate.evaluate(Slices.spec(tmp_path, skip="adversarial"))
        gate = decision["gates"]["slices"]
        assert gate["result"] == "insufficient"
        assert "adversarial" in gate["reason"]

    def test_an_adversarial_set_that_loses_the_catch_rejects_the_candidate(
        self, tmp_path: Path
    ) -> None:
        _, decision = Gate.evaluate(Slices.spec(tmp_path, adversarial_blocked=3))
        assert decision["gates"]["slices"]["result"] == "fail"
        assert decision["outcome"] == "reject"
        assert "adversarial recall 3/5" in decision["gates"]["slices"]["reason"]

    def test_an_adversarial_set_at_the_minimum_share_passes(self, tmp_path: Path) -> None:
        _, decision = Gate.evaluate(Slices.spec(tmp_path, adversarial_blocked=4))
        assert decision["gates"]["slices"]["result"] == "pass"

    def test_a_benign_set_in_a_malware_slice_is_refused(self, tmp_path: Path) -> None:
        spec = Slices.spec(tmp_path)
        spec["sets"].append(Slices.entry(tmp_path, "odd", "adversarial", "benign", 0))
        _, decision = Gate.evaluate(spec)
        assert decision["gates"]["slices"]["result"] == "fail"
        assert "takes malware" in decision["gates"]["slices"]["reason"]

    def test_a_slice_the_gate_does_not_know_is_refused(self, tmp_path: Path) -> None:
        spec = Slices.spec(tmp_path)
        spec["sets"].append(Slices.entry(tmp_path, "odd", "elsewhere", "malware", 5))
        _, decision = Gate.evaluate(spec)
        assert "unknown slice" in decision["gates"]["slices"]["reason"]

    def test_a_spec_that_does_not_ask_for_the_slice_run_is_judged_as_before(
        self, tmp_path: Path
    ) -> None:
        spec = Slices.spec(tmp_path)
        del spec["slices"]
        _, decision = Gate.evaluate(spec)
        assert "slices" not in decision["gates"]
