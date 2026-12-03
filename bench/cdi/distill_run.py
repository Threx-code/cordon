"""Distil every ecosystem of a fact store and report how often a rule chosen without a family still covers that family (LL-51).

    python -m bench.cdi.distill_run --facts PATH --out DIR --commit SHA

`PATH` is a file of JSON lines, or a directory of them, each line one labelled release (`bench.cdi.distill.Unit`: key, label, family,
ecosystem, stratum, split, facts, and optionally missed, label_tier and scored). Each ecosystem is distilled alone, with the
leave-one-family-out check on. Over every candidate that made a claim, `covered` of `families` is the number the row asks for, with its
95% Wilson interval; a candidate with too few families to leave one out claims nothing and is counted apart.

Only counts leave this process: the printed line and the record written to `DIR/distill_run.json` hold numbers and the commit the
run was made at, never a unit key, a family name or a term. Where the fact store is mounted and where `DIR` lives is the caller's."""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

from bench.cdi.distill import Distiller, Unit
from bench.cdi.gate import Gate


class DistillRun:
    @staticmethod
    def read(path: str) -> list[Unit]:
        """Every unit in `path` (a file, or the `.jsonl` files of a directory in name order)."""
        base = Path(path)
        files = sorted(base.glob("*.jsonl")) if base.is_dir() else [base]
        units: list[Unit] = []
        for file in files:
            with file.open(encoding="utf-8") as handle:
                for line in handle:
                    if line.strip():
                        units.append(Unit(**json.loads(line)))
        return units

    @staticmethod
    def measure(units: list[Unit], commit: str) -> dict[str, Any]:
        """The record of one run: per ecosystem and in total, how many families the rules chosen covered when left out."""
        by_ecosystem: dict[str, list[Unit]] = defaultdict(list)
        for unit in units:
            by_ecosystem[unit.ecosystem].append(unit)
        ecosystems: dict[str, dict[str, Any]] = {}
        families = covered = candidates = claimless = 0
        for name in sorted(by_ecosystem):
            found = Distiller().distill(by_ecosystem[name]).candidate
            if found is None:
                ecosystems[name] = {"candidate": False}
                continue
            candidates += 1
            leave_out = found.get("out_of_family") or {}
            if leave_out.get("recall") is None:
                claimless += 1
                ecosystems[name] = {"candidate": True, "claim": False}
                continue
            families += leave_out["families"]
            covered += leave_out["covered"]
            ecosystems[name] = {
                "candidate": True,
                "claim": True,
                "families": leave_out["families"],
                "covered": leave_out["covered"],
            }
        low, high = Gate.wilson(covered, families)
        return {
            "kind": "DistillRun",
            "commit": commit,
            "units": len(units),
            "ecosystems": len(by_ecosystem),
            "candidates": candidates,
            "without_a_claim": claimless,
            "families": families,
            "covered": covered,
            "recall": round(covered / families, 4) if families else None,
            "wilson95": [round(low, 4), round(high, 4)],
            "per_ecosystem": ecosystems,
        }

    @staticmethod
    def main(argv: list[str] | None = None) -> int:
        parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
        parser.add_argument("--facts", required=True, help="the fact store: a .jsonl file or a directory of them")
        parser.add_argument("--out", required=True, help="the directory the record is written to")
        parser.add_argument("--commit", required=True, help="the commit the run is made at")
        args = parser.parse_args(argv)
        record = DistillRun.measure(DistillRun.read(args.facts), args.commit)
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "distill_run.json").write_text(json.dumps(record, indent=1, sort_keys=True), encoding="utf-8")
        counts = {k: v for k, v in record.items() if k != "per_ecosystem"}
        print(json.dumps(counts, sort_keys=True))
        return 0


if __name__ == "__main__":
    sys.exit(DistillRun.main())
