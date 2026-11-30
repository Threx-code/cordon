"""Check a development and held-out split against the claim and lineage rules (SI-R2, SI-R3).

    python -m bench.cdi.split_run --manifest PATH --out DIR --commit SHA [--catalogue N]

`PATH` is a file of JSON lines, or a directory of them, each line one unit of a split: `split` (dev or held), `label` (malware or
legitimate), `family` (the campaign or family of a malware unit, "" otherwise) and optionally `scan` (the unit's scan row, which the lineage
check needs). `--catalogue` is the number of legitimate units the whole catalogue holds, which sets the plan size.

The claim checks are `bench.cdi.claims.Claims` (the sizes a split is refused below, the plan sizes it is short of, the diversity of the held-out
malware) and the lineage check is `bench.cdi.lineage.Lineage.overlap` of the development scans against the held-out ones, by content key.

Only numbers and yes or no leave this process: the printed line and `DIR/split_run.json` hold counts, the share of the largest family, the
commit and which checks held, never a family name, a unit name or a reason's text. Where the manifest is mounted and where `DIR` lives is the
caller's."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from bench.cdi.claims import LEGIT_FLOOR, MALWARE_FLOOR, MIN_FAMILIES, Claims
from bench.cdi.lineage import Lineage


class SplitRun:
    @staticmethod
    def read(path: str) -> list[dict[str, Any]]:
        """Every row in `path` (a file, or the `.jsonl` files of a directory in name order)."""
        base = Path(path)
        files = sorted(base.glob("*.jsonl")) if base.is_dir() else [base]
        rows: list[dict[str, Any]] = []
        for file in files:
            with file.open(encoding="utf-8") as handle:
                rows.extend(json.loads(line) for line in handle if line.strip())
        return rows

    @staticmethod
    def measure(
        rows: list[dict[str, Any]], commit: str, catalogue: int | None = None
    ) -> dict[str, Any]:
        held_malware = [r for r in rows if r["split"] == "held" and r["label"] == "malware"]
        held_legit = [r for r in rows if r["split"] == "held" and r["label"] == "legitimate"]
        dev_malware = [r for r in rows if r["split"] == "dev" and r["label"] == "malware"]
        families = [str(r.get("family", "")) for r in held_malware]
        counts = Counter(families)
        top = max(counts.values()) if counts else 0
        sizes = Claims.sizes(len(held_malware), len(held_legit))
        diversity = Claims.diversity(families, len(dev_malware))
        short = Claims.short_of_plan(len(held_malware), len(held_legit), catalogue)
        train = {
            str(r.get("unit", i)): r["scan"]
            for i, r in enumerate(rows)
            if r["split"] == "dev" and r.get("scan")
        }
        held = {
            str(r.get("unit", i)): r["scan"]
            for i, r in enumerate(rows)
            if r["split"] == "held" and r.get("scan")
        }
        overlap = Lineage.overlap(train, held)
        return {
            "kind": "SplitRun",
            "commit": commit,
            "held_malware": len(held_malware),
            "held_legitimate": len(held_legit),
            "dev_malware": len(dev_malware),
            "malware_floor": MALWARE_FLOOR,
            "legitimate_floor": LEGIT_FLOOR,
            "malware_floor_met": len(held_malware) >= MALWARE_FLOOR,
            "legitimate_floor_met": len(held_legit) >= LEGIT_FLOOR,
            "size_refusals": len(sizes),
            "short_of_plan": len(short),
            "families": len(counts),
            "min_families": MIN_FAMILIES,
            "largest_family_share": round(top / len(families), 4) if families else None,
            "dev_at_least_held": len(dev_malware) >= len(held_malware),
            "diversity_refusals": len(diversity),
            "claimable": not sizes and not diversity,
            "scans_dev": len(train),
            "scans_held": len(held),
            "lineage": overlap,
        }

    @staticmethod
    def main(argv: list[str] | None = None) -> int:
        parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
        parser.add_argument(
            "--manifest",
            required=True,
            help="the split manifest: a .jsonl file or a directory of them",
        )
        parser.add_argument("--out", required=True, help="the directory the record is written to")
        parser.add_argument("--commit", required=True, help="the commit the run is made at")
        parser.add_argument(
            "--catalogue", type=int, help="the legitimate units the whole catalogue holds"
        )
        args = parser.parse_args(argv)
        record = SplitRun.measure(SplitRun.read(args.manifest), args.commit, args.catalogue)
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "split_run.json").write_text(
            json.dumps(record, indent=1, sort_keys=True), encoding="utf-8"
        )
        print(json.dumps(record, sort_keys=True))
        return 0


if __name__ == "__main__":
    sys.exit(SplitRun.main())
