"""No-change proof: the full rows of two scans of the same units, compared unit by unit.

    python -I bench/proof/proofdiff.py PARENT.jsonl AFTER.jsonl [OUT_DIFFERING.txt]

Everything in a row is compared except `seconds` (wall-clock). Findings are compared as a multiset of their full tuples.
It prints counts only, and writes the differing unit keys (for the one rescan that separates nondeterminism from change)."""

from __future__ import annotations

import collections
import json
import sys
from pathlib import Path
from typing import Any


class ProofDiff:
    @staticmethod
    def load(path: str | Path) -> dict[str, dict[str, Any]]:
        """The rows of a scan by unit, each without its wall-clock `seconds` and with its findings sorted."""
        rows: dict[str, dict[str, Any]] = {}
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            row.pop("seconds", None)
            if "findings" in row:
                row["findings"] = sorted(
                    json.dumps(item, sort_keys=True) for item in row["findings"]
                )
            rows[row["file"]] = row
        return rows

    @staticmethod
    def compare(
        parent: dict[str, dict[str, Any]], after: dict[str, dict[str, Any]]
    ) -> dict[str, Any]:
        """Counts of the units in both, only in one, identical and differing, the fields that differ, and the differing keys."""
        common = parent.keys() & after.keys()
        by_field: collections.Counter[str] = collections.Counter()
        differing: list[str] = []
        for key in sorted(common):
            before, now = parent[key], after[key]
            if before == now:
                continue
            differing.append(key)
            for field in sorted(set(before) | set(now)):
                if before.get(field) != now.get(field):
                    by_field[field] += 1
        return {
            "parent": len(parent),
            "after": len(after),
            "common": len(common),
            "only_parent": len(parent.keys() - after.keys()),
            "only_after": len(after.keys() - parent.keys()),
            "identical": len(common) - len(differing),
            "differing": differing,
            "by_field": dict(by_field),
        }

    @classmethod
    def lines(cls, result: dict[str, Any]) -> list[str]:
        return [
            f"units parent {result['parent']} after {result['after']} common {result['common']} "
            f"only-parent {result['only_parent']} only-after {result['only_after']}",
            f"identical {result['identical']} differing {len(result['differing'])} by field {result['by_field']}",
        ]

    @classmethod
    def main(cls, argv: list[str]) -> int:
        if len(argv) < 2:
            print(__doc__)
            return 2
        result = cls.compare(cls.load(argv[0]), cls.load(argv[1]))
        print("\n".join(cls.lines(result)))
        if len(argv) > 2:
            keys = result["differing"]
            Path(argv[2]).write_text("\n".join(keys) + ("\n" if keys else ""), encoding="utf-8")
        return 0


if __name__ == "__main__":
    sys.exit(ProofDiff.main(sys.argv[1:]))
