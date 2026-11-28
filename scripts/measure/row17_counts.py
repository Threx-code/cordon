"""Print the counts the row 17 scans wrote (`row17_scan.py`), one table over every OUT_DIR/*/row17-counts.json: counts only."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Final

FIELDS: Final = ("files", "read", "blocked", "warned", "unreadable", "error", "other")


class Table:
    @staticmethod
    def main(out: Path) -> int:
        print("ecosystem " + " ".join(f"{f:>10}" for f in FIELDS))
        for path in sorted(out.glob("*/row17-counts.json")):
            for ecosystem, counts in sorted(json.loads(path.read_text(encoding="utf-8")).items()):
                print(
                    f"{ecosystem:<9} " + " ".join(f"{counts.get(f, 0):>10,}" for f in FIELDS),
                    flush=True,
                )
                for key in sorted(k for k in counts if k.startswith("error-kind:")):
                    print(f"  {key}: {counts[key]:,}")
        return 0


if __name__ == "__main__":
    sys.exit(Table.main(Path(sys.argv[1])))
