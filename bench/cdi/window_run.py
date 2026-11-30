"""Report one captured window: what the scanner's content caught of the units labelled by upstream evidence or two readers (LL-89, LL-92, LL-93, LL-96).

    python -m bench.cdi.window_run --units PATH --out DIR --head SHA --facts-version V --starts-on D --ends-on D
                                   [--never-captured N] [--train-classes PATH] [--frozen PATH]

`PATH` is a file of JSON lines, or a directory of them, each line one release captured in the window (`bench.cdi.window.WindowUnit`: unit,
labelled_by (a list of upstream, readers or teacher), caught_by (content_human, content_learned, advisory or none), and optionally
attack_class, first_of_family and label_delay_days). `--train-classes` is a JSON list of the attack classes the training set holds; without
it no class is flagged. `--frozen` is the record an earlier run of this window wrote: when its head or facts version is not the one given
now, the run is refused (a later head scores the next window).

Only counts leave this process: the printed line and `DIR/window_run.json` hold numbers, the dates, the head and the facts version, never a
unit name, an attack-class name or a label. Where the units are mounted and where `DIR` lives is the caller's."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from bench.cdi.window import FrozenWindow, RescoreRefused, WindowReport, WindowUnit


class WindowRun:
    @staticmethod
    def read(path: str) -> list[WindowUnit]:
        """Every unit in `path` (a file, or the `.jsonl` files of a directory in name order)."""
        base = Path(path)
        files = sorted(base.glob("*.jsonl")) if base.is_dir() else [base]
        units: list[WindowUnit] = []
        for file in files:
            with file.open(encoding="utf-8") as handle:
                for line in handle:
                    if line.strip():
                        row = json.loads(line)
                        row["labelled_by"] = frozenset(row.get("labelled_by") or ())
                        units.append(WindowUnit(**row))
        return units

    @staticmethod
    def counted(figure: dict[str, Any] | None) -> dict[str, Any] | None:
        """A figure as counts and bounds, or None when nothing was counted."""
        if figure is None:
            return None
        return {key: figure[key] for key in ("k", "n", "low", "high")}

    @staticmethod
    def measure(
        units: list[WindowUnit],
        *,
        head: str,
        facts_version: str,
        starts_on: str,
        ends_on: str,
        never_captured: int = 0,
        train_classes: frozenset[str] | None = None,
        frozen: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """The record of one window. `RescoreRefused` when `frozen` was made by another head or facts version."""
        if frozen is not None:
            FrozenWindow.rescore(frozen, head, facts_version)
        report = WindowReport.of(
            units, starts_on, ends_on, never_captured=never_captured, train_classes=train_classes
        )
        counted = WindowRun.counted
        return {
            "kind": "WindowRun",
            "head": head,
            "facts_version": facts_version,
            "starts_on": starts_on,
            "ends_on": ends_on,
            "units": len(units),
            "denominator": report["denominator"],
            "teacher_only": report["teacher_only"],
            "content_recall": counted(report["content_recall"]),
            "advisory_catches": counted(report["advisory_catches"]),
            "advisory_counts_as_learning": report["advisory_counts_as_learning"],
            "machine_share": counted(report["machine_share"]),
            "machine_share_unmeasured": report["machine_share_unmeasured"],
            "within_24h": counted(report["time_to_catch"]["within_24h"]),
            "within_7d": counted(report["time_to_catch"]["within_7d"]),
            "uncaught_at_end_of_watch": counted(report["time_to_catch"]["uncaught"]),
            "median_hours_to_catch": report["time_to_catch"]["median_hours"],
            "watched": report["time_to_catch"]["watched"],
            "first_of_family_recall": counted(report["first_of_family_recall"]),
            "sibling_recall": counted(report["sibling_recall"]),
            "family_position_unknown": report["family_position_unknown"],
            "unlabelled_unknown": report["unlabelled_unknown"],
            "never_captured": report["never_captured"],
            "never_captured_share": report["never_captured_share"],
            "label_delay_median_days": (report["label_delay_days"] or {}).get("median"),
            "label_delay_n": (report["label_delay_days"] or {}).get("n", 0),
            "classes": len(report["by_class"]),
            "new_classes": len(report["new_classes"]),
            "frozen": FrozenWindow.freeze(units, head, facts_version),
        }

    @staticmethod
    def main(argv: list[str] | None = None) -> int:
        parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
        parser.add_argument(
            "--units",
            required=True,
            help="the window's units: a .jsonl file or a directory of them",
        )
        parser.add_argument("--out", required=True, help="the directory the record is written to")
        parser.add_argument(
            "--head", required=True, help="the scanner commit that scored the window"
        )
        parser.add_argument(
            "--facts-version", required=True, help="the facts version that scored it"
        )
        parser.add_argument("--starts-on", required=True)
        parser.add_argument("--ends-on", required=True)
        parser.add_argument("--never-captured", type=int, default=0)
        parser.add_argument(
            "--train-classes", help="a JSON list of the attack classes the training set holds"
        )
        parser.add_argument("--frozen", help="the record an earlier run of this window wrote")
        args = parser.parse_args(argv)
        train = (
            frozenset(json.loads(Path(args.train_classes).read_text(encoding="utf-8")))
            if args.train_classes
            else None
        )
        frozen = (
            json.loads(Path(args.frozen).read_text(encoding="utf-8")).get("frozen")
            if args.frozen
            else None
        )
        try:
            record = WindowRun.measure(
                WindowRun.read(args.units),
                head=args.head,
                facts_version=args.facts_version,
                starts_on=args.starts_on,
                ends_on=args.ends_on,
                never_captured=args.never_captured,
                train_classes=train,
                frozen=frozen,
            )
        except RescoreRefused:
            print(json.dumps({"kind": "WindowRun", "refused": "rescore"}, sort_keys=True))
            return 2
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "window_run.json").write_text(
            json.dumps(record, indent=1, sort_keys=True), encoding="utf-8"
        )
        print(json.dumps({k: v for k, v in record.items() if k != "frozen"}, sort_keys=True))
        return 0


if __name__ == "__main__":
    sys.exit(WindowRun.main())
