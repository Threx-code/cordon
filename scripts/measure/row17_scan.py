"""Scan the archives `row17_fetch.py` fetched and count what the name-signal readers do with them (row 17).

Runs INSIDE a container with no network, started through `safe-run.sh` with the archives mounted read-only. Each
archive is scanned as a release (`Scanner.scan`), and a count is kept per ecosystem; nothing about a package leaves
the container, only counts.

Per ecosystem:

    files        archives scanned
    read         a reader found the package's own metadata and built an identity from it
    blocked      the name-risk rule is among what the policy gate blocks on
    warned       the name-risk rule was raised below a block
    unreadable   the scan finished and no reader found a metadata file (nothing to judge)
    error        the scan itself failed or timed out: its own count, never "blocked" (the CLI's exit status 2)
    other        blocked by some other rule (information only; the name-risk rule is not among the reasons)

    python3 row17_scan.py ARCHIVES_DIR OUT_DIR [--only ECOSYSTEM ...]
    python3 row17_scan.py --preflight ARCHIVE      one known-clean archive: must not be an error

Output: the table above on stdout, and the same counts as JSON in OUT_DIR/row17-counts.json.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
from collections import Counter
from pathlib import Path
from types import FrameType
from typing import ClassVar, Final

from cordon_scanner import Scanner
from cordon_scanner.decide.policy import PolicyGate
from cordon_scanner.detect.supply import name_risk
from cordon_scanner.foundation.config.settings import Config

SECONDS: Final = 120
FIELDS: Final = ("files", "read", "blocked", "warned", "unreadable", "error", "other")


class TimedOut(Exception):
    """A scan that did not finish in `SECONDS`."""


class Recorder:
    """Counts the identities readers built during the scan it brackets, from the notes every scan process wrote
    (`row17_hook/sitecustomize.py`): the scanner reads files in worker processes."""

    FOLDER: Final = Path(os.environ.get("ROW17_NOTES", "/tmp/row17-notes"))  # noqa: S108 - a scratch folder inside the no-network container

    @classmethod
    def reset(cls) -> None:
        cls.FOLDER.mkdir(parents=True, exist_ok=True)
        for note in cls.FOLDER.iterdir():
            note.unlink()

    @classmethod
    def seen(cls) -> int:
        return sum(note.stat().st_size for note in cls.FOLDER.iterdir())


class Measure:
    CONFIG: Final = Config.default().with_overrides(use_cache=False)

    @staticmethod
    def alarm(_signal: int, _frame: FrameType | None) -> None:
        raise TimedOut

    @classmethod
    def one(cls, scanner: Scanner, archive: Path) -> str:
        """The outcome of one archive: `error`, `blocked`, `warned`, `read` (clean) or `unreadable`, plus `other`."""
        Recorder.reset()
        signal.signal(signal.SIGALRM, cls.alarm)
        signal.alarm(SECONDS)
        try:
            report = scanner.scan(archive)
            triggering = PolicyGate.evaluate(report, cls.CONFIG.policy).triggering
        except TimedOut:
            return "error:timeout"
        except Exception as exc:  # noqa: BLE001 - any failure of the scan is the `error` count
            return f"error:{type(exc).__name__}"
        finally:
            signal.alarm(0)
        named = [f for f in report.findings if f.rule_id == name_risk.RULE]
        blocked_here = any(f.rule_id == name_risk.RULE for f in triggering)
        if blocked_here:
            return "blocked"
        if named:
            return "warned"
        if Recorder.seen():
            return "other" if triggering else "read"
        return "unreadable:other" if triggering else "unreadable"

    #: Each archive's outcome, kept in the output volume (never printed) for `row17_why.py`.
    outcomes: ClassVar[dict[str, str]] = {}

    @classmethod
    def ecosystem(cls, scanner: Scanner, directory: Path) -> Counter[str]:
        counts: Counter[str] = Counter()
        for archive in sorted(p for p in directory.iterdir() if p.is_file()):
            outcome = cls.one(scanner, archive)
            cls.outcomes[f"{directory.name}/{archive.name}"] = outcome
            counts["files"] += 1
            kind, _, detail = outcome.partition(":")
            if kind == "error":
                counts["error"] += 1
                counts[f"error-kind:{detail}"] += 1
                continue
            if kind in ("blocked", "warned", "other", "read"):
                counts["read"] += 1
            if kind in ("blocked", "warned"):
                counts[kind] += 1
            if kind == "unreadable":
                counts["unreadable"] += 1
            if kind == "other" or detail == "other":
                counts["other"] += 1
        return counts


class Command:
    @staticmethod
    def main() -> int:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("archives", nargs="?", type=Path)
        parser.add_argument("out", nargs="?", type=Path)
        parser.add_argument("--only", nargs="+")
        parser.add_argument("--preflight", type=Path)
        args = parser.parse_args()
        scanner = Scanner(Measure.CONFIG)
        if args.preflight is not None:
            outcome = Measure.one(scanner, args.preflight)
            print(f"preflight: {outcome[:80]}")
            return 2 if outcome.startswith("error") else 0
        if args.archives is None or args.out is None:
            parser.error("ARCHIVES_DIR and OUT_DIR are required")
        results: dict[str, dict[str, int]] = {}
        print("ecosystem " + " ".join(f"{f:>10}" for f in FIELDS))
        for directory in sorted(p for p in args.archives.iterdir() if p.is_dir()):
            if args.only and directory.name not in args.only:
                continue
            counts = Measure.ecosystem(scanner, directory)
            results[directory.name] = dict(counts)
            print(
                f"{directory.name:<9} " + " ".join(f"{counts[f]:>10,}" for f in FIELDS), flush=True
            )
            for key in sorted(k for k in counts if k.startswith("error-kind:")):
                print(f"  {key}: {counts[key]:,}", flush=True)
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "row17-counts.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
        (args.out / "row17-outcomes.json").write_text(
            json.dumps(Measure.outcomes), encoding="utf-8"
        )
        return 0


if __name__ == "__main__":
    sys.exit(Command.main())
