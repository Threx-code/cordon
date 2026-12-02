#!/usr/bin/env python3
"""Check that a fit from a prepared rows file is the fit from the scans it was dumped from.

```
  scans ── load ──► rows ── dump_prepared ──► rows.jsonl
    │                                            │
    └── verdict_train ──► model, report          └── verdict_train --prepared ──► model, report
                          └────────── the same, field for field ──────────┘
```
A measurement, run where numpy and scikit-learn are installed (the refit image); it is not a test, so it
cannot skip. The inputs are constructed here: small, with no name or content from any corpus. The
model is compared whole except `manifest.trained_on.inputs`, which names the files each run read.

    python bench/model/prepared_check.py        exit 0 and "identical" when the two fits agree
"""

from __future__ import annotations

import argparse
import gzip
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from verdict_train import VerdictTrain  # noqa: E402


class PreparedCheck:
    """Constructed scans, the files `load` reads them from, and a fit through `main`."""

    BENIGN = 160
    MALWARE = 80

    @staticmethod
    def word(n: int, stem: str) -> str:
        """A name with no digit in it: a trailing number would be cut as a version, and every unit
        would share one package and so one half."""
        letters = "abcdefghij"
        return stem + "".join(letters[int(d)] for d in f"{n:03d}")

    @staticmethod
    def scan(unit: str, rule: str | None, files: int) -> dict:
        findings = (
            [[rule, "high", "high", "suspicious", "package/index.js", 1, "h"]] if rule else []
        )
        return {
            "file": unit,
            "exit": 0,
            "findings": findings,
            "verdict": {"area": "npm", "package": {"files": float(files), "scripts": 1.0}},
        }

    @classmethod
    def inputs(cls, folder: Path) -> list[str]:
        """The arguments `verdict_train` takes for constructed scans written into `folder`."""
        benign = [
            f"npm/{cls.word(n, 'bn')}/{cls.word(n, 'bn')}-1.0.0.tgz" for n in range(cls.BENIGN)
        ]
        malware = [
            f"datadog/npm/2026-01-01/{cls.word(n, 'mw')}-1.0.0.tgz" for n in range(cls.MALWARE)
        ]
        (folder / "corpus.txt").write_text("\n".join(benign), encoding="utf-8")
        rules = ["SUSPECT.A.001", "SUSPECT.B.001", None, None]
        rows = [cls.scan(u, rules[n % 4], 3 + n % 5) for n, u in enumerate(benign)]
        (folder / "benign.jsonl").write_text(
            "\n".join(json.dumps(r) for r in rows), encoding="utf-8"
        )
        rows = [
            cls.scan(u, "MALWARE.X.001" if n % 4 else "SUSPECT.A.001", 1 + n % 3)
            for n, u in enumerate(malware)
        ]
        (folder / "malware.jsonl").write_text(
            "\n".join(json.dumps(r) for r in rows), encoding="utf-8"
        )
        return [
            "--corpus",
            str(folder / "corpus.txt"),
            "--benign",
            str(folder / "benign.jsonl"),
            "--malware",
            str(folder / "malware.jsonl"),
        ]

    @staticmethod
    def load(args: list[str]):
        """`VerdictTrain.load` on the inputs `inputs` returned."""
        space = argparse.Namespace(
            adjudication=[],
            features=[],
            override=[],
            registry=[],
            registry_scans=[],
            labelled=[],
            benchmark=None,
            eco=None,
            family_map=None,
            established=None,
            corpus=Path(args[1]),
            benign=Path(args[3]),
            malware=Path(args[5]),
            registry_units=None,
        )
        return VerdictTrain.load(space)

    @staticmethod
    def fit(args: list[str], out: Path, report: Path) -> tuple[dict, str]:
        """The model (without the inputs it names) and the report text of one `main` run."""
        saved = sys.argv
        sys.argv = ["verdict_train.py", *args, "--out", str(out), "--report", str(report)]
        try:
            VerdictTrain.main()
        finally:
            sys.argv = saved
        with gzip.open(out, "rt", encoding="utf-8") as handle:
            model = json.load(handle)
        model["manifest"]["trained_on"].pop("inputs")
        return model, report.read_text(encoding="utf-8")

    @classmethod
    def main(cls) -> int:
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            args = cls.inputs(folder)
            data, size = cls.load(args)
            prepared = folder / "prepared.jsonl"
            VerdictTrain.dump_prepared(data, size, prepared)
            scans = cls.fit(args, folder / "a.json.gz", folder / "a.json")
            rows = cls.fit(
                ["--prepared", str(prepared)], folder / "b.json.gz", folder / "b.json"
            )
        trained = scans[0]["manifest"]["trained_on"]
        if not (trained["malware"] > 0 and trained["benign"] > 0 and scans[0]["rules"]):
            print("DEGENERATE: the constructed fit trained on nothing")
            return 2
        same_model = json.dumps(scans[0], sort_keys=True) == json.dumps(rows[0], sort_keys=True)
        same_report = scans[1] == rows[1]
        print("model", "identical" if same_model else "DIFFERENT")
        print("report", "identical" if same_report else "DIFFERENT")
        return 0 if same_model and same_report else 1


if __name__ == "__main__":
    raise SystemExit(PreparedCheck.main())
