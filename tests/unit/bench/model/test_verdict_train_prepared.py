"""A prepared rows file is the rows `load` returned, and is refused when it is not whole.

```
  load(a) ──► (data, size) ── dump_prepared ──► rows.jsonl ── read_prepared ──► (data, size)
```
The file is one `{"__size__": ...}` line, then one row a line; nothing else is read. That a fit from
the file is the fit from the scans is measured by `bench/model/prepared_check.py`, where the numerical
libraries are installed.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from support import ROOT as REPO

sys.path.insert(0, str(REPO / "bench" / "model"))

from prepared_check import PreparedCheck
from verdict_train import VerdictTrain


class Prepared:
    """A prepared file written from constructed scans."""

    @staticmethod
    def written(folder: Path) -> Path:
        data, size = PreparedCheck.load(PreparedCheck.inputs(folder))
        target = folder / "prepared.jsonl"
        VerdictTrain.dump_prepared(data, size, target)
        return target


class TestAPreparedFileIsTheLoadedRows:
    def test_the_dump_reads_back_as_the_rows_and_the_denominators(self, tmp_path: Path) -> None:
        data, size = PreparedCheck.load(PreparedCheck.inputs(tmp_path))
        target = Prepared.written(tmp_path)
        again, size_again = VerdictTrain.read_prepared(target)
        assert again == data and size_again == size
        first = json.loads(target.read_text(encoding="utf-8").splitlines()[0])
        assert first.keys() == {"__size__"}
        assert sum(sum(half.values()) for half in first["__size__"].values()) > 0


class TestAPreparedFileIsRefusedWhenItIsNotWhole:
    def test_one_without_the_size_line(self, tmp_path: Path) -> None:
        target = Prepared.written(tmp_path)
        lines = target.read_text(encoding="utf-8").splitlines()
        target.write_text("\n".join(lines[1:]), encoding="utf-8")
        with pytest.raises(SystemExit, match="size"):
            VerdictTrain.read_prepared(target)

    def test_a_row_with_a_field_missing(self, tmp_path: Path) -> None:
        target = Prepared.written(tmp_path)
        lines = target.read_text(encoding="utf-8").splitlines()
        row = json.loads(lines[1])
        del row["family"]
        lines[1] = json.dumps(row)
        target.write_text("\n".join(lines), encoding="utf-8")
        with pytest.raises(SystemExit, match="fields"):
            VerdictTrain.read_prepared(target)

    def test_no_corpus_and_no_file(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setattr(sys, "argv", ["verdict_train.py", "--out", str(tmp_path / "x.gz")])
        with pytest.raises(SystemExit):
            VerdictTrain.main()
