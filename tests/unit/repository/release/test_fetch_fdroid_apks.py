"""`scripts/checks/fetch_fdroid_apks.py`: the GPL apps a test job reads are the ones whose SHA-256 is recorded, and only from F-Droid.

The jobs fetch them into the runner's temporary folder; a download that is not the recorded file is deleted and fails the job.
These tests serve fake files from a stand-in for f-droid.org, so nothing is downloaded.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import re
import sys
import urllib.request
from pathlib import Path

import pytest

from support import ROOT

_spec = importlib.util.spec_from_file_location(
    "fetch_fdroid_apks", ROOT / "scripts" / "checks" / "fetch_fdroid_apks.py"
)
assert _spec is not None and _spec.loader is not None
fetcher = importlib.util.module_from_spec(_spec)
sys.modules["fetch_fdroid_apks"] = fetcher
_spec.loader.exec_module(fetcher)
Apps = fetcher.Apps
Mismatch = fetcher.Mismatch

TABLE = (
    ROOT / "tests" / "unit" / "data" / "rule_reference" / "android" / "fdroid" / "PROVENANCE.tsv"
)
HEADER = "file\tsha256\tsource\tlicence\tpackage\tversion\n"


class Served:
    """A stand-in for the repository host: each URL answers with the bytes given for it."""

    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = files
        self.asked: list[str] = []

    def __call__(self, url: str, timeout: float = 0):
        self.asked.append(url)
        return io.BytesIO(self.files[url])


class Table:
    @staticmethod
    def write(tmp_path: Path, *rows: tuple[str, bytes, str, str]) -> Path:
        """Rows of (file, content, source, licence); the recorded hash is the content's."""
        lines = [
            f"{name}\t{hashlib.sha256(body).hexdigest()}\t{source}\t{licence}\tpkg\t1\n"
            for name, body, source, licence in rows
        ]
        path = tmp_path / "PROVENANCE.tsv"
        path.write_text(HEADER + "".join(lines), encoding="utf-8")
        return path


GPL = "https://f-droid.org/repo/a.gpl_1.apk"
MIT = "https://f-droid.org/repo/b.mit_2.apk"


class TestOnlyTheGplAppsAreFetched:
    def test_a_permissively_licensed_app_is_committed_and_not_fetched(
        self, tmp_path, monkeypatch
    ) -> None:
        table = Table.write(
            tmp_path,
            ("a.gpl_1.apk", b"gpl", GPL, "GPL-3.0-only"),
            ("b.mit_2.apk", b"mit", MIT, "MIT"),
        )
        served = Served({GPL: b"gpl"})
        monkeypatch.setattr(urllib.request, "urlopen", served)
        fetched = Apps.fetch(table, tmp_path / "apks")
        assert [p.name for p in fetched] == ["a.gpl_1.apk"] and served.asked == [GPL]
        assert fetched[0].read_bytes() == b"gpl"

    def test_the_committed_table_has_twelve_to_fetch_and_all_from_f_droid(self) -> None:
        rows = Apps.rows(TABLE)
        assert len(rows) == 12
        assert all(row["source"].startswith("https://f-droid.org/repo/") for row in rows)
        assert all(row["licence"].startswith("GPL") for row in rows)


class TestAFileThatDoesNotMatchItsRecordedHash:
    def test_it_is_deleted_and_the_job_fails(self, tmp_path, monkeypatch) -> None:
        table = Table.write(tmp_path, ("a.gpl_1.apk", b"gpl", GPL, "GPL-3.0-only"))
        monkeypatch.setattr(urllib.request, "urlopen", Served({GPL: b"changed"}))
        with pytest.raises(Mismatch, match="expected"):
            Apps.fetch(table, tmp_path / "apks")
        assert list((tmp_path / "apks").iterdir()) == []


class TestARowThatAsksForAnotherPlace:
    @pytest.mark.parametrize(
        "source",
        [
            "http://f-droid.org/repo/a.apk",
            "https://example.com/repo/a.apk",
            "https://f-droid.org.evil.test/repo/a.apk",
        ],
    )
    def test_only_the_f_droid_repository_is_fetched(self, tmp_path, source) -> None:
        table = Table.write(tmp_path, ("a.apk", b"x", source, "GPL-3.0-only"))
        with pytest.raises(Mismatch, match=re.escape("not https://f-droid.org/repo/")):
            Apps.rows(table)

    def test_a_name_that_climbs_out_of_the_folder_is_refused(self, tmp_path) -> None:
        table = Table.write(
            tmp_path, ("../a.apk", b"x", "https://f-droid.org/repo/a.apk", "GPL-3.0-only")
        )
        with pytest.raises(Mismatch, match="plain file name"):
            Apps.rows(table)
