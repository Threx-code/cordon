"""OSV records and deltas at their edges: a reference with no kind, a last-known range that is not text, every optional part of an
advisory written out, and a change list with a stamp nothing reads or more changes than a day should hold."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.intel.advisories import advisories as advisories_module
from cordon_scanner.intel.advisories import osv_delta
from cordon_scanner.intel.advisories.advisories import DIGESTS_NAME, Advisory, AdvisoryFiles
from cordon_scanner.intel.advisories.osv_delta import OsvDelta
from cordon_scanner.intel.advisories.osv_import import OsvImport


class TestOsvRecords:
    def test_a_reference_of_no_kind_is_used_when_none_is_the_advisory(self) -> None:
        record = {"references": [{"type": "WEB", "url": "https://example.test/a"}]}
        assert OsvImport._reference_of(record) == "https://example.test/a"

    def test_a_last_known_range_that_is_not_text_gives_no_bound(self) -> None:
        affected = {"database_specific": {"last_known_affected_version_range": 5}}
        assert OsvImport._last_known_bound(affected) is None

    def test_an_advisory_is_written_with_every_part_it_has(self) -> None:
        advisory = Advisory(
            ecosystem="pypi",
            name="x",
            severity="high",
            aliases=("CVE-1",),
            symbols=("a/b:C",),
            introduced="1.0",
            fixed="1.1",
            last_affected="1.0.5",
        )
        written = OsvImport._advisory_to_dict(advisory)
        assert written["aliases"] == ["CVE-1"] and written["symbols"] == ["a/b:C"]
        assert (written["introduced"], written["fixed"], written["last_affected"]) == (
            "1.0",
            "1.1",
            "1.0.5",
        )


class TestAChangeList:
    @staticmethod
    def served(monkeypatch: pytest.MonkeyPatch, body: bytes) -> None:
        answers = iter([body])
        monkeypatch.setattr(
            OsvDelta,
            "_get",
            staticmethod(lambda path, *, byte_range=None, limit: next(answers, b"")),
        )

    def test_a_line_whose_stamp_nothing_reads_is_passed_over(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.served(monkeypatch, b"not a time,GHSA-1\n2026-01-02T00:00:00Z,GHSA-2\n")
        changes, complete = OsvDelta.changed_since("PyPI", 0.0)
        assert [record for _when, record in changes] == ["GHSA-2"] and complete is True

    def test_more_changes_than_the_limit_are_cut_and_said_incomplete(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(osv_delta, "MAX_CHANGES", 1)
        self.served(monkeypatch, b"2026-01-02T00:00:00Z,GHSA-1\n2026-01-03T00:00:00Z,GHSA-2\n")
        changes, complete = OsvDelta.changed_since("PyPI", 0.0)
        assert len(changes) == 1 and complete is False


class TestSyncedAdvisoryFiles:
    @staticmethod
    def synced(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setattr(advisories_module, "_REFUSED_SYNCED", set())
        monkeypatch.setattr(AdvisoryFiles, "user_sync_dir", staticmethod(lambda: tmp_path))

    def test_a_digest_manifest_that_is_not_a_table_records_nothing(self, tmp_path: Path) -> None:
        (tmp_path / DIGESTS_NAME).write_text("[]", encoding="utf-8")
        assert AdvisoryFiles._digest_manifest(tmp_path) == {}

    def test_a_synced_file_with_no_manifest_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        self.synced(monkeypatch, tmp_path)
        (tmp_path / "feed.json").write_text("{}", encoding="utf-8")
        assert AdvisoryFiles.trusted_user_file("feed.json") is None

    def test_a_synced_file_that_cannot_be_hashed_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        self.synced(monkeypatch, tmp_path)
        (tmp_path / "feed.json").write_text("{}", encoding="utf-8")
        (tmp_path / DIGESTS_NAME).write_text("{}", encoding="utf-8")

        def refuse(path: Path) -> str:
            raise OSError("gone")

        monkeypatch.setattr(advisories_module.LocalSeal, "valid", staticmethod(lambda n, m: True))
        monkeypatch.setattr(AdvisoryFiles, "digest_of", staticmethod(refuse))
        assert AdvisoryFiles.trusted_user_file("feed.json") is None


class TestRefreshingOneEcosystem:
    def test_records_nobody_could_fetch_and_records_with_no_advisory_leave_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        written: list[dict[str, Any]] = []
        monkeypatch.setattr(
            OsvDelta,
            "changed_since",
            staticmethod(lambda name, since: ([(2.0, "B"), (1.0, "A")], True)),
        )
        monkeypatch.setattr(
            OsvDelta, "_load", staticmethod(lambda ecosystem: {"upsert": {"B": [{}]}})
        )
        monkeypatch.setattr(
            OsvDelta,
            "_record",
            staticmethod(lambda name, identifier: None if identifier == "A" else {}),
        )
        monkeypatch.setattr(
            OsvImport, "advisories_from_osv_record", staticmethod(lambda ecosystem, record: [])
        )
        monkeypatch.setattr(
            OsvDelta, "_write", staticmethod(lambda eco, state: written.append(state))
        )
        OsvDelta.refresh_ecosystem("pypi", 0.0)
        assert written[0]["upsert"] == {}
