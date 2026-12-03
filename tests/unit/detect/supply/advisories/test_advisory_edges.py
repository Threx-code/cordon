"""The advisory detector on the answers it rarely gets: a database that fails its checks, a build date that is not a date, a registry it cannot read, a record that is not the shipped kind (`detect/supply/advisories`)."""

from __future__ import annotations

import types
from typing import Any

import pytest

from cordon_scanner.detect.base import GraphUnit
from cordon_scanner.detect.supply.advisories import detector as detector_module
from cordon_scanner.detect.supply.advisories.detector import AdvisoryDetector
from cordon_scanner.detect.supply.advisories.distinct import DistinctAdvisories
from cordon_scanner.detect.supply.advisories.findings import AdvisoryFinding
from cordon_scanner.intel.registry import AdvisoryFiles, FeedStore


class Kit:
    @staticmethod
    def detector(built_at: str = "") -> AdvisoryDetector:
        meta = types.SimpleNamespace(built_at=built_at, record_count=3, sources=())
        database = types.SimpleNamespace(meta=meta, for_package=lambda *a, **k: ())
        return AdvisoryDetector(database)  # type: ignore[arg-type]

    @staticmethod
    def dependency(**fields: Any) -> Any:
        values: dict[str, Any] = {
            "ecosystem": "npm",
            "name": "x",
            "version": None,
            "declared_spec": "^1.0.0",
            "declared_in": None,
        }
        return types.SimpleNamespace(**(values | fields))


class TestTheDatabaseNotes:
    def test_files_refused_and_files_not_synced_are_each_reported(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(AdvisoryFiles, "tampered_files", staticmethod(lambda: ["a.json"]))
        monkeypatch.setattr(AdvisoryFiles, "refused_synced_files", staticmethod(lambda: ["b.json"]))
        detector = Kit.detector()
        monkeypatch.setattr(AdvisoryDetector, "_database_age_note", lambda self: "AGE")
        monkeypatch.setattr(AdvisoryDetector, "_database_scope_note", lambda self: None)
        out: list[Any] = []
        detector._database_notes(out)
        assert len(out) == 3
        assert out[2] == "AGE"

    def test_a_build_date_that_is_not_a_date_is_not_stale(self) -> None:
        assert Kit.detector("not a date")._database_age_note() is None

    def test_data_built_long_ago_is_reported_as_stale(self) -> None:
        note = Kit.detector("2000-01-01T00:00:00Z")._database_age_note()
        assert note is not None
        assert "day(s) old" in note.message


class TestTheAnswersItCannotGive:
    def test_a_package_with_no_version_gets_the_generic_advice(self) -> None:
        advice = Kit.detector()._advise(Kit.dependency())
        assert advice == "Upgrade to a version the advisory does not name."

    def test_a_feed_that_cannot_be_read_gives_no_provisional_verdicts(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(ecosystem: str) -> list[Any]:
            raise OSError("gone")

        monkeypatch.setattr(FeedStore, "read_provisional", staticmethod(refuse))
        assert Kit.detector()._provisional("npm") == []

    def test_a_registry_that_cannot_be_read_serves_no_release(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.intel.registry import ArchiveSources

        def refuse(ecosystem: str, name: str) -> list[str]:
            raise OSError("down")

        monkeypatch.setattr(ArchiveSources, "versions", staticmethod(refuse))
        ctx = types.SimpleNamespace(offline=False)
        assert AdvisoryDetector._served(Kit.dependency(), ctx) == frozenset()  # type: ignore[arg-type]

    def test_the_manifest_of_an_installed_copy_has_no_range_resolved(self) -> None:
        dependency = Kit.dependency(declared_in="a/node_modules/x/package.json")
        assert list(Kit.detector()._admitted_malware(dependency, None)) == []  # type: ignore[arg-type]

    def test_a_repository_recorded_as_malicious_is_reported_for_a_record_without_a_version(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(AdvisoryDetector, "_own_records", lambda self, d: ())
        monkeypatch.setattr(
            AdvisoryDetector, "_repository_matches", lambda self, d: ("repo", ["advisory"])
        )
        monkeypatch.setattr(AdvisoryFinding, "finding", classmethod(lambda cls, *a, **k: "FINDING"))
        monkeypatch.setattr(detector_module.DistinctAdvisories, "of", staticmethod(lambda r: []))
        found = list(Kit.detector()._record_findings(Kit.dependency(declared_spec=None), None))  # type: ignore[arg-type]
        assert found == ["FINDING"]


class TestARecordThatIsNotTheShippedKind:
    def test_one_that_is_not_a_dataclass_is_kept_as_it_is(self) -> None:
        def record(identifier: str) -> Any:
            return types.SimpleNamespace(
                severity="high", is_range=False, identifier=identifier, aliases=()
            )

        first, second = record("A-1"), record("B-2")
        assert DistinctAdvisories._one([first, second]) is first


class TestWhatTheDetectorSaysWhenTheDataIsThin:
    def test_an_empty_database_is_reported_and_nothing_is_checked(self) -> None:
        database = types.SimpleNamespace(is_empty=True)
        unit = GraphUnit.__new__(GraphUnit)
        found = list(AdvisoryDetector(database).inspect(unit, None))  # type: ignore[arg-type]
        assert [f.rule_id for f in found] == ["OPERATIONAL.ADVISORY.EMPTY"]

    def test_a_hold_the_feed_keeps_on_a_release_is_added_to_its_findings(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(AdvisoryDetector, "_own_records", lambda self, d: ())
        monkeypatch.setattr(AdvisoryDetector, "_provisional_hold", lambda self, d, f, c: "HELD")
        monkeypatch.setattr(AdvisoryDetector, "_repository_matches", lambda self, d: None)
        unit = types.SimpleNamespace(
            dependencies=[Kit.dependency(local=False, declared_spec=None, version="1.0")]
        )
        ctx = types.SimpleNamespace(package_distribution=False)
        findings: list[Any] = []
        Kit.detector()._dependency_findings(ctx, findings, unit, None)  # type: ignore[arg-type]
        assert findings == ["HELD"]

    def test_advice_for_a_database_that_lists_affected_releases_names_the_highest(self) -> None:
        record = types.SimpleNamespace(fixed=None, versions=("1.0", "1.1"), affects=lambda v: True)
        database = types.SimpleNamespace(for_package=lambda *a, **k: [record])
        advice = AdvisoryDetector(database)._advise(  # type: ignore[arg-type]
            Kit.dependency(version="1.0")
        )
        assert advice.startswith("Upgrade past 1.1:")

    def test_a_release_the_feed_holds_is_paused_by_name_and_exact_version(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        held = [{"name": "X", "versions": ["1.0"], "id": "P-1", "summary": "flagged"}]
        monkeypatch.setattr(AdvisoryDetector, "_provisional", lambda self, ecosystem: held)
        dependency = Kit.dependency(
            version="1.0", purl="pkg:npm/x@1.0", project=None, declared_in="package.json"
        )
        ctx = types.SimpleNamespace(
            scorer=types.SimpleNamespace(score=lambda severity, confidence: 5)
        )
        finding = Kit.detector()._provisional_hold(dependency, [], ctx)  # type: ignore[arg-type]
        assert finding is not None
        assert finding.rule_id == detector_module.PROVISIONAL_RULE
        assert "P-1" in finding.message

    def test_advice_for_records_that_name_no_release_is_the_generic_advice(self) -> None:
        record = types.SimpleNamespace(fixed=None, versions=(), affects=lambda v: True)
        database = types.SimpleNamespace(for_package=lambda *a, **k: [record])
        advice = AdvisoryDetector(database)._advise(  # type: ignore[arg-type]
            Kit.dependency(version="1.0")
        )
        assert advice == "Upgrade to a version the advisory does not name."
