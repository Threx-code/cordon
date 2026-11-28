"""Acquiring a registry record (`intel acquire`): an ecosystem with no record source gives nothing and writes nothing, a name the
registry does not hold is not stored, and a record that is built is kept where a scan reads it. The stored file's readings:
a time with or without a zone, a file that is damaged, one from another store version, one with fields this version lacks.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.foundation.paths import StatePaths
from cordon_scanner.intel.registries.record_sources import acquire as module
from cordon_scanner.intel.registries.record_sources.acquire import RecordAcquire
from cordon_scanner.intel.registries.registry_record import (
    STORE_VERSION,
    RegistryRecord,
)


class Fixtures:
    """The fixtures the tests below use."""

    @pytest.fixture
    def store(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        monkeypatch.setattr(StatePaths, "default_cache_dir", staticmethod(lambda: tmp_path))
        return tmp_path / "registry-record"


class Source:
    """A record source that builds one fixed record (or none) from whatever documents it is handed."""

    def __init__(self, record: RegistryRecord | None) -> None:
        self.record_built = record
        self.built_from: list[Any] = []

    def record(self, name: str, version: str, documents: Any) -> RegistryRecord | None:
        self.built_from.append((name, version, documents))
        return self.record_built


class Kit:
    """Helpers the tests below share."""

    @staticmethod
    def a_record(**fields: Any) -> RegistryRecord:
        return RegistryRecord(
            ecosystem="pypi",
            name="demo",
            version="1.0",
            published="2026-01-01T00:00:00",
            **fields,
        )


class TestAcquire(Fixtures):
    def test_an_ecosystem_with_no_record_source_gives_nothing_and_writes_nothing(
        self, store: Path
    ) -> None:
        assert RecordAcquire.acquire("not-an-ecosystem", "demo", "1.0") is None
        assert not store.exists()

    def test_a_name_the_registry_does_not_hold_is_not_built_or_stored(
        self, store: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        source = Source(Kit.a_record())
        monkeypatch.setattr(
            module.RecordSources, "of", staticmethod(lambda ecosystem: source)
        )
        monkeypatch.setattr(
            module.RecordFetch, "documents", staticmethod(lambda *a, **k: None)
        )
        assert RecordAcquire.acquire("pypi", "demo", "1.0") is None
        assert source.built_from == [] and not store.exists()

    def test_a_record_the_source_cannot_build_is_not_stored(
        self, store: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        source = Source(None)
        monkeypatch.setattr(
            module.RecordSources, "of", staticmethod(lambda ecosystem: source)
        )
        monkeypatch.setattr(
            module.RecordFetch, "documents", staticmethod(lambda *a, **k: {"u": {}})
        )
        assert RecordAcquire.acquire("pypi", "demo", "1.0") is None
        assert source.built_from == [("demo", "1.0", {"u": {}})] and not store.exists()

    def test_a_built_record_is_kept_where_a_scan_reads_it_and_the_token_goes_to_the_fetch(
        self, store: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        record = Kit.a_record(prior_versions=3)
        source = Source(record)
        tokens: list[Any] = []

        def documents(
            src: Any, name: str, version: str, *, token: Any = None
        ) -> dict[str, Any]:
            tokens.append(token)
            return {"u": {}}

        monkeypatch.setattr(
            module.RecordSources, "of", staticmethod(lambda ecosystem: source)
        )
        monkeypatch.setattr(module.RecordFetch, "documents", staticmethod(documents))
        assert (
            RecordAcquire.acquire("pypi", "demo", "1.0", token="host-token") is record
        )
        assert tokens == ["host-token"]
        loaded = RegistryRecord.load("pypi", "demo", "1.0")
        assert loaded is not None and loaded.prior_versions == 3 and loaded == record


class TestTheStoredRecord(Fixtures):
    def write(self, store: Path, content: str, name: str = "demo@1.0") -> None:
        path = store / "pypi" / f"{name.replace('@', '%40')}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_a_saved_record_reads_back_equal_with_its_lists_as_tuples(
        self, tmp_path: Path
    ) -> None:
        record = Kit.a_record(hooks=("install",), prior_publishers=("a", "b"))
        record.save(tmp_path)
        assert RegistryRecord.load("pypi", "demo", "1.0", tmp_path) == record

    def test_a_record_that_was_never_stored_is_none(self, tmp_path: Path) -> None:
        assert RegistryRecord.load("pypi", "demo", "1.0", tmp_path) is None

    @pytest.mark.parametrize("content", ["{not json", "[]", "null", "5"])
    def test_a_damaged_file_or_one_that_is_not_a_record_is_none(
        self, store: Path, content: str
    ) -> None:
        self.write(store, content)
        assert RegistryRecord.load("pypi", "demo", "1.0") is None

    def test_a_record_from_another_store_version_is_none(self, store: Path) -> None:
        self.write(
            store,
            json.dumps(
                {
                    "store_version": STORE_VERSION + 1,
                    "ecosystem": "pypi",
                    "name": "demo",
                    "version": "1.0",
                }
            ),
        )
        assert RegistryRecord.load("pypi", "demo", "1.0") is None

    def test_a_field_this_version_does_not_know_is_ignored(self, store: Path) -> None:
        stored = {
            "store_version": STORE_VERSION,
            "ecosystem": "pypi",
            "name": "demo",
            "version": "1.0",
            "published": "2026-01-01T00:00:00",
            "invented": 1,
        }
        self.write(store, json.dumps(stored))
        loaded = RegistryRecord.load("pypi", "demo", "1.0")
        assert (
            loaded is not None
            and loaded.name == "demo"
            and not hasattr(loaded, "invented")
        )

    def test_a_file_missing_a_required_field_is_none_and_not_a_crash(
        self, store: Path
    ) -> None:
        self.write(store, json.dumps({"store_version": STORE_VERSION, "name": "demo"}))
        assert RegistryRecord.load("pypi", "demo", "1.0") is None


class TestPypiUploadTimes(Fixtures):
    def document(self, **parts: Any) -> dict[str, Any]:
        return {
            "info": {"name": "demo", "version": "1.0", "project_urls": None},
            **parts,
        }

    def test_a_time_with_a_zone_is_read_as_the_same_moment_without_one(self) -> None:
        assert RegistryRecord._when("2026-01-02T03:04:05Z") == RegistryRecord._when(
            "2026-01-02T03:04:05+00:00"
        )
        assert RegistryRecord._when("2026-01-02T03:04:05").tzinfo is None  # type: ignore[union-attr]

    @pytest.mark.parametrize("value", [None, "", 5, "yesterday"])
    def test_a_time_that_is_missing_or_unreadable_is_none(self, value: Any) -> None:
        assert RegistryRecord._when(value) is None

    def test_the_first_upload_of_a_release_dates_it_and_a_file_that_is_not_a_table_is_skipped(
        self,
    ) -> None:
        releases = {
            "1.0": [
                "junk",
                {"upload_time_iso_8601": "2026-01-05T00:00:00Z"},
                {"upload_time": "2026-01-03T00:00:00"},
            ]
        }
        record = RegistryRecord.from_pypi(self.document(releases=releases), "1.0")
        assert record is not None and record.published.startswith("2026-01-03")

    def test_a_release_the_index_does_not_list_is_dated_from_the_files_the_document_carries(
        self,
    ) -> None:
        urls = [
            "junk",
            {"upload_time_iso_8601": "2026-02-02T00:00:00Z"},
            {"upload_time_iso_8601": "2026-02-01T00:00:00Z"},
            {"upload_time": "bad"},
        ]
        record = RegistryRecord.from_pypi(self.document(releases={}, urls=urls), "1.0")
        assert record is not None and record.published.startswith("2026-02-01")

    def test_a_release_with_no_time_anywhere_has_no_record(self) -> None:
        assert (
            RegistryRecord.from_pypi(
                self.document(releases={"1.0": [{}]}, urls=[{}]), "1.0"
            )
            is None
        )
