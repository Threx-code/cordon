"""When a registry says each release was published, and which release is old enough to compare with (`intel/registries/release_history.py`):
how a time is read, which registry answers, what a failed answer leaves, and how the established release is chosen. Registries are stand-ins."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, ClassVar

import pytest

from cordon_scanner.intel.registries.archive_sources.table import ArchiveSources
from cordon_scanner.intel.registries.record_sources.base import RecordBuilder, RecordFetch
from cordon_scanner.intel.registries.record_sources.table import RecordSources
from cordon_scanner.intel.registries.registry_request import RegistryError
from cordon_scanner.intel.registries.release_history import MIN_AGE_DAYS, ReleaseHistory

NOW = datetime(2026, 6, 1, tzinfo=UTC)


class Reader:
    """A release archive reader over members it was given."""

    def __init__(self, members: list[tuple[str, bytes]], packed: set[str] | None = None) -> None:
        self.held, self.flagged = members, packed or set()

    def members(self, data: bytes, filename: str) -> list[tuple[str, bytes]]:
        return list(self.held)

    def packed(self, member_path: str, member: bytes) -> bool:
        return member_path in self.flagged


class TestWhichEcosystemsHaveAHistory:
    def test_those_read_apart_and_those_with_a_registry_record_are_covered(self) -> None:
        covered = ReleaseHistory.covered()
        assert "vscode" in covered
        assert RecordSources.ids() <= covered

    def test_only_those_whose_archive_can_be_fetched_can_be_acquired(self) -> None:
        assert ReleaseHistory.ecosystems() == ReleaseHistory.covered() & ArchiveSources.fetchable()


class TestTheStore:
    def test_it_lives_in_a_folder_of_its_own_under_the_cache(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        from cordon_scanner.foundation.paths import StatePaths

        monkeypatch.setattr(StatePaths, "default_cache_dir", staticmethod(lambda: tmp_path))
        assert ReleaseHistory.store_dir() == tmp_path / "release-history"

    def test_an_entry_is_named_by_the_quoted_package_and_version(self, tmp_path: Path) -> None:
        entry = ReleaseHistory._entry(tmp_path, "npm", "@scope/pkg", "1.0.0")
        assert entry == tmp_path / "npm" / "%40scope%2Fpkg%401.0.0.json"

    def test_a_very_long_name_is_cut_to_two_hundred_characters(self, tmp_path: Path) -> None:
        entry = ReleaseHistory._entry(tmp_path, "npm", "p" * 500, "1.0.0")
        assert len(entry.stem) == 200


class TestAFilesKeyInItsRelease:
    @pytest.mark.parametrize(
        ("path", "version", "key"),
        [
            ("pkg.tgz!package/index.js", "1.2.3", "package/index.js"),
            ("pkg-1.2.3.tar.gz!pkg-1.2.3/setup.py", "1.2.3", "pkg-{version}/setup.py"),
            ("m.zip!example.com/m@v1.2.3/go.mod", "1.2.3", "example.com/m@v{version}/go.mod"),
            ("a.tgz!pkg-1.2.30/x.py", "1.2.3", "pkg-1.2.30/x.py"),
            ("a.tgz!pkg-11.2.3/x.py", "1.2.3", "pkg-11.2.3/x.py"),
            ("plain/path.py", "1.2.3", "plain/path.py"),
            ("a.tgz!pkg-1.2.3/x.py", "", "pkg-1.2.3/x.py"),
        ],
    )
    def test_the_archive_is_dropped_and_the_version_is_written_as_a_placeholder(
        self, path: str, version: str, key: str
    ) -> None:
        assert ReleaseHistory.key(path, version) == key


class TestWhatAnArchiveHolds:
    MEMBERS: ClassVar[Any] = [
        ("pkg.tgz!pkg-1.0/a.js", b"alpha"),
        ("pkg.tgz!pkg-1.0/b.js", b"beta"),
    ]

    def test_every_file_is_hashed_under_its_key(self) -> None:
        import hashlib

        found = ReleaseHistory.fingerprint(b"", "pkg.tgz", "1.0", Reader(self.MEMBERS))  # type: ignore[arg-type]
        assert found == {
            "pkg-{version}/a.js": hashlib.sha256(b"alpha").hexdigest(),
            "pkg-{version}/b.js": hashlib.sha256(b"beta").hexdigest(),
        }

    def test_the_files_with_an_obfuscators_shape_are_listed_sorted(self) -> None:
        reader = Reader(self.MEMBERS, packed={"pkg.tgz!pkg-1.0/b.js", "pkg.tgz!pkg-1.0/a.js"})
        found = ReleaseHistory.obfuscated(b"", "pkg.tgz", "1.0", reader)  # type: ignore[arg-type]
        assert found == ("pkg-{version}/a.js", "pkg-{version}/b.js")

    def test_with_none_obfuscated_the_list_is_empty(self) -> None:
        assert ReleaseHistory.obfuscated(b"", "pkg.tgz", "1.0", Reader(self.MEMBERS)) == ()  # type: ignore[arg-type]


class TestReadingATime:
    @pytest.mark.parametrize("value", [None, "", 5, ["2026-01-01"], "not a date", "2026-13-45"])
    def test_anything_that_is_not_a_date_is_none(self, value: Any) -> None:
        assert ReleaseHistory._when(value) is None

    def test_a_zulu_time_is_utc(self) -> None:
        assert ReleaseHistory._when("2026-03-04T05:06:07Z") == datetime(
            2026, 3, 4, 5, 6, 7, tzinfo=UTC
        )

    def test_an_offset_is_kept(self) -> None:
        parsed = ReleaseHistory._when("2026-03-04T05:06:07+02:00")
        assert parsed is not None and parsed.utcoffset() == timedelta(hours=2)

    def test_a_time_with_no_zone_is_given_one(self) -> None:
        parsed = ReleaseHistory._when("2026-03-04T05:06:07")
        assert parsed is not None and parsed.tzinfo is not None


class TestWhoAnswersAHistory:
    def test_open_vsx_is_the_editor_extension_registry(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            ReleaseHistory,
            "readers",
            classmethod(lambda cls: {"vscode": lambda n, v: {"1.0": NOW}}),
        )
        assert ReleaseHistory.timeline("openvsx", "pub.ext", "1.0") == {"1.0": NOW}
        assert ReleaseHistory.timeline("vscode", "pub.ext", "1.0") == {"1.0": NOW}

    def test_an_ecosystem_with_no_source_has_no_history(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(RecordSources, "of", staticmethod(lambda ecosystem: None))
        assert ReleaseHistory.timeline("nothing", "x", "1") == {}

    @pytest.mark.parametrize("failure", [RegistryError("down"), ValueError("bad")])
    def test_a_registry_that_fails_has_no_history(
        self, monkeypatch: pytest.MonkeyPatch, failure: BaseException
    ) -> None:
        monkeypatch.setattr(RecordSources, "of", staticmethod(lambda ecosystem: object()))

        def documents(source: Any, name: str, version: str) -> Any:
            raise failure

        monkeypatch.setattr(RecordFetch, "documents", staticmethod(documents))
        assert ReleaseHistory.timeline("npm", "x", "1") == {}

    def test_a_registry_with_no_documents_has_no_history(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(RecordSources, "of", staticmethod(lambda ecosystem: object()))
        monkeypatch.setattr(RecordFetch, "documents", staticmethod(lambda s, n, v: None))
        assert ReleaseHistory.timeline("npm", "x", "1") == {}

    def test_the_registrys_releases_are_its_history_and_the_first_of_a_version_wins(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        released = [
            SimpleNamespace(version="1.0", published=datetime(2026, 1, 1)),
            SimpleNamespace(version="1.0", published=datetime(2026, 2, 1)),
            SimpleNamespace(version="2.0", published=datetime(2026, 3, 1)),
        ]
        monkeypatch.setattr(RecordSources, "of", staticmethod(lambda ecosystem: object()))
        monkeypatch.setattr(RecordFetch, "documents", staticmethod(lambda s, n, v: {"d": 1}))
        monkeypatch.setattr(RecordBuilder, "releases_of", staticmethod(lambda s, n, v, d: released))
        assert ReleaseHistory.timeline("npm", "x", "2.0") == {
            "1.0": datetime(2026, 1, 1, tzinfo=UTC),
            "2.0": datetime(2026, 3, 1, tzinfo=UTC),
        }


class TestTheEstablishedRelease:
    @staticmethod
    def timeline(monkeypatch: pytest.MonkeyPatch, times: dict[str, datetime]) -> None:
        monkeypatch.setattr(ReleaseHistory, "timeline", classmethod(lambda cls, e, n, v: times))

    def test_it_is_the_newest_release_at_least_the_minimum_age_older(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        day = timedelta(days=1)
        self.timeline(
            monkeypatch,
            {"1.0": NOW - 400 * day, "1.1": NOW - 200 * day, "1.2": NOW - 20 * day, "2.0": NOW},
        )
        assert ReleaseHistory.established("npm", "x", "2.0") == ("1.1", NOW - 200 * day, NOW)

    def test_a_release_exactly_the_minimum_age_older_is_old_enough(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        exact = NOW - timedelta(days=MIN_AGE_DAYS)
        self.timeline(monkeypatch, {"1.0": exact, "2.0": NOW})
        assert ReleaseHistory.established("npm", "x", "2.0") == ("1.0", exact, NOW)

    def test_a_release_a_second_too_young_is_not(self, monkeypatch: pytest.MonkeyPatch) -> None:
        young = NOW - timedelta(days=MIN_AGE_DAYS) + timedelta(seconds=1)
        self.timeline(monkeypatch, {"1.0": young, "2.0": NOW})
        assert ReleaseHistory.established("npm", "x", "2.0") is None

    def test_a_version_the_registry_does_not_list_has_no_established_release(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.timeline(monkeypatch, {"1.0": NOW - timedelta(days=400)})
        assert ReleaseHistory.established("npm", "x", "9.9") is None

    @pytest.mark.parametrize(("asked", "listed"), [("1.5.0", "v1.5.0"), ("v1.5.0", "1.5.0")])
    def test_a_release_is_found_by_its_spelling_with_or_without_the_v(
        self, monkeypatch: pytest.MonkeyPatch, asked: str, listed: str
    ) -> None:
        self.timeline(monkeypatch, {"v0.1.0": NOW - timedelta(days=400), listed: NOW})
        assert ReleaseHistory.established("golang", "m", asked) is not None

    def test_the_first_release_a_package_made_is_when_it_was_first_published(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.timeline(monkeypatch, {"2.0": NOW, "1.0": NOW - timedelta(days=5)})
        assert ReleaseHistory.first_published("npm", "x") == (NOW - timedelta(days=5)).isoformat()

    def test_a_package_with_no_history_was_never_published_as_far_as_can_be_said(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.timeline(monkeypatch, {})
        assert ReleaseHistory.first_published("npm", "x") == ""


class TestTheEcosystemsReadApart:
    def test_editor_extensions_are_read_from_open_vsx(self) -> None:
        from cordon_scanner.intel.registries.openvsx import OpenVsx

        assert ReleaseHistory.readers() == {"vscode": OpenVsx.timeline}

    def test_open_vsx_is_asked_under_the_editor_extensions_name(self) -> None:
        assert ReleaseHistory.ALIASES == {"openvsx": "vscode"}


class TestWhatAnArchiveDeclares:
    def test_the_runtime_dependencies_are_read_as_the_scan_reads_them(self) -> None:
        manifest = b'{"name": "p", "version": "1.0.0", "dependencies": {"left-pad": "^1.0.0"}}'
        reader = Reader([("p.tgz!package/package.json", manifest)])
        found = ReleaseHistory.declared(b"", "p.tgz", "npm", reader)  # type: ignore[arg-type]
        assert found == frozenset({"left-pad"})

    def test_an_archive_with_no_manifest_declares_nothing(self) -> None:
        reader = Reader([("p.tgz!package/index.js", b"module.exports = 1;")])
        assert ReleaseHistory.declared(b"", "p.tgz", "npm", reader) == frozenset()  # type: ignore[arg-type]
