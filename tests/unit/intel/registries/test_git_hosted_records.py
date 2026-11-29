"""The registry record of the git-hosted registries and of packages that are repositories, read from the real answers
of each host (captured once, trimmed to the fields read: `git_hosted_records.json`)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from cordon_scanner.intel.registries.record_sources import git_hosted
from cordon_scanner.intel.registries.record_sources.git_hosted import GitHub, History
from cordon_scanner.intel.registries.record_sources.table import RecordSources
from cordon_scanner.intel.registries.registry_record import ECOSYSTEMS
from support import ROOT

DOCUMENTS: dict[str, Any] = json.loads(
    (ROOT / "tests/unit/intel/registries/git_hosted_records.json").read_text(encoding="utf-8")
)
NIX_REV = "b134951a4c9f3c995fd7be05f3243f8ecd65d798"

#: ecosystem: (name, version, published, previous version, publisher), each checked against the host's own answer.
EXPECTED: dict[str, tuple[str, str, str, str, str]] = {
    "bazel": ("rules_cc", "0.2.27", "2026-10-22T22:51:18+00:00", "0.2.26", "armandomontanez"),
    "julia": ("JSON", "0.21.4", "2023-04-12T15:09:16+00:00", "0.21.3", "JuliaRegistrator"),
    "vcpkg": ("zlib", "1.3.1", "2024-01-30T20:58:10+00:00", "1.3", ""),
    "opam": ("yojson", "2.2.2", "2024-06-27T14:51:25+00:00", "2.2.1", "Leonidas-from-XIV"),
    "conan": ("zlib", "1.3.1", "2024-01-23T08:39:53+00:00", "1.3", ""),
    "homebrew": ("jq", "1.8.2", "2026-06-20T14:53:25+00:00", "1.8.1", "BrewTestBot"),
    "actions": ("actions/checkout", "v4.2.2", "2024-10-23T14:46:00+00:00", "v4.2.1", "jww3"),
    "swift": ("alamofire/alamofire", "5.8.1", "2023-10-26T19:49:10+00:00", "5.8.0", "jshier"),
    "nix": (
        "nixos/nixpkgs",
        NIX_REV,
        "2024-12-30T13:00:28+00:00",
        "1d8eab1b0dadd466a5d9a6568a43b78ff74d3a38",
        "vcunat",
    ),
}


class Kit:
    @staticmethod
    def record(ecosystem: str, name: str, version: str, drop: str = "") -> Any:
        source = RecordSources.of(ecosystem)
        assert source is not None
        wanted = {
            d.url: (None if drop and drop in d.url else DOCUMENTS.get(d.url))
            for d in source.documents(name, version)
        }
        return source.record(name, version, wanted)


class TestEveryGitHostedEcosystem:
    def test_each_is_in_the_table_and_the_record_ecosystems(self) -> None:
        ids = {s.ecosystem for s in git_hosted.SOURCES}
        assert ids == set(EXPECTED)
        assert ids <= RecordSources.ecosystems() and ids <= ECOSYSTEMS

    @pytest.mark.parametrize("ecosystem", sorted(EXPECTED))
    def test_every_document_it_reads_is_a_captured_real_answer(self, ecosystem: str) -> None:
        name, version, *_ = EXPECTED[ecosystem]
        source = RecordSources.of(ecosystem)
        assert source is not None
        assert all(d.url in DOCUMENTS for d in source.documents(name, version))

    @pytest.mark.parametrize("ecosystem", sorted(EXPECTED))
    def test_the_record_is_what_the_host_says(self, ecosystem: str) -> None:
        name, version, published, previous, publisher = EXPECTED[ecosystem]
        record = Kit.record(ecosystem, name, version)
        assert record is not None
        assert (record.ecosystem, record.name, record.version) == (ecosystem, name, version)
        assert (record.published, record.previous_version, record.publisher) == (
            published,
            previous,
            publisher,
        )
        assert record.prior_versions >= 1 and record.publisher_kind

    @pytest.mark.parametrize("ecosystem", sorted(EXPECTED))
    def test_a_version_the_host_does_not_hold_has_no_record(self, ecosystem: str) -> None:
        name, *_ = EXPECTED[ecosystem]
        assert Kit.record(ecosystem, name, "999.999.999-not-a-release") is None

    @pytest.mark.parametrize("ecosystem", sorted(set(EXPECTED) - {"nix", "actions", "swift"}))
    def test_without_its_release_list_there_is_no_record(self, ecosystem: str) -> None:
        name, version, *_ = EXPECTED[ecosystem]
        source = RecordSources.of(ecosystem)
        assert source is not None
        listing = source.documents(name, version)[0].url
        assert Kit.record(ecosystem, name, version, drop=listing) is None


class TestDating:
    T = datetime(2026, 1, 1, tzinfo=UTC)

    @staticmethod
    def commit(message: str, day: int, who: str = "a") -> dict[str, Any]:
        stamp = f"2026-01-{day:02d}T00:00:00Z"
        return {
            "sha": "0" * 40,
            "commit": {"message": message, "author": {"date": stamp}},
            "author": {"login": who},
        }

    def test_the_earliest_commit_naming_a_release_dates_it(self) -> None:
        commits = [self.commit("demo 1.2 bottle", 9), self.commit("demo 1.2", 5, "b")]
        assert History.dated(["1.2"], commits)["1.2"] == (datetime(2026, 1, 5, tzinfo=UTC), "b")

    def test_a_longer_version_or_another_package_does_not_date_it(self) -> None:
        commits = [self.commit("demo 1.2.3", 3), self.commit("other 1.2", 4)]
        assert History.dated(["1.2"], commits, ("demo",)) == {}

    def test_an_undated_release_keeps_its_place_between_the_dated_ones(self) -> None:
        dated = {"1.0": (self.T, "a"), "2.0": (self.T.replace(day=9), "b")}
        releases = History.releases(["1.0", "1.0#1", "2.0"], dated)
        assert [r.version for r in sorted(releases, key=lambda r: r.published)] == [
            "1.0",
            "1.0#1",
            "2.0",
        ]
        assert releases[1].published < releases[2].published

    def test_a_hostile_answer_gives_no_record_and_no_error(self) -> None:
        assert GitHub.commits({"x": "not a list", "y": [1, None, {"commit": 3}]}, "") == [
            {"commit": 3}
        ]
        assert GitHub.commit_fact({"commit": 3}) == ("", None, "")


class TestAHostileName:
    """A name or a version is the scanned package's own text: one that could reach another repository or another route
    of the host asks for nothing and gives no record."""

    HOSTILE = (
        "../../orgs/x",
        "a/b/../../c/d",
        "%2e%2e/x",
        "/leading",
        "a?b",
        "a#b",
        "a//b",
        "a\nb",
        "",
    )

    @pytest.mark.parametrize("ecosystem", sorted(EXPECTED))
    @pytest.mark.parametrize("name", HOSTILE)
    def test_a_hostile_name_asks_for_nothing(self, ecosystem: str, name: str) -> None:
        source = RecordSources.of(ecosystem)
        assert source is not None
        assert source.documents(name, "1.0.0") == ()
        assert source.record(name, "1.0.0", DOCUMENTS) is None

    @pytest.mark.parametrize("ecosystem", ["actions", "swift", "nix", "conan"])
    @pytest.mark.parametrize("version", ["../../x", "1.0?x", "1.0#x", "/1.0", "%2e%2e", "a/b"])
    def test_a_hostile_version_that_goes_into_a_url_asks_for_nothing(
        self, ecosystem: str, version: str
    ) -> None:
        name, *_ = EXPECTED[ecosystem]
        source = RecordSources.of(ecosystem)
        assert source is not None
        assert source.documents(name, version) == ()

    @pytest.mark.parametrize("ecosystem", sorted(EXPECTED))
    def test_every_document_stays_on_its_host(self, ecosystem: str) -> None:
        name, version, *_ = EXPECTED[ecosystem]
        source = RecordSources.of(ecosystem)
        assert source is not None
        hosts = {
            "raw.githubusercontent.com",
            "api.github.com",
            "formulae.brew.sh",
            "center2.conan.io",
        }
        for document in source.documents(name, version):
            assert document.url.split("/")[2] in hosts and ".." not in document.url


class TestANameItsRegistryAllows:
    """Each registry's own characters are allowed (`openssl@3`, `conf-g++`), and nothing else."""

    @pytest.mark.parametrize(
        ("ecosystem", "name"),
        [
            ("homebrew", "openssl@3"),
            ("homebrew", "gcc@12"),
            ("homebrew", "libsigc++"),
            ("opam", "conf-g++"),
            ("conan", "libsigcpp+"),
            ("bazel", "rules_cc"),
            ("vcpkg", "zlib-ng"),
            ("julia", "JSON3"),
        ],
    )
    def test_a_name_with_its_registrys_own_characters_asks(self, ecosystem: str, name: str) -> None:
        source = RecordSources.of(ecosystem)
        assert source is not None
        assert source.documents(name, "1.0.0") != ()

    @pytest.mark.parametrize("ecosystem", sorted(EXPECTED))
    @pytest.mark.parametrize("name", ["a%2fb", "a b", "a?b", "a#b", "a\tb", "a/../b"])
    def test_a_name_with_other_characters_asks_nothing(self, ecosystem: str, name: str) -> None:
        source = RecordSources.of(ecosystem)
        assert source is not None
        assert source.documents(name, "1.0.0") == ()


class TestEditorExtensionsRecord:
    """Open VSX's query of every version of one extension, read from its real answer."""

    def test_the_record_is_what_open_vsx_says(self) -> None:
        source = RecordSources.of("vscode")
        assert source is not None
        name, version = "dracula-theme.theme-dracula", "2.25.1"
        documents = {d.url: DOCUMENTS.get(d.url) for d in source.documents(name, version)}
        assert all(documents.values())
        record = source.record(name, version, documents)
        assert record is not None
        assert record.published == "2024-09-06T03:29:53+00:00"  # the record keeps whole seconds
        assert (record.previous_version, record.publisher, record.publisher_kind) == (
            "2.25.0",
            "open-vsx",
            "account",
        )
        assert record.prior_versions == 12

    def test_paging_follows_until_read_and_stops_on_an_empty_page(self) -> None:
        source = RecordSources.of("vscode")
        assert source is not None
        name = "acme.tool"
        first = {"totalSize": 150, "extensions": [{"namespace": "acme", "name": "tool"}] * 100}
        (following,) = source.followed(name, "", {"p0": first})
        assert "offset=100" in following.url
        empty = {"totalSize": 150, "extensions": []}
        assert source.followed(name, "", {"p0": first, "p1": empty}) == ()

    def test_a_name_that_is_not_an_extension_id_asks_nothing(self) -> None:
        source = RecordSources.of("vscode")
        assert source is not None
        for name in ("no-dot", "a.b.c", "a.b@1.0", "../x.y", "a b.c", ""):
            assert source.documents(name, "1.0.0") == ()

    def test_every_ecosystem_has_a_record_source(self) -> None:
        from cordon_scanner.ecosystems.registry import EcosystemRegistry

        assert set(EcosystemRegistry.BY_ID) == RecordSources.ecosystems() == ECOSYSTEMS


class TestListingsWithNothingToRead:
    @pytest.mark.parametrize("text", [None, "", "not a date"])
    def test_a_stamp_that_is_no_date_is_none(self, text) -> None:
        from cordon_scanner.intel.registries.record_sources.git_hosted import GitHub

        assert GitHub.when(text) is None

    def test_no_dated_release_orders_nothing(self) -> None:
        from cordon_scanner.intel.registries.record_sources.git_hosted import History

        assert History.releases(["1.0.0"], {}) == []

    def test_listings_of_the_wrong_shape_list_no_versions(self) -> None:
        from cordon_scanner.intel.registries.record_sources.git_hosted import (
            BazelSource,
            HomebrewSource,
            RepositorySource,
            VcpkgSource,
        )

        assert BazelSource().versions("m", []) == ([], {}, {})
        assert HomebrewSource().versions("f", {}) == ([], {}, {})
        assert VcpkgSource().versions("p", {"versions": ["not an entry"]})[0] == []
        assert RepositorySource.facts(None) == ({}, None, "")

    def test_a_yanked_julia_version_is_withdrawn(self) -> None:
        from cordon_scanner.intel.registries.record_sources.git_hosted import JuliaSource

        versions, withdrawn, _ = JuliaSource().versions(
            "Example", '["1.0.0"]\ngit-tree-sha1 = "a"\nyanked = true\n'
        )
        assert versions == ["1.0.0"] and withdrawn == {"1.0.0": "yanked"}

    def test_a_name_that_is_not_safe_has_no_current_listing(self) -> None:
        from cordon_scanner.intel.registries.record_sources.git_hosted import BazelSource

        assert BazelSource().current("../escape") is None

    def test_a_listing_served_only_by_the_api_or_not_at_all_gives_no_current_versions(
        self, monkeypatch
    ) -> None:
        from cordon_scanner.intel.registries.record_sources import git_hosted
        from cordon_scanner.intel.registries.record_sources.base import Document, RecordFetch

        source = git_hosted.BazelSource()
        monkeypatch.setattr(
            source, "listing", lambda name: Document(f"https://{git_hosted.GIT_HOST_API}/x")
        )
        assert source.current("rules_cc") is None
        monkeypatch.setattr(source, "listing", lambda name: Document("https://raw.example.test/x"))
        monkeypatch.setattr(
            RecordFetch, "_fetch_into", classmethod(lambda cls, wanted, found, token: False)
        )
        assert source.current("rules_cc") == []


class TestRepositoryReleases:
    NAME = "alamofire/alamofire"

    def record(self, version: str, page: list[Any], commit: Any = None) -> Any:
        source = RecordSources.of("swift")
        assert source is not None
        answers: dict[str, Any] = {}
        for document in source.documents(self.NAME, version):
            if "/releases?" in document.url and "page=1" in document.url:
                answers[document.url] = page
            elif "/commits/" in document.url:
                answers[document.url] = commit
            else:
                answers[document.url] = None
        return source.record(self.NAME, version, answers)

    def test_a_draft_and_an_undated_release_are_passed_over(self) -> None:
        page = [
            {"tag_name": "9.9.9", "published_at": "2024-01-01T00:00:00Z", "draft": True},
            {"tag_name": "8.8.8", "published_at": None},
            {"tag_name": "5.8.1", "published_at": "2023-10-26T19:49:10Z", "author": {"login": "a"}},
        ]
        record = self.record("5.8.1", page)
        assert record is not None and record.published == "2023-10-26T19:49:10+00:00"

    def test_a_tag_with_no_release_is_dated_by_its_commit(self) -> None:
        commit = {"commit": {"message": "m", "committer": {"date": "2023-05-05T05:05:05Z"}}}
        record = self.record("5.8.1", [], commit)
        assert record is not None and record.published == "2023-05-05T05:05:05+00:00"


class TestTheCurrentListing:
    def test_the_versions_still_listed_leave_out_the_withdrawn_ones(self, monkeypatch) -> None:
        from cordon_scanner.intel.registries.record_sources.base import Document, RecordFetch

        source = git_hosted.JuliaSource()
        document = Document("https://raw.example.test/Versions.toml")
        monkeypatch.setattr(source, "listing", lambda name: document)
        listing = '["1.0.0"]\nyanked = true\n["1.1.0"]\ngit-tree-sha1 = "a"\n'

        def fetched(cls, wanted, found, token) -> bool:
            found[document.url] = listing
            return True

        monkeypatch.setattr(RecordFetch, "_fetch_into", classmethod(fetched))
        assert source.current("Example") == ["1.1.0"]


class TestEntriesAndCommitsWithNothingToUse:
    def test_a_vcpkg_entry_naming_no_version_is_left_out(self) -> None:
        entries = {"versions": [{"git-tree": "abc"}, {"version": "1.2.0", "port-version": 0}]}
        assert git_hosted.VcpkgSource().versions("zlib", entries)[0] == ["1.2.0"]

    def test_a_conan_revision_history_with_no_dates_dates_nothing(self) -> None:
        answer = {"revisions": [{"time": "never"}, "not an entry"]}
        assert git_hosted.ConanSource.first_revision(answer) is None

    def test_a_nix_commit_with_no_hash_or_date_is_not_a_release(self) -> None:
        source = RecordSources.of("nix")
        assert source is not None
        url = f"{GitHub.API}/repos/nixos/nixpkgs/commits"
        documents = {url: [{"sha": "", "commit": {"committer": {"date": "2024-01-01T00:00:00Z"}}}]}
        assert source.record("nixos/nixpkgs", "b" * 40, documents) is None

    def test_a_conan_release_with_no_revision_history_is_dated_by_the_registry_commits(
        self,
    ) -> None:
        record = Kit.record("conan", "zlib", "1.3.1", drop="revisions")
        assert record is not None and record.published
