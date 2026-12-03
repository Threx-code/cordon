"""The shared interface of the registry record (`intel/registries/record_sources`): one source per ecosystem, one builder, one fetch."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, ClassVar

import pytest

from cordon_scanner.intel.registries import registry_client
from cordon_scanner.intel.registries.record_sources.base import (
    Document,
    PublisherKind,
    RecordBuilder,
    RecordFetch,
    RecordSource,
    Release,
)
from cordon_scanner.intel.registries.record_sources.table import RecordSources
from cordon_scanner.intel.registries.registry_record import ECOSYSTEMS, RegistryRecord
from cordon_scanner.intel.registries.registry_request import PackageNotFound

T0 = datetime(2026, 1, 1, 12, 0, 0)


class Toy(RecordSource):
    """A source made only to exercise the interface: two JSON documents and one text one."""

    ecosystem: ClassVar[str] = "toy"
    publisher_kind: ClassVar[PublisherKind] = "committer"

    def documents(self, name: str, version: str) -> tuple[Document, ...]:
        return (
            Document(f"https://registry.example.invalid/{name}.json"),
            Document(
                f"https://registry.example.invalid/{name}/notes.txt", kind="text", required=False
            ),
            Document(
                f"https://api.example.invalid/{name}/commits", needs_token=True, required=False
            ),
        )

    def record(self, name: str, version: str, documents: Any) -> RegistryRecord | None:
        return None


class TestTheBuilder:
    RELEASES: ClassVar[list[Release]] = [
        Release("1.0.0", T0, "alice"),
        Release("1.1.0", T0 + timedelta(hours=2), "alice"),
        Release("1.2.0", T0 + timedelta(hours=20), "mallory", withdrawn="yanked"),
        Release("2.0.0", T0 + timedelta(days=30), "alice"),
    ]

    def build(self, version: str, **facts: Any) -> RegistryRecord | None:
        return RecordBuilder.from_history(
            Toy(), "pkg", version, list(reversed(self.RELEASES)), **facts
        )

    def test_the_counts_are_of_what_came_before_the_release(self) -> None:
        record = self.build("1.2.0")
        assert record is not None
        assert (record.prior_versions, record.prior_24h, record.previous_version) == (2, 2, "1.1.0")
        assert record.prior_publishers == ("alice",) and record.publisher == "mallory"

    def test_the_release_is_found_whatever_the_order_of_the_history(self) -> None:
        assert self.build("1.0.0") is not None and self.build("1.0.0").prior_versions == 0  # type: ignore[union-attr]

    def test_the_registrys_word_for_a_withdrawal_and_the_kind_of_publisher_are_kept(self) -> None:
        record = self.build("1.2.0")
        assert record is not None and (record.withdrawn, record.publisher_kind) == (
            "yanked",
            "committer",
        )
        assert self.build("1.0.0").withdrawn == ""  # type: ignore[union-attr]

    def test_a_burst_is_counted_in_the_day_before_the_release(self) -> None:
        record = self.build("2.0.0")
        assert record is not None and record.prior_24h == 0 and record.prior_versions == 3

    def test_the_name_is_as_old_as_the_registry_says_when_it_says(self) -> None:
        record = self.build("1.2.0", created=T0 - timedelta(days=400))
        assert record is not None and record.created.startswith("2024-")

    def test_a_release_the_history_does_not_hold_has_no_record(self) -> None:
        assert self.build("9.9.9") is None

    def test_the_other_facts_ride_into_the_record(self) -> None:
        record = self.build("1.0.0", maintainers=3, has_repository=True)
        assert record is not None and record.maintainers == 3 and record.has_repository


class TestTheFetch:
    def patch(self, monkeypatch, *, json_for=None, text_for=None) -> list[str]:
        asked: list[str] = []

        def fetch_json(url: str) -> Any:
            asked.append(url)
            if json_for is None or url not in json_for:
                raise PackageNotFound("no such name")
            return json_for[url]

        def fetch_text(url: str) -> str:
            asked.append(url)
            if text_for is None or url not in text_for:
                raise PackageNotFound("no such file")
            return text_for[url]

        from cordon_scanner.intel.registries.registry_http import RegistryHttp

        monkeypatch.setattr(registry_client.RegistryClient, "_fetch", staticmethod(fetch_json))
        monkeypatch.setattr(RegistryHttp, "text", staticmethod(fetch_text))
        return asked

    def test_every_document_is_fetched_by_its_kind_and_keyed_by_its_url(self, monkeypatch) -> None:
        asked = self.patch(
            monkeypatch,
            json_for={"https://registry.example.invalid/pkg.json": {"a": 1}},
            text_for={"https://registry.example.invalid/pkg/notes.txt": "hello"},
        )
        got = RecordFetch.documents(Toy(), "pkg", "1.0.0")
        assert got == {
            "https://registry.example.invalid/pkg.json": {"a": 1},
            "https://registry.example.invalid/pkg/notes.txt": "hello",
            "https://api.example.invalid/pkg/commits": None,
        }
        assert "https://api.example.invalid/pkg/commits" not in asked  # no token: never asked

    def test_a_document_that_is_an_array_reaches_the_record_as_the_list(self, monkeypatch) -> None:
        # RubyGems answers its version list with a JSON array; the client wraps it, the record is given the list.
        def fetch(url: str, *, array: bool = False) -> Any:
            assert array
            return {"items": [{"number": "1.0.0", "created_at": "2020-01-01T00:00:00Z"}]}

        monkeypatch.setattr(registry_client.RegistryClient, "_fetch", staticmethod(fetch))
        url = "https://registry.example.invalid/versions.json"
        found: dict[str, Any] = {}
        assert RecordFetch._fetch_into((Document(url, array=True),), found, None)
        assert found == {url: [{"number": "1.0.0", "created_at": "2020-01-01T00:00:00Z"}]}

    def test_a_document_that_needs_a_token_is_asked_only_with_one(self, monkeypatch) -> None:
        asked = self.patch(
            monkeypatch,
            json_for={
                "https://registry.example.invalid/pkg.json": {},
                "https://api.example.invalid/pkg/commits": [1],
            },
        )
        got = RecordFetch.documents(Toy(), "pkg", "1.0.0", token="t")
        assert got is not None and got["https://api.example.invalid/pkg/commits"] == [1]
        assert "https://api.example.invalid/pkg/commits" in asked

    def test_a_missing_required_document_means_the_registry_does_not_hold_the_name(
        self, monkeypatch
    ) -> None:
        self.patch(monkeypatch)
        assert RecordFetch.documents(Toy(), "pkg", "1.0.0") is None

    def test_a_missing_optional_document_is_passed_as_none(self, monkeypatch) -> None:
        self.patch(monkeypatch, json_for={"https://registry.example.invalid/pkg.json": {}})
        got = RecordFetch.documents(Toy(), "pkg", "1.0.0")
        assert got is not None and got["https://registry.example.invalid/pkg/notes.txt"] is None

    def test_a_source_that_wants_too_many_documents_is_refused(self, monkeypatch) -> None:
        class Greedy(Toy):
            def documents(self, name: str, version: str) -> tuple[Document, ...]:
                return tuple(
                    Document(f"https://r.example.invalid/{n}")
                    for n in range(RecordFetch.MAX_DOCUMENTS + 1)
                )

        self.patch(monkeypatch)
        with pytest.raises(ValueError, match="at most"):
            RecordFetch.documents(Greedy(), "pkg", "1.0.0")


#: A valid name where an ecosystem's own rule asks for more than a word.
NAMES = {
    "composer": "vendor/example",
    "vscode": "publisher.example",
    "ansible": "community.example",
    "terraform": "hashicorp/example",
    "maven": "group:example",
    "gradle": "group:example",
}


class TestTheTable:
    def test_the_table_and_the_constant_name_the_same_ecosystems(self) -> None:
        assert RecordSources.ecosystems() == ECOSYSTEMS

    def test_every_source_asks_https_documents_and_says_what_its_publisher_is(self) -> None:
        for source in RecordSources.SOURCES:
            # A package that is a repository is named `owner/repo`; every other registry names one word.
            fallback = "owner/example" if getattr(source, "SEGMENTS", (1, 1))[0] > 1 else "example"
            documents = source.documents(
                NAMES.get(source.ecosystem, fallback),
                "v1.0.0" if source.ecosystem == "gomod" else "1.0.0",
            )
            assert documents and all(d.url.startswith("https://") for d in documents), (
                source.ecosystem
            )
            assert source.publisher_kind in ("account", "namespace", "committer", "none")

    def test_an_ecosystem_with_no_source_has_none(self) -> None:
        assert RecordSources.of("not-an-ecosystem") is None

    def test_the_two_sources_that_exist_read_what_they_always_did(self, monkeypatch) -> None:
        packument = {
            "name": "left-pad",
            "time": {
                "created": "2016-03-01T00:00:00Z",
                "1.0.0": "2016-03-01T00:00:00Z",
                "1.1.0": "2016-04-01T00:00:00Z",
            },
            "versions": {
                "1.0.0": {"_npmUser": {"name": "azer"}},
                "1.1.0": {"_npmUser": {"name": "azer"}},
            },
        }
        source = RecordSources.of("npm")
        assert source is not None
        record = source.record(
            "left-pad", "1.1.0", {"https://registry.npmjs.org/left-pad": packument}
        )
        assert record is not None and (record.prior_versions, record.publisher) == (1, "azer")
        assert record.publisher_kind == "account"
        pypi = RecordSources.of("pypi")
        assert pypi is not None and pypi.publisher_kind == "namespace"


class TestTheTokenGoesToOneHostOnly:
    def test_the_authorization_header_is_sent_to_the_hosts_api_and_to_no_other_host(
        self, monkeypatch
    ) -> None:
        from cordon_scanner.intel.registries.registry_http import RegistryHttp

        sent: list[tuple[str, dict[str, str]]] = []

        def get(url: str, *, accept: str = "application/json", headers=None) -> bytes:
            sent.append((url, dict(headers or {})))
            return b"{}"

        monkeypatch.setattr(RegistryHttp, "get", staticmethod(get))
        monkeypatch.setattr(registry_client.RegistryClient, "_fetch", staticmethod(lambda url: {}))
        documents = (
            Document("https://api.github.com/repos/o/r/commits", required=False),
            Document("https://registry.example.invalid/x.json", required=False),
        )
        found: dict[str, Any] = {}
        assert RecordFetch._fetch_into(documents, found, "secret-token")
        assert [url for url, headers in sent if "Authorization" in headers] == [documents[0].url]
        assert all(
            "secret-token" not in "".join(headers.values())
            for url, headers in sent
            if "github" not in url
        )

    def test_without_a_token_nothing_is_sent_to_the_api_with_one(self, monkeypatch) -> None:
        from cordon_scanner.intel.registries.registry_http import RegistryHttp

        seen: list[dict[str, str]] = []
        monkeypatch.setattr(
            RegistryHttp,
            "get",
            staticmethod(
                lambda url, *, accept="x", headers=None: seen.append(headers or {}) or b"{}"
            ),
        )
        monkeypatch.setattr(registry_client.RegistryClient, "_fetch", staticmethod(lambda url: {}))
        RecordFetch._fetch_into((Document("https://api.github.com/x", required=False),), {}, None)
        assert seen == []


class TestANewCommitterIsNotANewPublisher:
    def record(self, kind: str) -> RegistryRecord:
        return RegistryRecord(
            ecosystem="toy",
            name="pkg",
            version="2.0.0",
            published="2026-01-02T00:00:00",
            created="2025-01-01T00:00:00",
            prior_versions=3,
            publisher="merge-bot",
            prior_publishers=("alice",),
            publisher_kind=kind,
        )

    def test_a_publisher_the_registry_names_who_is_new_is_a_signal(self) -> None:
        assert self.record("account").facts()["reg_new_publisher"] == 1.0

    def test_a_committer_who_is_new_is_not(self) -> None:
        assert self.record("committer").facts()["reg_new_publisher"] == 0.0

    def test_a_record_stored_before_the_kind_existed_keeps_the_signal(self) -> None:
        assert self.record("").facts()["reg_new_publisher"] == 1.0


class TestARateLimitedHost:
    def limited(self, monkeypatch, *, ok: set[str]) -> None:
        from cordon_scanner.intel.registries.registry_request import RegistryError

        def fetch(url: str) -> Any:
            if url in ok:
                return {"fine": True}
            raise RegistryError("HTTP 403 from api.github.com")

        from cordon_scanner.intel.registries.registry_http import RegistryHttp

        def text(url: str) -> str:
            raise RegistryError("HTTP 403 from registry.example.invalid")

        monkeypatch.setattr(registry_client.RegistryClient, "_fetch", staticmethod(fetch))
        monkeypatch.setattr(RegistryHttp, "text", staticmethod(text))

    def test_a_page_past_the_first_that_is_refused_is_missing_and_the_record_goes_on(
        self, monkeypatch
    ) -> None:
        self.limited(monkeypatch, ok={"https://registry.example.invalid/pkg.json"})
        got = RecordFetch.documents(Toy(), "pkg", "1.0.0")
        assert got is not None
        assert got["https://registry.example.invalid/pkg.json"] == {"fine": True}
        assert got["https://registry.example.invalid/pkg/notes.txt"] is None

    def test_a_required_document_refused_for_rate_is_named_and_makes_no_record(
        self, monkeypatch
    ) -> None:
        from cordon_scanner.intel.registries.record_sources.base import RateLimited
        from cordon_scanner.intel.registries.registry_request import RegistryError

        self.limited(monkeypatch, ok=set())
        with pytest.raises(RateLimited, match="set CORDON_GITHUB_TOKEN") as raised:
            RecordFetch.documents(Toy(), "pkg", "1.0.0", token="secret-token")
        assert isinstance(raised.value, RegistryError) and "secret-token" not in str(raised.value)

    def test_any_other_failure_is_not_taken_for_a_rate_limit(self, monkeypatch) -> None:
        from cordon_scanner.intel.registries.registry_request import RegistryError

        monkeypatch.setattr(
            registry_client.RegistryClient,
            "_fetch",
            staticmethod(lambda url: (_ for _ in ()).throw(RegistryError("HTTP 500 from example"))),
        )
        with pytest.raises(RegistryError, match="HTTP 500"):
            RecordFetch.documents(Toy(), "pkg", "1.0.0")


class TestADocumentServedFromAMirror:
    """Trunk answers a podspec with one redirect to the Specs repository (a 303 to raw.githubusercontent.com, 2026-11-28)."""

    URL = "https://trunk.cocoapods.org/api/v1/pods/Alamofire/specs/5.10.2"
    MIRROR = "https://raw.githubusercontent.com/CocoaPods/Specs/677d7ae749d528758bf231019691114212d6ba1b/Specs/d/a/2/Alamofire/5.10.2/Alamofire.podspec.json"

    def serve(self, monkeypatch, where: str) -> list[str]:
        from cordon_scanner.intel.registries.registry_hosts import Redirected
        from cordon_scanner.intel.registries.registry_http import RegistryHttp

        asked: list[str] = []

        def get(url: str, **_: Any) -> bytes:
            asked.append(url)
            if url == self.URL:
                raise Redirected("HTTP 303 from trunk.cocoapods.org", where)
            return b'{"name": "Alamofire", "version": "5.10.2"}'

        monkeypatch.setattr(RegistryHttp, "get", staticmethod(get))
        return asked

    def document(self) -> Document:
        from cordon_scanner.intel.registries.package_registries import PackageRegistries

        return Document(self.URL, mirrors=PackageRegistries.COCOAPODS_SPECS_MIRRORS)

    def test_the_one_redirect_to_the_named_mirror_is_followed(self, monkeypatch) -> None:
        asked = self.serve(monkeypatch, self.MIRROR)
        found: dict[str, Any] = {}
        assert RecordFetch._fetch_into((self.document(),), found, None)
        assert found[self.URL] == {"name": "Alamofire", "version": "5.10.2"}
        assert asked == [self.URL, self.MIRROR]

    def test_a_redirect_anywhere_else_is_refused(self, monkeypatch) -> None:
        from cordon_scanner.intel.registries.registry_hosts import Redirected

        asked = self.serve(monkeypatch, "https://evil.example.invalid/Specs/x.json")
        with pytest.raises(Redirected):
            RecordFetch._fetch_into((self.document(),), {}, None)
        assert asked == [self.URL]


class TestEntriesARecordPassesOver:
    """An entry without a date or a version string is passed over; the rest of the list is still read."""

    GOOD_TIME = "2024-01-02T03:04:05Z"

    def test_pub(self) -> None:
        from cordon_scanner.intel.registries.record_sources.pub import PubSource

        listed = [{"version": "1.0.0"}, {"version": "1.0.1", "published": self.GOOD_TIME}]
        record = PubSource().record("p", "1.0.1", {"a": {"versions": listed}})
        assert record is not None and record.published and record.prior_versions == 0

    def test_nuget(self) -> None:
        from cordon_scanner.intel.registries.record_sources.nuget import NugetSource

        items = [
            {
                "items": [
                    {"catalogEntry": {"published": self.GOOD_TIME}},
                    {"catalogEntry": {"version": "1.0.0", "published": self.GOOD_TIME}},
                ]
            }
        ]
        record = NugetSource().record("p", "1.0.0", {"a": {"items": items}})
        assert record is not None and record.published and record.prior_versions == 0

    def test_cargo(self) -> None:
        from cordon_scanner.intel.registries.record_sources.cargo import CargoSource

        listed = [{"num": "1.0.0"}, {"num": "1.0.1", "created_at": self.GOOD_TIME}]
        record = CargoSource().record("p", "1.0.1", {"a": {"crate": {}, "versions": listed}})
        assert record is not None and record.published and record.prior_versions == 0

    def test_composer(self) -> None:
        from cordon_scanner.intel.registries.record_sources.composer import ComposerSource

        listed = [
            "not an entry",
            {"version": "1.0.0"},
            {"version": "1.0.1", "time": self.GOOD_TIME},
        ]
        record = ComposerSource().record("v/p", "1.0.1", {"a": {"packages": {"v/p": listed}}})
        assert record is not None and record.published and record.prior_versions == 0

    @pytest.mark.parametrize("value", [5, "not a date"])
    def test_cocoapods_reads_no_time_from_what_is_not_trunks(self, value: Any) -> None:
        from cordon_scanner.intel.registries.record_sources.cocoapods import CocoapodsSource

        assert CocoapodsSource.when(value) is None

    def test_a_helm_package_without_versions_and_a_terraform_name_that_is_no_address_are_none(
        self,
    ) -> None:
        from cordon_scanner.intel.registries.record_sources.catalogs.helm import HelmSource
        from cordon_scanner.intel.registries.record_sources.catalogs.terraform import (
            TerraformSource,
        )

        assert HelmSource().record("r/c", "1.0.0", {"a": {"name": "c"}}) is None
        assert TerraformSource().record("not-an-address", "1.0.0", {"a": {}}) is None


class TestReaderRefusals:
    @pytest.mark.parametrize(("name", "version"), [("scope._bad", None), ("scope.name", "1 0")])
    def test_swift(self, name: str, version: str | None) -> None:
        from cordon_scanner.intel.registries.readers.swift import SwiftRegistries
        from cordon_scanner.intel.registries.registry_request import RegistryError

        with pytest.raises(RegistryError):
            SwiftRegistries.swift(name, version)

    def test_open_vsx(self) -> None:
        from cordon_scanner.intel.registries.readers.open_vsx import ExtensionRegistries
        from cordon_scanner.intel.registries.registry_request import RegistryError

        with pytest.raises(RegistryError, match="not an extension version"):
            ExtensionRegistries.vscode("pub.ext", "1 0")

    def test_a_key_with_its_value_on_its_own_line_is_one_item(self) -> None:
        from cordon_scanner.intel.registries.archive_sources.readers import Lines

        assert Lines.items(["name: x", "urls: 'https://a.test'"], "urls") == ["https://a.test"]

    def test_a_removed_list_without_its_refresh_header_has_no_date(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path
    ) -> None:
        from cordon_scanner.intel.registries import removed

        (tmp_path / "npm.removed.txt").write_text("# a list\nleft-pad\n", encoding="utf-8")
        monkeypatch.setattr(removed, "DATA_DIR", tmp_path)
        removed.RemovedNames.checked.cache_clear()
        try:
            assert removed.RemovedNames.checked("npm") == ""
        finally:
            removed.RemovedNames.checked.cache_clear()


class TestTheFetchLimits:
    def test_a_record_that_keeps_following_documents_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from types import SimpleNamespace

        from cordon_scanner.intel.registries.record_sources.base import Document, RecordFetch

        count = iter(range(10))
        source = SimpleNamespace(
            documents=lambda name, version: (),
            followed=lambda name, version, found: (Document(f"https://r.test/{next(count)}"),),
        )
        monkeypatch.setattr(
            RecordFetch, "_fetch_into", classmethod(lambda cls, wanted, found, token: True)
        )
        monkeypatch.setattr(RecordFetch, "MAX_FOLLOWED", 0)
        with pytest.raises(ValueError, match="follows at most 0"):
            RecordFetch.documents(source, "p", "1.0.0")  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        ("body", "why"), [(b"{", "unreadable response"), (b"[]", "unexpected response shape")]
    )
    def test_a_document_that_is_not_a_json_object_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, body: bytes, why: str
    ) -> None:
        from cordon_scanner.intel.registries.record_sources.base import Document, RecordFetch
        from cordon_scanner.intel.registries.registry_http import RegistryHttp
        from cordon_scanner.intel.registries.registry_request import RegistryError

        monkeypatch.setattr(RegistryHttp, "get", staticmethod(lambda url, *a, **k: body))
        with pytest.raises(RegistryError, match=why):
            RecordFetch._mirrored(Document("https://r.test/a"))


class TestTheOpenVsxCatalog:
    def test_a_name_that_is_no_extension_has_no_record(self) -> None:
        from cordon_scanner.intel.registries.record_sources.catalogs.openvsx import OpenVsxSource

        assert OpenVsxSource().record("not an extension", "1.0.0", {}) is None

    def test_other_extensions_are_passed_over_and_a_deprecated_one_marks_every_release(
        self,
    ) -> None:
        from cordon_scanner.intel.registries.record_sources.catalogs.openvsx import OpenVsxSource

        page = {
            "extensions": [
                {
                    "namespace": "other",
                    "name": "ext",
                    "version": "9.0.0",
                    "timestamp": "2024-01-01T00:00:00Z",
                },
                {"namespace": "pub", "name": "ext", "version": "0.9.0"},
                {
                    "namespace": "pub",
                    "name": "ext",
                    "version": "1.0.0",
                    "timestamp": "2024-01-02T00:00:00Z",
                    "deprecated": True,
                },
            ]
        }
        record = OpenVsxSource().record("pub.ext", "1.0.0", {"a": page})
        assert record is not None and record.published and record.prior_versions == 0

    def test_a_followed_document_that_is_missing_leaves_no_record(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from types import SimpleNamespace

        from cordon_scanner.intel.registries.record_sources.base import Document, RecordFetch

        answers = iter([True, False])
        source = SimpleNamespace(
            documents=lambda name, version: (),
            followed=lambda name, version, found: (Document("https://r.test/next"),),
        )
        monkeypatch.setattr(
            RecordFetch, "_fetch_into", classmethod(lambda cls, wanted, found, token: next(answers))
        )
        assert RecordFetch.documents(source, "p", "1.0.0") is None  # type: ignore[arg-type]
