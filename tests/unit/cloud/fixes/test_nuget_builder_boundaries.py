"""The NuGet builder against feed documents built here: which registration resource is chosen, which catalogue entries are
offered, how a dependency range's lower bound is read, and the limits on what is read from a feed.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
from typing import Any

import pytest
from test_runner_builds import BASE, HOST, FakeRegistry

from cordon_scanner.cloud.fix_builders import BuildRefused
from cordon_scanner.cloud.fix_builders import nuget as nuget_module
from cordon_scanner.cloud.fix_builders.nuget import NugetBuilder
from cordon_scanner.intel.base import PrivateRegistry

REG = f"{BASE}/reg"


class Feed:
    @staticmethod
    def index(*types: Any) -> dict[str, Any]:
        return {
            "resources": [
                {"@id": f"{REG}{i}/", "@type": t} if isinstance(t, str) else t
                for i, t in enumerate(types)
            ]
        }

    @staticmethod
    def leaf(version: str, **entry: Any) -> dict[str, Any]:
        return {
            "packageContent": f"{BASE}/pkg/{version}.nupkg",
            "catalogEntry": {"version": version, **entry},
        }

    @staticmethod
    def builder() -> NugetBuilder:
        return NugetBuilder(PrivateRegistry(BASE, "ACME_TOKEN"))

    @staticmethod
    def serve(
        monkeypatch: pytest.MonkeyPatch,
        pages: Any,
        index: Any = None,
        extra: dict[str, Any] | None = None,
    ) -> FakeRegistry:
        answers = {
            "/index.json": index or Feed.index("RegistrationsBaseUrl/3.6.0"),
            "/reg0/widget/index.json": pages,
            **(extra or {}),
        }
        return FakeRegistry(monkeypatch, answers)


class TestTheRegistrationResource:
    @pytest.mark.parametrize(
        "types",
        [
            ["RegistrationsBaseUrl", "RegistrationsBaseUrl/3.6.0"],
            ["RegistrationsBaseUrl", "RegistrationsBaseUrl/Versioned/SemVer2"],
            ["RegistrationsBaseUrl/3.4.0", "RegistrationsBaseUrl/3.6.0"],
            ["RegistrationsBaseUrl/3.4.0", "RegistrationsBaseUrl/SemVer2"],
        ],
    )
    def test_a_semver2_registration_is_preferred_to_a_plain_one_wherever_it_is_listed(
        self, monkeypatch: pytest.MonkeyPatch, types: list[str]
    ) -> None:
        index = Feed.index("Other/3.6.0", *types)
        FakeRegistry(monkeypatch, {"/index.json": index})
        assert Feed.builder().registration() == f"{REG}{len(types)}"

    def test_a_resource_that_is_not_a_registration_one_or_not_an_object_is_ignored(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        index = {
            "resources": [
                "RegistrationsBaseUrl",
                None,
                {"@id": f"{REG}x/", "@type": "SearchQueryService/3.6.0"},
            ]
        }
        FakeRegistry(monkeypatch, {"/index.json": index})
        with pytest.raises(BuildRefused, match="publishes no registration resource"):
            Feed.builder().registration()

    def test_the_index_address_may_be_given_whole(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry = FakeRegistry(
            monkeypatch, {"/v3/index.json": Feed.index("RegistrationsBaseUrl")}
        )
        builder = NugetBuilder(PrivateRegistry(f"{BASE}/v3/index.json", "ACME_TOKEN"))
        assert builder.registration() == f"{REG}0"
        assert registry.asked == [(f"{BASE}/v3/index.json", "application/json")]

    @pytest.mark.parametrize(
        "address",
        ["https://elsewhere.example/reg/", f"http://{HOST}/reg/", "", None],
    )
    def test_a_registration_address_off_the_feed_or_not_https_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, address: Any
    ) -> None:
        FakeRegistry(
            monkeypatch,
            {
                "/index.json": {
                    "resources": [{"@id": address, "@type": "RegistrationsBaseUrl"}]
                }
            },
        )
        with pytest.raises(BuildRefused, match="points outside"):
            Feed.builder().registration()


class TestWhatTheFeedAnswersWith:
    def test_a_gzipped_document_is_read(self, monkeypatch: pytest.MonkeyPatch) -> None:
        FakeRegistry(
            monkeypatch,
            {
                "/index.json": gzip.compress(
                    json.dumps(Feed.index("RegistrationsBaseUrl")).encode()
                )
            },
        )
        assert Feed.builder().registration() == f"{REG}0"

    def test_a_document_of_32_mebibytes_unzipped_is_read_and_one_byte_more_is_not(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        body = json.dumps(Feed.index("RegistrationsBaseUrl")).encode()

        def padded(total: int) -> bytes:
            return body[:-1] + b" " * (total - len(body)) + body[-1:]

        exact, over = padded(32 << 20), padded((32 << 20) + 1)
        FakeRegistry(monkeypatch, {"/index.json": gzip.compress(exact)})
        assert Feed.builder().registration() == f"{REG}0"
        FakeRegistry(monkeypatch, {"/index.json": gzip.compress(over)})
        with pytest.raises(BuildRefused, match="not JSON"):
            Feed.builder().registration()

    def test_an_answer_that_only_starts_like_gzip_is_not_unzipped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        FakeRegistry(monkeypatch, {"/index.json": b"\x1f{}"})
        with pytest.raises(BuildRefused, match="not JSON"):
            Feed.builder().registration()

    @pytest.mark.parametrize(
        ("body", "message"), [(b"nope", "not JSON"), (b"[1]", "not a JSON object")]
    )
    def test_an_answer_that_is_not_a_json_object_is_refused_naming_the_feed(
        self, monkeypatch: pytest.MonkeyPatch, body: bytes, message: str
    ) -> None:
        FakeRegistry(monkeypatch, {"/index.json": body})
        with pytest.raises(
            BuildRefused,
            match=rf"registry\.acme\.example answered with something that is {message}",
        ):
            Feed.builder().registration()


class TestVersions:
    def versions(
        self,
        monkeypatch: pytest.MonkeyPatch,
        pages: Any,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        Feed.serve(monkeypatch, pages, extra=extra)
        return Feed.builder().versions("Widget")

    def test_a_package_id_that_is_not_one_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="not a NuGet package id"):
            Feed.builder().versions("bad id")

    def test_a_page_that_holds_no_items_is_fetched_by_its_address_and_one_that_holds_them_is_not(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pages = {
            "items": [
                {"@id": f"{BASE}/page/1.json", "items": [Feed.leaf("1.0.0")]},
                {"@id": f"{BASE}/page/2.json"},
                {"count": 0},
                "not a page",
            ]
        }
        registry = Feed.serve(
            monkeypatch, pages, extra={"/page/2.json": {"items": [Feed.leaf("2.0.0")]}}
        )
        assert set(Feed.builder().versions("widget")) == {"1.0.0", "2.0.0"}
        assert [url for url, _ in registry.asked].count(f"{BASE}/page/1.json") == 0
        assert [url for url, _ in registry.asked].count(f"{BASE}/page/2.json") == 1

    def test_only_the_first_fifty_pages_are_read(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pages = {"items": [{"items": [Feed.leaf(f"{n}.0.0")]} for n in range(1, 52)]}
        assert len(self.versions(monkeypatch, pages)) == 50

    def test_an_unlisted_entry_a_leaf_without_an_entry_and_a_leaf_without_content_are_left_out(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pages = {
            "items": [
                {
                    "items": [
                        Feed.leaf("1.0.0", listed=False),
                        Feed.leaf("2.0.0", listed=True),
                        Feed.leaf("3.0.0"),
                        {"catalogEntry": "text", "packageContent": f"{BASE}/x"},
                        {"catalogEntry": {"version": "4.0.0"}},
                        "text",
                    ]
                }
            ]
        }
        assert set(self.versions(monkeypatch, pages)) == {"2.0.0", "3.0.0"}

    def test_the_package_address_is_the_leafs_or_else_the_entrys(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        own = {
            "packageContent": f"{BASE}/a.nupkg",
            "catalogEntry": {"version": "1.0.0", "packageContent": f"{BASE}/b.nupkg"},
        }
        only = {
            "catalogEntry": {"version": "2.0.0", "packageContent": f"{BASE}/c.nupkg"}
        }
        found = self.versions(monkeypatch, {"items": [{"items": [own, only]}]})
        assert (found["1.0.0"]["content"], found["2.0.0"]["content"]) == (
            f"{BASE}/a.nupkg",
            f"{BASE}/c.nupkg",
        )

    def test_a_dependency_is_written_with_its_framework_and_the_lower_bound_of_its_range(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        groups = [
            {
                "targetFramework": "net6.0",
                "dependencies": [
                    {"id": "B", "range": "[2.0, 3.0)"},
                    {"id": "A", "range": "1.5.0"},
                ],
            },
            {"targetFramework": "", "dependencies": [{"id": "C", "range": "(1.0]"}]},
            "not a group",
        ]
        found = self.versions(
            monkeypatch,
            {"items": [{"items": [Feed.leaf("1.0.0", dependencyGroups=groups)]}]},
        )
        assert found["1.0.0"]["dependencies"] == [
            "net6.0|A:1.5.0",
            "net6.0|B:2.0",
            "|C:1.0",
        ]

    @pytest.mark.parametrize(
        ("text", "bound"),
        [
            ("[1.0,2.0)", "1.0"),
            ("(1.0]", "1.0"),
            ("1.0", "1.0"),
            ("[ 1.0 , 2.0 ]", "1.0"),
            ("[1.0,)", "1.0"),
            ("", ""),
        ],
    )
    def test_the_lower_bound_of_a_range(self, text: str, bound: str) -> None:
        assert NugetBuilder.lowest(text) == bound


class TestThePackage:
    PACKAGE = b"PK\x03\x04 a package"

    def found(self) -> dict[str, Any]:
        return {
            "2.0": {"content": f"{BASE}/pkg/2.0.nupkg", "dependencies": ["x"]},
            "1.0": {"dependencies": ["y"]},
        }

    def test_the_hash_is_the_base64_sha512_of_the_package_asked_for_as_a_binary_stream(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry = FakeRegistry(monkeypatch, {"/pkg/2.0.nupkg": self.PACKAGE})
        out = Feed.builder().payload(self.found(), "1.0", "2.0")
        assert out == {
            "content_hash": base64.b64encode(
                hashlib.sha512(self.PACKAGE).digest()
            ).decode(),
            "dependencies_from": ["y"],
            "dependencies_to": ["x"],
        }
        assert registry.asked == [(f"{BASE}/pkg/2.0.nupkg", "application/octet-stream")]

    def test_a_package_of_exactly_the_limit_is_hashed_and_one_byte_more_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(nuget_module, "MOST_PACKAGE", len(self.PACKAGE))
        FakeRegistry(monkeypatch, {"/pkg/2.0.nupkg": self.PACKAGE})
        assert "content_hash" in Feed.builder().payload(self.found(), "1.0", "2.0")
        FakeRegistry(monkeypatch, {"/pkg/2.0.nupkg": self.PACKAGE + b"x"})
        with pytest.raises(BuildRefused, match="larger than a fix reads"):
            Feed.builder().payload(self.found(), "1.0", "2.0")

    def test_an_address_off_the_feed_is_refused(self) -> None:
        found = {
            "2.0": {"content": "https://elsewhere.example/p.nupkg", "dependencies": []}
        }
        with pytest.raises(BuildRefused, match="points outside"):
            Feed.builder().payload(found, "1.0", "2.0")
