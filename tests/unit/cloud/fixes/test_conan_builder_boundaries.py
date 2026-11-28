"""The Conan builder's refusals and reading rules: what each kind of bad answer from ConanCenter or a private remote is
refused with, which search results count as versions of the recipe, and both layouts of a revision's timestamp.
"""

from __future__ import annotations

from typing import Any

import pytest
from test_runner_builds import BASE, FakeRegistry

from cordon_scanner.cloud.fix_builders import BuildRefused
from cordon_scanner.cloud.fix_builders.conan import PUBLIC_HOST, ConanBuilder
from cordon_scanner.intel.base import PrivateRegistry
from cordon_scanner.intel.registries.registry_client import (
    PackageNotFound,
    RegistryClient,
    RegistryError,
)

REVISION = "a" * 32


class Public:
    """ConanCenter answering with whatever the test sets."""

    @staticmethod
    def answer(monkeypatch: pytest.MonkeyPatch, value: Any) -> None:
        def fetch(url: str) -> Any:
            if isinstance(value, Exception):
                raise value
            return value

        monkeypatch.setattr(RegistryClient, "_fetch", staticmethod(fetch))


class TestConanCenterAnswers:
    @pytest.mark.parametrize(
        ("answer", "message"),
        [
            (PackageNotFound("gone"), f"{PUBLIC_HOST} does not hold this package"),
            (RegistryError("the registry said no"), "the registry said no"),
            (
                ["not", "an", "object"],
                "answered with something that is not a JSON object",
            ),
            ({"results": "zlib/1.0"}, "did not answer the search"),
            ({"results": None}, "did not answer the search"),
            ({}, "did not answer the search"),
        ],
    )
    def test_each_kind_of_bad_answer_is_refused_with_its_own_reason(
        self, monkeypatch: pytest.MonkeyPatch, answer: Any, message: str
    ) -> None:
        Public.answer(monkeypatch, answer)
        with pytest.raises(BuildRefused, match=message):
            ConanBuilder().versions("zlib")


class TestWhichResultsAreVersions:
    def versions(self, monkeypatch: pytest.MonkeyPatch, results: list[Any]) -> set[str]:
        Public.answer(monkeypatch, {"results": results})
        return set(ConanBuilder().versions("zlib"))

    def test_only_the_recipes_own_references_with_a_version_that_is_one_count(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        results = [
            "zlib/1.3.1",
            "zlib/1.2.13@user/channel",
            "zlib/v1",
            "zlib-ng/2.0.0",
            "other/3.0",
            "zlib/" + "1" * 65,
            "zlib",
        ]
        assert self.versions(monkeypatch, results) == {"1.3.1", "1.2.13"}

    def test_a_version_may_hold_letters_digits_and_the_separators_conan_allows_and_no_others(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        results = [
            "zlib/1.0-rc_1+b2.x",
            "zlib/1.0 2",
            "zlib/1.0/x",
            "zlib/1.0;ls",
            "zlib/" + "1" * 64,
        ]
        assert self.versions(monkeypatch, results) == {"1.0-rc_1+b2.x", "1" * 64}

    def test_the_search_asks_for_the_recipes_name_with_a_wildcard(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked: list[str] = []

        def fetch(url: str) -> Any:
            asked.append(url)
            return {"results": []}

        monkeypatch.setattr(RegistryClient, "_fetch", staticmethod(fetch))
        ConanBuilder().versions("zlib")
        assert asked == [f"https://{PUBLIC_HOST}/v2/conans/search?q=zlib/*"]


class TestTheLatestRevision:
    def build(
        self, monkeypatch: pytest.MonkeyPatch, target: str, latest: dict[str, Any]
    ) -> dict[str, Any]:
        FakeRegistry(monkeypatch, {f"/v2/conans/zlib/{target}/_/_/latest": latest})
        builder = ConanBuilder(PrivateRegistry(BASE, "ACME_TOKEN"))
        builder.package = "zlib"
        return builder.payload({}, "1.0", target)

    @pytest.mark.parametrize(
        ("stamp", "seconds"),
        [
            ("2025-12-09T12:51:39.337+0000", "1765284699.337"),
            ("2025-12-09T12:51:39+0000", "1765284699.0"),
        ],
        ids=["with-fraction", "without-fraction"],
    )
    def test_both_layouts_of_the_timestamp_are_read(
        self, monkeypatch: pytest.MonkeyPatch, stamp: str, seconds: str
    ) -> None:
        assert self.build(
            monkeypatch, "1.3.1", {"revision": REVISION, "time": stamp}
        ) == {
            "revision": REVISION,
            "timestamp": seconds,
        }

    @pytest.mark.parametrize("stamp", [None, 5, "yesterday", "2025-12-09"])
    def test_a_timestamp_that_is_not_readable_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, stamp: Any
    ) -> None:
        with pytest.raises(BuildRefused, match="no readable timestamp"):
            self.build(monkeypatch, "1.3.1", {"revision": REVISION, "time": stamp})

    @pytest.mark.parametrize("revision", [None, 1, "A" * 32, "a" * 31, "g" * 32])
    def test_a_revision_that_is_not_an_md5_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, revision: Any
    ) -> None:
        with pytest.raises(BuildRefused, match="did not name one latest revision"):
            self.build(
                monkeypatch,
                "1.3.1",
                {"revision": revision, "time": "2025-12-09T12:51:39+0000"},
            )

    @pytest.mark.parametrize("target", ["v1", "1 0", "", "1/../x"])
    def test_a_target_that_is_not_a_conan_version_is_refused_before_anything_is_asked(
        self, monkeypatch: pytest.MonkeyPatch, target: str
    ) -> None:
        registry = FakeRegistry(monkeypatch, {})
        builder = ConanBuilder(PrivateRegistry(BASE, "ACME_TOKEN"))
        with pytest.raises(BuildRefused, match="not a conan version"):
            builder.payload({}, "1.0", target)
        assert registry.asked == []

    def test_a_name_that_is_not_a_conan_name_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="not a conan package name"):
            ConanBuilder().versions("Zlib")
