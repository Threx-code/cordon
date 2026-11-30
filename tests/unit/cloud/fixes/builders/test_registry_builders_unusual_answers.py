"""The Runner's builders on answers that are not what a move needs: a registry document with entries of the wrong kind, a
package list that stops at the pages read, a chart repository on OCI, and a git host whose tags name no version."""

from __future__ import annotations

import json

import pytest

from cordon_scanner.cloud.fix_builders import BuildRefused
from cordon_scanner.cloud.fix_builders.composer import ComposerBuilder
from cordon_scanner.cloud.fix_builders.hosts.cocoapods import CocoapodsBuilder
from cordon_scanner.cloud.fix_builders.hosts.swift import SwiftBuilder
from cordon_scanner.cloud.fix_builders.hosts.vscode import VscodeBuilder
from cordon_scanner.cloud.fix_builders.infra.ansible import AnsibleBuilder
from cordon_scanner.cloud.fix_builders.infra.bazel import BazelBuilder
from cordon_scanner.cloud.fix_builders.infra.helm import HelmBuilder
from cordon_scanner.cloud.fix_builders.pub import PubBuilder
from cordon_scanner.intel.base import PrivateRegistry
from kits.cloudfixkit import REGISTRY_BASE as BASE
from kits.cloudfixkit import REGISTRY_HOST as HOST
from kits.cloudfixkit import FakeGit, FakeRegistry, Operator, Reg

REGISTRY = PrivateRegistry(BASE, "ACME_TOKEN")
COMMIT = "c" * 40


class TestComposer:
    def test_an_entry_that_is_not_a_table_and_a_branch_or_a_file_less_version_are_not_offered(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        packages = [
            "not an entry",
            {"version": "1.0.0", "dist": {"url": "https://x.example/a.zip", "reference": COMMIT}},
            {"version": "dev-main"},
            {"version": "2.0.0", "dist": {"reference": "d" * 40}},
        ]
        FakeRegistry(monkeypatch, {"/p2/acme/pkg.json": {"packages": {"acme/pkg": packages}}})
        assert set(ComposerBuilder(REGISTRY).versions("acme/pkg")) == {"1.0.0"}


class TestPub:
    def test_an_entry_that_is_not_a_table_and_a_retracted_version_are_not_offered(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        good = {
            "version": "1.0.0",
            "archive_sha256": "a" * 64,
            "archive_url": f"https://{HOST}/packages/http/versions/1.0.0.tar.gz",
        }
        listed = ["not an entry", {**good, "version": "1.0.1", "retracted": True}, good]
        FakeRegistry(monkeypatch, {"/api/packages/http": {"versions": listed}})
        assert set(PubBuilder(REGISTRY).versions("http")) == {"1.0.0"}


class TestVscode:
    def test_an_extension_with_no_table_of_versions_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        FakeRegistry(monkeypatch, {"/api/acme/tool": {"allVersions": []}})
        with pytest.raises(BuildRefused, match="does not list this extension's versions"):
            VscodeBuilder(REGISTRY).versions("acme.tool")


class TestAnsible:
    LISTING = "/api/v3/plugin/ansible/content/published/collections/index/acme/tools/versions/"

    def test_a_listing_is_read_for_twenty_pages_and_no_more(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry = FakeRegistry(monkeypatch, {})
        origin = f"https://{HOST}{self.LISTING}"
        for page in range(21):
            url = f"{origin}?limit=100" if page == 0 else f"{origin}?page={page}"
            registry.answers[url] = json.dumps(
                {
                    "data": [{"version": f"1.0.{page}"}, {"version": "not a version"}],
                    "links": {"next": f"{self.LISTING}?page={page + 1}"},
                }
            ).encode()
        found = AnsibleBuilder(REGISTRY).versions("acme.tools")
        assert set(found) == {f"1.0.{page}" for page in range(20)}
        assert len(registry.asked) == 20


class TestBazel:
    def test_a_file_of_a_version_that_is_not_one_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="not a Bazel module version"):
            BazelBuilder(REGISTRY).file("../etc", "MODULE.bazel")


class TestHelmOnOci:
    @pytest.mark.parametrize(
        ("source", "repository"),
        [("oci://r.example/charts", "charts/app"), ("oci://r.example", "app")],
    )
    def test_the_tags_of_the_charts_repository_are_its_versions(
        self, monkeypatch: pytest.MonkeyPatch, source: str, repository: str
    ) -> None:
        asked: list[str] = []

        def tags(self: HelmBuilder, name: str) -> list[str]:
            asked.append(name)
            return ["1.0.0", "1.1.0_build", "latest"]

        monkeypatch.setattr(HelmBuilder, "tags", tags)
        builder = HelmBuilder(REGISTRY)
        builder.source = source
        assert set(builder.versions("app")) == {"1.0.0", "1.1.0+build"}
        assert asked == [repository]


class TestCocoapods:
    def test_a_podspec_that_is_not_json_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="could not be read"):
            CocoapodsBuilder.dependencies(b"{ not json")


class TestSwift(Operator):
    URL = f"https://{HOST}/apple/swift-log"

    def builder(self, body: str) -> SwiftBuilder:
        builder = SwiftBuilder(Reg.of(f"https://{HOST}"), FakeGit(tags={self.URL: body}))
        builder.source = self.URL
        return builder

    def test_a_repository_whose_tags_name_no_version_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="no semantic-version tag"):
            self.builder(f"{COMMIT}\trefs/tags/nightly\n").versions("apple/swift-log")

    def test_a_repository_with_no_tag_the_builder_may_name_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="holds no tags"):
            self.builder(f"{COMMIT}\trefs/tags/-bad\n").versions("apple/swift-log")
