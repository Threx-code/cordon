"""A fix job that builds, not applies: the Runner reads the versions and the values from the organisation's own registry with
the credential in its own environment, reports them, and (in the apply job) writes an address on that registry only because
the operator configured it. The registry answers here are constructed in the shape each registry's protocol gives (no private
registry's answer was captured); the public registries' real answers are covered by the platform's captured-answer replays."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud import runner
from cordon_scanner.cloud.fixer import FixRefused, FixSpec
from cordon_scanner.intel.base import PrivateRegistry
from cordon_scanner.intel.registries.private_registries import PrivateRegistries

HOST = "registry.acme.example"
BASE = f"https://{HOST}/repo"
INTEGRITY = "sha512-" + "C" * 86 + "=="
SECRET = "s3cret-value"


class FakeRegistry:
    """Answers `PrivateRegistries.get` from a table of path -> body, and remembers what it was asked and with what."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, answers: dict[str, Any]) -> None:
        self.answers = {f"{BASE}{path}": body for path, body in answers.items()}
        self.asked: list[tuple[str, str]] = []
        monkeypatch.setenv("ACME_TOKEN", SECRET)
        monkeypatch.setattr(PrivateRegistries, "get", staticmethod(self.get))

    def get(
        self, registry: PrivateRegistry, url: str, credential: str, *, accept: str = "", **_: Any
    ) -> bytes:
        from cordon_scanner.intel.registries.registry_client import PackageNotFound

        self.asked.append((url, accept))
        assert credential == SECRET and registry.host == HOST
        if url not in self.answers:
            raise PackageNotFound("no such package")
        body = self.answers[url]
        return body if isinstance(body, bytes) else json.dumps(body).encode()


class Kit:
    @staticmethod
    def config(
        tmp_path: Path, *, fixes: bool = True, registries: tuple[PrivateRegistry, ...] | None = None
    ) -> Any:
        return runner.RunnerConfig(
            url="https://cloud.example/api",
            token="rt",
            runner_id="r1",
            allowed_hosts=frozenset({"github.com"}),
            work_dir=tmp_path,
            make_fixes=fixes,
            registries=(PrivateRegistry(BASE, "ACME_TOKEN"),) if registries is None else registries,
        )

    @staticmethod
    def job(
        stage: str,
        ecosystem: str,
        name: str,
        current: str,
        target: str = "",
        source: str = f"https://{HOST}",
    ) -> Any:
        options = {
            "stage": stage,
            "ecosystem": ecosystem,
            "name": name,
            "from_version": current,
            "source": source,
        }
        if target:
            options["to_version"] = target
        return runner.Job(
            id="j1", lease_id="l1", lease_seconds=60, target={"type": "git", "url": "https://github.com/acme/app"},
            options=options, kind="fix",
        )  # fmt: skip


PACKUMENT = {
    "versions": {
        "1.0.0": {"dist": {"tarball": f"{BASE}/widget/-/widget-1.0.0.tgz", "integrity": INTEGRITY}},
        "1.0.1": {
            "dist": {"tarball": f"{BASE}/widget/-/widget-1.0.1.tgz", "integrity": INTEGRITY},
            "dependencies": {"left-pad": "^1"},
        },
        "1.0.2": {
            "dist": {
                "tarball": "https://elsewhere.example/widget-1.0.2.tgz",
                "integrity": INTEGRITY,
            }
        },
        "1.0.3": {
            "dist": {"tarball": f"{BASE}/widget/-/widget-1.0.3.tgz", "integrity": "sha1-short"}
        },
    }
}
SIMPLE = {
    "files": [
        {"filename": "widget-1.0-py3-none-any.whl", "hashes": {"sha256": "a" * 64}},
        {"filename": "widget-1.1-py3-none-any.whl", "hashes": {"sha256": "b" * 64}},
        {"filename": "widget-1.1.tar.gz", "hashes": {"sha256": "c" * 64}},
        {"filename": "widget-1.2.tar.gz", "hashes": {"sha256": "d" * 64}, "yanked": True},
        {"filename": "other-1.3.tar.gz", "hashes": {"sha256": "e" * 64}},
        {"filename": "widget-1.4.tar.gz", "hashes": {"sha256": "nothex"}},
    ]
}
CARGO_INDEX = (
    json.dumps({"vers": "1.0.0", "cksum": "1" * 64, "deps": [{"name": "serde", "kind": "normal"}]})
    + "\n"
    + json.dumps(
        {
            "vers": "1.0.1",
            "cksum": "2" * 64,
            "deps": [{"name": "serde"}, {"name": "tempfile", "kind": "dev"}],
        }
    )
    + "\n"
    + json.dumps({"vers": "1.0.2", "cksum": "3" * 64, "yanked": True, "deps": []})
    + "\n"
).encode()
MAVEN = b"<metadata><versioning><versions><version>1.0</version><version>1.1</version></versions></versioning></metadata>"


class TestVersionsAndValues:
    def test_npm_reads_the_package_document_and_keeps_only_tarballs_on_its_own_registry(
        self, monkeypatch, tmp_path
    ) -> None:
        registry = FakeRegistry(monkeypatch, {"/widget": PACKUMENT})
        out = runner.CloudRunner.execute_build(
            Kit.job("versions", "npm", "widget", "1.0.0"), Kit.config(tmp_path)
        )
        assert out == {"status": "succeeded", "built": {"versions": ["1.0.0", "1.0.1"]}}
        assert registry.asked == [(f"{BASE}/widget", "application/vnd.npm.install-v1+json")]
        out = runner.CloudRunner.execute_build(
            Kit.job("payload", "npm", "widget", "1.0.0", "1.0.1"), Kit.config(tmp_path)
        )
        assert out["built"]["payload"] == {
            "resolved": f"{BASE}/widget/-/widget-1.0.1.tgz",
            "integrity": INTEGRITY,
            "dependencies_from": {},
            "dependencies_to": {"left-pad": "^1"},
        }

    def test_pypi_reads_the_json_simple_index_and_every_file_of_the_version(
        self, monkeypatch, tmp_path
    ) -> None:
        registry = FakeRegistry(monkeypatch, {"/simple/widget/": SIMPLE})
        out = runner.CloudRunner.execute_build(
            Kit.job("versions", "pypi", "Widget", "1.0"), Kit.config(tmp_path)
        )
        assert out["built"]["versions"] == [
            "1.0",
            "1.1",
        ]  # yanked, another package and a bad digest are left out
        out = runner.CloudRunner.execute_build(
            Kit.job("payload", "pypi", "Widget", "1.0", "1.1"), Kit.config(tmp_path)
        )
        assert out["built"]["payload"] == {"hashes": ["b" * 64, "c" * 64]}
        assert registry.asked[0][1] == "application/vnd.pypi.simple.v1+json"

    def test_a_registry_that_serves_only_the_html_index_is_refused_with_that_reason(
        self, monkeypatch, tmp_path
    ) -> None:
        FakeRegistry(monkeypatch, {"/simple/widget/": {"not": "the index"}})
        out = runner.CloudRunner.execute_build(
            Kit.job("versions", "pypi", "widget", "1.0"), Kit.config(tmp_path)
        )
        assert out["status"] == "refused" and "JSON simple index" in out["error"]

    def test_cargo_reads_the_sparse_index_and_both_versions_dependency_crates(
        self, monkeypatch, tmp_path
    ) -> None:
        FakeRegistry(monkeypatch, {"/wi/dg/widget": CARGO_INDEX})
        out = runner.CloudRunner.execute_build(
            Kit.job("versions", "cargo", "widget", "1.0.0"), Kit.config(tmp_path)
        )
        assert out["built"]["versions"] == ["1.0.0", "1.0.1"]
        out = runner.CloudRunner.execute_build(
            Kit.job("payload", "cargo", "widget", "1.0.0", "1.0.1"), Kit.config(tmp_path)
        )
        assert out["built"]["payload"] == {
            "checksum": "2" * 64,
            "dependencies_from": ["serde"],
            "dependencies_to": ["serde"],
        }

    def test_maven_lists_the_versions_and_builds_no_values(self, monkeypatch, tmp_path) -> None:
        FakeRegistry(monkeypatch, {"/org/acme/widget/maven-metadata.xml": MAVEN})
        out = runner.CloudRunner.execute_build(
            Kit.job("versions", "maven", "org.acme:widget", "1.0"), Kit.config(tmp_path)
        )
        assert out["built"]["versions"] == ["1.0", "1.1"]
        out = runner.CloudRunner.execute_build(
            Kit.job("payload", "maven", "org.acme:widget", "1.0", "1.1"), Kit.config(tmp_path)
        )
        assert out["built"]["payload"] == {}


class TestWhatIsRefused:
    def test_a_runner_started_without_fixes_builds_nothing(self, monkeypatch, tmp_path) -> None:
        registry = FakeRegistry(monkeypatch, {"/widget": PACKUMENT})
        out = runner.CloudRunner.execute_build(
            Kit.job("versions", "npm", "widget", "1.0.0"), Kit.config(tmp_path, fixes=False)
        )
        assert (
            out["status"] == "refused" and "--make-fixes" in out["error"] and registry.asked == []
        )

    def test_a_source_no_configured_registry_serves_is_refused_and_nothing_is_asked(
        self, monkeypatch, tmp_path
    ) -> None:
        registry = FakeRegistry(monkeypatch, {"/widget": PACKUMENT})
        out = runner.CloudRunner.execute_build(
            Kit.job("versions", "npm", "widget", "1.0.0", source="https://other.example"),
            Kit.config(tmp_path),
        )
        assert (
            out["status"] == "refused" and "other.example" in out["error"] and registry.asked == []
        )

    def test_two_registries_on_one_host_are_refused_rather_than_guessed(
        self, monkeypatch, tmp_path
    ) -> None:
        FakeRegistry(monkeypatch, {})
        twice = (
            PrivateRegistry(BASE, "ACME_TOKEN"),
            PrivateRegistry(f"https://{HOST}/other", "ACME_TOKEN"),
        )
        out = runner.CloudRunner.execute_build(
            Kit.job("versions", "npm", "widget", "1.0.0"), Kit.config(tmp_path, registries=twice)
        )
        assert out["status"] == "refused" and "more than one registry" in out["error"]

    def test_an_unset_credential_names_the_variable_never_a_value(
        self, monkeypatch, tmp_path
    ) -> None:
        monkeypatch.delenv("ACME_TOKEN", raising=False)
        out = runner.CloudRunner.execute_build(
            Kit.job("versions", "npm", "widget", "1.0.0"), Kit.config(tmp_path)
        )
        assert out["status"] == "refused" and "ACME_TOKEN is not set" in out["error"]

    def test_a_version_the_registry_does_not_hold_is_refused(self, monkeypatch, tmp_path) -> None:
        FakeRegistry(monkeypatch, {"/widget": PACKUMENT})
        out = runner.CloudRunner.execute_build(
            Kit.job("payload", "npm", "widget", "1.0.0", "9.9.9"), Kit.config(tmp_path)
        )
        assert out["status"] == "refused" and "does not hold widget 9.9.9" in out["error"]

    def test_a_package_the_registry_does_not_know_is_refused_with_the_registry_named(
        self, monkeypatch, tmp_path
    ) -> None:
        FakeRegistry(monkeypatch, {})
        out = runner.CloudRunner.execute_build(
            Kit.job("versions", "npm", "widget", "1.0.0"), Kit.config(tmp_path)
        )
        assert out["status"] == "refused" and HOST in out["error"]

    @pytest.mark.parametrize("name", ["../etc", "Widget Name", "a/b"])
    def test_a_name_that_could_change_the_path_asked_is_refused_unasked(
        self, monkeypatch, tmp_path, name: str
    ) -> None:
        registry = FakeRegistry(monkeypatch, {})
        out = runner.CloudRunner.execute_build(
            Kit.job("versions", "npm", name, "1.0.0"), Kit.config(tmp_path)
        )
        assert out["status"] == "refused" and registry.asked == []

    def test_an_ecosystem_with_no_builder_is_refused(self, monkeypatch, tmp_path) -> None:
        FakeRegistry(monkeypatch, {})
        out = runner.CloudRunner.execute_build(
            Kit.job("versions", "homebrew", "acme-widget", "1.0"), Kit.config(tmp_path)
        )
        from cordon_scanner.cloud.fix_builders import ClientBuilders, RunnerBuilders

        builds = ", ".join(sorted({*RunnerBuilders.TABLE, *ClientBuilders.TABLE}))
        assert out["status"] == "refused" and builds in out["error"]

    def test_nothing_the_runner_reports_holds_the_credential(self, monkeypatch, tmp_path) -> None:
        FakeRegistry(monkeypatch, {"/widget": PACKUMENT})
        for stage, target in (("versions", ""), ("payload", "1.0.1")):
            out = runner.CloudRunner.execute_build(
                Kit.job(stage, "npm", "widget", "1.0.0", target), Kit.config(tmp_path)
            )
            assert SECRET not in json.dumps(out)


class TestApplyingAnAddressOnAConfiguredRegistry:
    def options(self, resolved: str) -> dict[str, Any]:
        return {
            "ecosystem": "npm",
            "name": "widget",
            "from_version": "1.0.0",
            "to_version": "1.0.1",
            "branch": "cordon/fix-widget-1.0.1",
            "commit_message": "Bump widget",
            "payload": {
                "resolved": resolved,
                "integrity": INTEGRITY,
                "dependencies_from": {},
                "dependencies_to": {},
            },
        }

    def test_an_address_on_a_configured_registry_is_accepted_and_any_other_is_refused(self) -> None:
        own = f"{BASE}/widget/-/widget-1.0.1.tgz"
        assert (
            FixSpec.from_options(self.options(own), private_hosts=frozenset({HOST})).payload[
                "resolved"
            ]
            == own
        )
        for bad in (
            own,  # no registry configured
            "https://elsewhere.example/widget/-/widget-1.0.1.tgz",
            f"https://user:pw@{HOST}/widget/-/widget-1.0.1.tgz",
            f"https://{HOST}/repo/widget/-/widget-1.0.1.tgz?token=1",
            f"https://{HOST}/repo/../x/widget/-/widget-1.0.1.tgz",
            f"https://{HOST}/repo/widget/-/widget-9.9.9.tgz",
            f"http://{HOST}/repo/widget/-/widget-1.0.1.tgz",
        ):
            hosts = frozenset({HOST}) if bad != own else frozenset()
            with pytest.raises(FixRefused):
                FixSpec.from_options(self.options(bad), private_hosts=hosts)


RUBYGEMS = (
    "---\n"
    "1.0.0 rack:>= 1|checksum:" + "1" * 64 + ",ruby:>= 2.5\n"
    "1.0.1 rack:>= 1|checksum:" + "2" * 64 + ",ruby:>= 2.5\n"
    "1.0.2-x86_64-linux rack:>= 1|checksum:" + "3" * 64 + "\n"
    "1.0.3 rack:>= 1|checksum:nothex\n"
).encode()


class TestRubygemsGradleNuget:
    def test_rubygems_reads_the_compact_index_without_platform_gems_and_bad_checksums(
        self, monkeypatch, tmp_path
    ) -> None:
        FakeRegistry(monkeypatch, {"/info/widget": RUBYGEMS})
        out = runner.CloudRunner.execute_build(
            Kit.job("versions", "rubygems", "widget", "1.0.0"), Kit.config(tmp_path)
        )
        assert out["built"]["versions"] == ["1.0.0", "1.0.1"]
        out = runner.CloudRunner.execute_build(
            Kit.job("payload", "rubygems", "widget", "1.0.0", "1.0.1"), Kit.config(tmp_path)
        )
        assert out["built"]["payload"] == {
            "checksum": "2" * 64,
            "dependencies_from": ["rack:>= 1"],
            "dependencies_to": ["rack:>= 1"],
        }

    def test_gradle_reads_a_maven_repository_and_builds_no_values(
        self, monkeypatch, tmp_path
    ) -> None:
        FakeRegistry(monkeypatch, {"/org/acme/widget/maven-metadata.xml": MAVEN})
        out = runner.CloudRunner.execute_build(
            Kit.job("versions", "gradle", "org.acme:widget", "1.0"), Kit.config(tmp_path)
        )
        assert out["built"]["versions"] == ["1.0", "1.1"]
        out = runner.CloudRunner.execute_build(
            Kit.job("payload", "gradle", "org.acme:widget", "1.0", "1.1"), Kit.config(tmp_path)
        )
        assert out["built"]["payload"] == {}

    def test_nuget_hashes_the_package_it_reads_from_the_feed_with_the_feeds_credential(
        self, monkeypatch, tmp_path
    ) -> None:
        import base64
        import hashlib

        package = b"PK-a-nupkg"
        content = f"{BASE}/flat/widget/1.0.1/widget.1.0.1.nupkg"
        leaf = lambda v: {  # noqa: E731
            "packageContent": f"{BASE}/flat/widget/{v}/widget.{v}.nupkg"
            if v == "1.0.1"
            else content.replace("1.0.1", v),
            "catalogEntry": {
                "version": v,
                "dependencyGroups": [
                    {
                        "targetFramework": "net6.0",
                        "dependencies": [{"id": "Json", "range": "[13.0.1, )"}],
                    }
                ],
            },
        }
        registry = FakeRegistry(
            monkeypatch,
            {
                "/index.json": {
                    "resources": [{"@type": "RegistrationsBaseUrl/3.6.0", "@id": f"{BASE}/reg/"}]
                },
                "/reg/widget/index.json": {"items": [{"items": [leaf("1.0.0"), leaf("1.0.1")]}]},
                "/flat/widget/1.0.1/widget.1.0.1.nupkg": package,
            },
        )
        out = runner.CloudRunner.execute_build(
            Kit.job("versions", "nuget", "Widget", "1.0.0"), Kit.config(tmp_path)
        )
        assert out["built"]["versions"] == ["1.0.0", "1.0.1"]
        out = runner.CloudRunner.execute_build(
            Kit.job("payload", "nuget", "Widget", "1.0.0", "1.0.1"), Kit.config(tmp_path)
        )
        assert out["built"]["payload"] == {
            "content_hash": base64.b64encode(hashlib.sha512(package).digest()).decode(),
            "dependencies_from": ["net6.0|Json:13.0.1"],
            "dependencies_to": ["net6.0|Json:13.0.1"],
        }
        assert all(url.startswith(BASE) for url, _ in registry.asked)

    def test_a_feed_document_that_points_off_the_feed_is_refused_and_nothing_is_fetched_there(
        self, monkeypatch, tmp_path
    ) -> None:
        registry = FakeRegistry(
            monkeypatch,
            {
                "/index.json": {
                    "resources": [
                        {"@type": "RegistrationsBaseUrl", "@id": "https://evil.example/reg/"}
                    ]
                }
            },
        )
        out = runner.CloudRunner.execute_build(
            Kit.job("versions", "nuget", "Widget", "1.0.0"), Kit.config(tmp_path)
        )
        assert out["status"] == "refused" and "points outside" in out["error"]
        assert [url for url, _ in registry.asked] == [f"{BASE}/index.json"]
