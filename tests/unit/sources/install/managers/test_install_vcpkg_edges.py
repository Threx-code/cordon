"""The refusals and small rules of the vcpkg planner, read without a clone: ports come from a dict.

Every refusal here is a manifest or portfile Cordon cannot hold to a hash; each says why, and none
lets an install go ahead on a guess.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cordon_scanner.sources.install.managers.vcpkg.planner import VcpkgPlanner
from cordon_scanner.sources.install.managers.vcpkg.portfile import Portfile, PortfileCalls
from cordon_scanner.sources.install.managers.vcpkg.ports import VcpkgPorts
from cordon_scanner.sources.install.plan import InstallRefused

SHA = "a" * 128


class Ports:
    @staticmethod
    def tree(ports: dict[str, dict[str, object]], portfiles: dict[str, str] | None = None):
        """A ports tree held in a dict: `read(path)` gives a port's file, or None."""
        files = {
            f"ports/{name}/vcpkg.json": json.dumps(doc).encode() for name, doc in ports.items()
        }
        for name, text in (portfiles or {}).items():
            files[f"ports/{name}/portfile.cmake"] = text.encode()
        return files.get


class TestTheManifest:
    def test_its_root_is_the_one_the_command_names(self, tmp_path: Path) -> None:
        args = ["install", f"--x-manifest-root={tmp_path / 'sub'}"]
        assert VcpkgPlanner.manifest_root(args, tmp_path) == tmp_path / "sub"

    def test_none_here_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"no vcpkg\.json"):
            VcpkgPlanner.read_manifest(["install"], tmp_path)

    @pytest.mark.parametrize(("text", "why"), [("{", "not valid JSON"), ("[]", "not an object")])
    def test_one_that_is_not_a_json_object_is_refused(
        self, tmp_path: Path, text: str, why: str
    ) -> None:
        (tmp_path / "vcpkg.json").write_text(text, encoding="utf-8")
        with pytest.raises(InstallRefused, match=why):
            VcpkgPlanner.read_manifest(["install"], tmp_path)

    def test_a_configuration_file_without_another_source_is_accepted(self, tmp_path: Path) -> None:
        (tmp_path / "vcpkg.json").write_text('{"name": "app"}', encoding="utf-8")
        (tmp_path / "vcpkg-configuration.json").write_text('{"x": 1}', encoding="utf-8")
        assert VcpkgPlanner.read_manifest(["install"], tmp_path) == {"name": "app"}

    def test_a_configuration_file_that_is_not_json_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "vcpkg.json").write_text('{"name": "app"}', encoding="utf-8")
        (tmp_path / "vcpkg-configuration.json").write_text("{", encoding="utf-8")
        with pytest.raises(InstallRefused, match=r"vcpkg-configuration\.json is not valid JSON"):
            VcpkgPlanner.read_manifest(["install"], tmp_path)


class TestTheDependencies:
    def test_an_entry_that_is_neither_a_name_nor_an_object_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match="neither a name nor an object"):
            VcpkgPlanner.edges([5], "app")

    def test_a_name_that_is_no_port_name_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match="is not a vcpkg port name"):
            VcpkgPlanner.edges(["../etc"], "app")

    def test_a_port_that_states_no_version_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match="states no version"):
            VcpkgPlanner.version_of({"name": "zlib"}, "zlib")


class TestComparingVersions:
    def test_the_same_version_is_enough(self) -> None:
        assert VcpkgPlanner.at_least("2024-01-01-beta", "2024-01-01-beta")

    def test_versions_that_are_not_numbers_meet_only_by_equality(self) -> None:
        assert not VcpkgPlanner.at_least("1.2-rc", "1.1")


class TestTheClosure:
    def test_the_dependencies_of_every_feature_of_the_project_are_read(self) -> None:
        manifest = {"features": {"tls": {"dependencies": ["openssl"]}, "bare": "not an object"}}
        versions, required_by = VcpkgPlanner.closure(
            manifest, Ports.tree({"openssl": {"name": "openssl", "version": "3.0.0"}})
        )
        assert versions == {"openssl": "3.0.0"}
        assert required_by == {"openssl": {"vcpkg.json"}}

    def test_more_ports_than_the_limit_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(VcpkgPlanner, "MAX_PORTS", 0)
        with pytest.raises(InstallRefused, match="more than 0 ports"):
            VcpkgPlanner.closure({"dependencies": ["zlib"]}, Ports.tree({}))

    @pytest.mark.parametrize(("raw", "why"), [(b"{", "not valid JSON"), (b"[]", "not an object")])
    def test_a_port_whose_manifest_is_not_a_json_object_is_refused(
        self, raw: bytes, why: str
    ) -> None:
        with pytest.raises(InstallRefused, match=why):
            VcpkgPlanner.document("zlib", {"ports/zlib/vcpkg.json": raw}.get)

    def test_a_port_without_a_portfile_downloads_nothing(self) -> None:
        plan = VcpkgPlanner.files({"zlib": "1.3"}, {"zlib": {"vcpkg.json"}}, Ports.tree({}))
        assert plan.files == []


class TestReadingAPortfile:
    def test_an_escaped_quote_stays_inside_its_string(self) -> None:
        assert PortfileCalls.read('set(X "a\\"b")') == [("set", ["X", 'a"b'])]

    def test_a_comment_inside_a_call_is_not_read(self) -> None:
        assert PortfileCalls.read("set(X # a comment )\n  value)") == [("set", ["X", "value"])]

    def test_a_call_that_is_never_closed_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match="never closed"):
            PortfileCalls.read("set(X value")


class TestWhatAPortfileMayDownload:
    @pytest.mark.parametrize(
        ("text", "why"),
        [
            (
                f"vcpkg_from_github(OUT_SOURCE_PATH S REPO a/b REF v1 SHA512 {SHA} GITHUB_HOST h)",
                "GITHUB_HOST is not read",
            ),
            (
                f"vcpkg_from_github(OUT_SOURCE_PATH S REPO a/b REF ../x SHA512 {SHA})",
                "names a repository or reference",
            ),
            (
                f"vcpkg_download_distfile(A URLS https://x.test/a FILENAME a SHA512 {SHA} SKIP_SHA512)",
                "SKIP_SHA512 is not held to a hash",
            ),
            (
                f"vcpkg_download_distfile(A URLS http://x.test/a FILENAME a SHA512 {SHA})",
                "no https URL",
            ),
            (
                f"vcpkg_download_distfile(A URLS https://x.test/a SHA512 {SHA})",
                "names no single FILENAME",
            ),
        ],
    )
    def test_a_download_cordon_cannot_hold_to_a_hash_is_refused(self, text: str, why: str) -> None:
        with pytest.raises(InstallRefused, match=why):
            Portfile.sources(text, "demo", "1.0")


class TestThePortsTree:
    def test_a_baseline_that_is_not_a_full_commit_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match="not a full 40-character commit"):
            VcpkgPorts(tmp_path, "abc123")
