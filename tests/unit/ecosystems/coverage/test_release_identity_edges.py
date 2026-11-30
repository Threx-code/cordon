"""The edges of reading a release's own name and version, and of the small readers beside them.

A published manifest that is not the shape its ecosystem writes names no release: the reader says
so and the scan carries on, never guessing a name from a broken file.
"""

from __future__ import annotations

import re

import pytest

from cordon_scanner.ecosystems.editors.vscode import VsCodeEcosystem
from cordon_scanner.ecosystems.infra.ansible import AnsibleGalaxyEcosystem
from cordon_scanner.ecosystems.infra.ci_images import CiImages
from cordon_scanner.ecosystems.infra.ci_yaml import CiYaml
from cordon_scanner.ecosystems.install_marks import PrivateMarkReaders
from cordon_scanner.ecosystems.packages.cargo import CargoEcosystem
from cordon_scanner.ecosystems.packages.cocoapods import CocoaPodsEcosystem
from cordon_scanner.ecosystems.packages.conda import CondaEcosystem
from cordon_scanner.ecosystems.packages.npm import NpmEcosystem
from cordon_scanner.ecosystems.packages.nuget import MSBuildTargets
from cordon_scanner.ecosystems.packages.vcpkg import VcpkgEcosystem
from cordon_scanner.foundation.content import FileContent

FOUND = re.match("x", "x")


class TestAManifestThatIsNotAnObjectNamesNoRelease:
    @pytest.mark.parametrize(
        "ecosystem",
        [
            VsCodeEcosystem,
            CocoaPodsEcosystem,
            CondaEcosystem,
            VcpkgEcosystem,
            AnsibleGalaxyEcosystem,
        ],
        ids=lambda e: e.__name__,
    )
    def test_a_list_names_no_release(self, ecosystem: type) -> None:
        assert ecosystem().release_identity("pkg/manifest.json", "[]", FOUND) is None


class TestAGalaxyCollection:
    def test_without_collection_info_it_names_no_release(self) -> None:
        text = '{"other": {}}'
        assert AnsibleGalaxyEcosystem().release_identity("MANIFEST.json", text, FOUND) is None

    def test_with_an_empty_version_it_names_no_release(self) -> None:
        text = '{"collection_info": {"namespace": "acme", "name": "tools", "version": ""}}'
        assert AnsibleGalaxyEcosystem().release_identity("MANIFEST.json", text, FOUND) is None


class TestACrateManifest:
    def test_without_a_package_table_it_names_no_release(self) -> None:
        text = '[workspace]\nmembers = ["a"]\n'
        assert CargoEcosystem().release_identity("demo-1.0.0/Cargo.toml", text, FOUND) is None


class TestTheNpmSecurityPlaceholder:
    def test_a_manifest_that_is_not_json_is_not_the_placeholder(self) -> None:
        assert NpmEcosystem().release_placeholder("0.0.1-security", "{not json") is False


class TestAnMsBuildFile:
    def test_one_that_is_not_readable_xml_is_reported_not_raised(self) -> None:
        raw = b"<Project><Target"
        manifest = MSBuildTargets.parse(
            FileContent(path="Directory.Build.targets", raw=raw, size=len(raw)), "nuget"
        )
        assert manifest.parse_error and "not a readable MSBuild file" in manifest.parse_error


class TestAPackageJsonMark:
    def test_one_that_is_not_json_is_not_marked(self) -> None:
        raw = b'{"name": '
        assert (
            PrivateMarkReaders.package_json(
                FileContent(path="package.json", raw=raw, size=len(raw))
            )
            is False
        )


class TestAnAnchorBlock:
    def test_blank_lines_are_left_out_of_its_entries(self) -> None:
        block = ["image: node", "", "  tag: 20", "script: run"]
        assert CiYaml._children(block, {"script"}) == ["image: node", "  tag: 20"]


class TestImagesInCiFiles:
    @pytest.mark.parametrize("walk", ["_images_key", "_azure_uses", "_plugin_images"])
    def test_a_pipeline_nested_past_the_limit_is_not_walked_further(
        self, monkeypatch: pytest.MonkeyPatch, walk: str
    ) -> None:
        monkeypatch.setattr(CiImages, "MAX_DEPTH", 0)
        node = {"a": {"image": "deep:1", "container": "deep:1", "docker#v5": {"image": "deep:1"}}}
        args = {
            "_images_key": (node, "x", 1),
            "_azure_uses": (node, set(), 1),
            "_plugin_images": (node, 1),
        }
        assert list(getattr(CiImages, walk)(*args[walk])) == []

    def test_an_azure_job_names_its_service_images_but_not_the_declared_ones(self) -> None:
        text = (
            "resources:\n  containers:\n    - container: db\n      image: postgres:16\n"
            "jobs:\n  - job: test\n    container: node:20\n    services:\n      cache: redis:7\n      db: db\n      odd: 3\n"
        )
        found = list(CiImages.azure(text))
        assert ("services cache", "redis:7") in found
        assert ("container", "node:20") in found
        assert all(name != "services db" for name, _ in found)
