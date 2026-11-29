"""Manifest readers on the inputs that are rarely met: files that are not files, text that is not JSON, lines with no key, inputs the readers leave alone."""

from __future__ import annotations

import types
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.detect.base import FileUnit
from cordon_scanner.detect.supply.manifests.confusion import ManifestConfusion
from cordon_scanner.detect.supply.manifests.detector import ManifestDetector
from cordon_scanner.detect.supply.manifests.findings import ManifestFinding
from cordon_scanner.detect.supply.manifests.identity_findings import IdentityFindings
from cordon_scanner.detect.supply.manifests.inline_shapes import InlineShapes
from cordon_scanner.detect.supply.manifests.scripts import ManifestScripts
from cordon_scanner.detect.supply.manifests.source_findings import SourceFindings
from cordon_scanner.detect.supply.manifests.sources import DeclaredSource
from cordon_scanner.foundation.content import FileContent


class Stub:
    @staticmethod
    def unit(text: str, path: str = "package.json") -> Any:
        return types.SimpleNamespace(content=types.SimpleNamespace(text=text), path=path)


class TestInputsTheReadersLeaveAlone:
    def test_a_unit_that_is_not_a_file_is_not_read(self) -> None:
        assert list(ManifestDetector().inspect(object(), None)) == []  # type: ignore[arg-type]

    def test_a_tarball_that_cannot_be_read_has_no_confusion(self, tmp_path: Path) -> None:
        assert ManifestConfusion.check(tmp_path / "missing.tgz") == []

    def test_a_detail_with_no_key_has_no_line(self) -> None:
        assert ManifestFinding._line_of(None, ": nothing") is None  # type: ignore[arg-type]

    @pytest.mark.parametrize("spec", ["file:/etc/passwd", "file:~/x", "/opt/x", "~/x"])
    def test_a_path_that_starts_outside_the_repository_is_outside(self, spec: str) -> None:
        assert DeclaredSource.kind(spec, "a/package.json") == "outside"

    def test_a_package_inside_an_editor_extension_is_not_a_confusion_shape(self) -> None:
        manifest = types.SimpleNamespace(version="999.0.0", ecosystem="npm")
        unit = types.SimpleNamespace(path="x.vsix!extension/package.json")
        assert list(IdentityFindings.confusion_findings(manifest, unit, None)) == []  # type: ignore[arg-type]


class TestInlineShapesOnOddTokens:
    def test_a_source_with_more_tokens_than_the_limit_has_none(self) -> None:
        assert InlineShapes._tokens(" ".join(["x"] * 300)) == []

    def test_a_console_method_it_does_not_know_is_not_console_only(self) -> None:
        assert InlineShapes._console_only_methods(["console", ".", "zzz"]) is False

    def test_a_process_property_it_does_not_know_is_not_console_only(self) -> None:
        assert InlineShapes._console_only_methods(["process", ".", "env"]) is False

    @pytest.mark.parametrize("strings", [[], ["fs"]])
    def test_a_chmod_that_is_not_pairs_is_refused(self, strings: list[str]) -> None:
        assert InlineShapes._chmod_ok(strings) is False

    def test_an_import_guard_with_the_wrong_number_of_strings_is_refused(self) -> None:
        assert InlineShapes._import_ok("", [], ["fs"]) is False


class TestInstallScriptsOnOddCommands:
    def test_a_ruby_script_that_loads_nothing_is_lowered(self) -> None:
        assert ManifestScripts._loads_only_what_was_read("a.rb", "puts 1", None) is True  # type: ignore[arg-type]

    def test_an_empty_one_liner_is_not_inert(self) -> None:
        assert ManifestScripts._prints_only("node -e ''") is False

    def test_a_command_of_only_brackets_is_not_a_build_step(self) -> None:
        assert ManifestScripts._is_safe_lifecycle(" ( ) ") is False

    def test_removing_a_file_of_the_packages_own_modules_is_a_build_step(self) -> None:
        assert ManifestScripts._safe_part("rm -rf node_modules/x", {}, {}, 0) is True

    def test_npm_rebuild_is_a_build_step(self) -> None:
        assert ManifestScripts._safe_part("npm rebuild", {}, {}, 0) is True

    def test_a_url_on_a_registry_host_is_not_a_remote_tarball(self) -> None:
        host = sorted(ManifestScripts._REGISTRY_HOSTS)[0]
        ctx = types.SimpleNamespace(package_distribution=True)
        found = ManifestScripts._remote_tarball(
            f"https://{host}/x/-/x-1.tgz",
            "x.tgz!package/package.json",
            ctx,  # type: ignore[arg-type]
            False,
        )
        assert found is None

    def test_a_package_json_that_is_not_an_object_declares_nothing(self) -> None:
        assert ManifestScripts.npm_scripts(Stub.unit("[]")) == ({}, {})

    def test_a_package_json_that_is_not_json_is_not_unpublishable(self) -> None:
        assert ManifestScripts.unpublishable(Stub.unit("{")) is False


class TestSourceFindingsOnOddFiles:
    @staticmethod
    def file(path: str, text: str) -> FileUnit:
        return FileUnit(content=FileContent.from_bytes(path, text.encode()))

    def test_a_wrapper_with_a_checksum_is_not_reported(self) -> None:
        unit = self.file(
            ".mvn/wrapper/maven-wrapper.properties",
            "distributionUrl=https://x.example/m.zip\ndistributionSha256Sum=abc\n",
        )
        assert list(SourceFindings.wrapper_findings(unit, None)) == []  # type: ignore[arg-type]

    def test_a_requirements_file_that_is_not_yaml_names_no_repository(self) -> None:
        unit = self.file("chart/requirements.yaml", "a: [unclosed\n")
        manifest = types.SimpleNamespace(ecosystem="npm", dependencies=())
        found = SourceFindings._helm_repository_findings(manifest, unit, None)  # type: ignore[arg-type]
        assert list(found) == []

    def test_a_loopback_source_over_http_is_not_reported(self) -> None:
        manifest = types.SimpleNamespace(sources=["http://localhost:8080/repo"])
        assert list(SourceFindings._cleartext_findings(manifest, None, None)) == []  # type: ignore[arg-type]

    def test_a_remote_add_in_a_dockerfile_is_left_to_the_dockerfile_rule(self) -> None:
        ecosystem = sorted(SourceFindings.APPLIES_TO["_dockerfile_add"])[0]
        manifest = types.SimpleNamespace(ecosystem=ecosystem)
        declared = types.SimpleNamespace(
            is_non_registry=True, spec="https://x.example/a.tgz", field_name="ADD (line 3)"
        )
        unit = types.SimpleNamespace(path="Dockerfile")
        found = SourceFindings._declared_source_findings(None, declared, None, manifest, unit)  # type: ignore[arg-type]
        assert list(found) == []

    def test_a_clone_from_a_self_hosted_gitlab_is_not_an_unknown_host(self) -> None:
        ctx = types.SimpleNamespace(package_distribution=False)
        declared = types.SimpleNamespace(
            field_name="x", alias=None, name="dep", spec="git+ssh://gitlab.example.com/a/b"
        )
        unit = types.SimpleNamespace(path="package.json")
        assert list(SourceFindings._unknown_host_findings(ctx, declared, unit)) == []  # type: ignore[arg-type]


class TestPruningTheOwnModules:
    def test_removing_files_by_a_glob_inside_node_modules_is_a_build_step(self) -> None:
        assert ManifestScripts._safe_part("rm -rf node_modules/*/test", {}, {}, 0) is True
