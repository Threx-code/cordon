"""`sbom`: no action is a usage error, an unknown one and a missing target are refused, and the root
component is the shallowest manifest that names itself; an ecosystem no adapter reads, a manifest
that cannot be loaded or parsed, or one with no name contributes nothing."""

from __future__ import annotations

import argparse
from types import SimpleNamespace

import pytest

from cordon_scanner.cli.commands.sbom import SbomCommand
from cordon_scanner.ecosystems.registry import EcosystemRegistry
from cordon_scanner.foundation.errors import ConfigError, CordonError, ExitCode


class Projects:
    """Helpers for test_sbom_command.py: a scan result holding the given projects."""

    @staticmethod
    def result(*projects: tuple[str, str, tuple[str, ...]]) -> object:
        return SimpleNamespace(
            repository=SimpleNamespace(
                projects=[SimpleNamespace(path=p, ecosystem=e, manifests=m) for p, e, m in projects]
            )
        )


class TestTheAction:
    def test_no_action_is_a_usage_error(self, capsys) -> None:
        assert SbomCommand.run(argparse.Namespace()) == int(ExitCode.CONFIG_ERROR)
        assert "sbom needs generate" in capsys.readouterr().err

    def test_an_unknown_action_is_refused(self) -> None:
        with pytest.raises(ConfigError, match="unknown sbom action"):
            SbomCommand.run(argparse.Namespace(sbom_command="merge"))

    def test_a_missing_target_is_refused(self, tmp_path) -> None:
        with pytest.raises(CordonError, match="does not exist"):
            SbomCommand.run(
                argparse.Namespace(sbom_command="generate", target=str(tmp_path / "gone"))
            )


class TestTheRootComponent:
    def test_the_shallowest_named_manifest_wins(self, tmp_path) -> None:
        (tmp_path / "sub").mkdir()
        (tmp_path / "package.json").write_text(
            '{"name": "top", "version": "2.0.0"}', encoding="utf-8"
        )
        (tmp_path / "sub" / "package.json").write_text(
            '{"name": "deep", "version": "1.0.0"}', encoding="utf-8"
        )
        result = Projects.result(
            ("sub", "npm", ("sub/package.json",)), (".", "npm", ("package.json",))
        )
        assert SbomCommand._root_component(result, tmp_path) == ("top", "2.0.0")

    def test_what_cannot_name_the_target_names_nothing(self, tmp_path, monkeypatch) -> None:
        (tmp_path / "package.json").write_text('{"version": "1.0.0"}', encoding="utf-8")
        (tmp_path / "broken.json").write_text("{}", encoding="utf-8")
        npm = EcosystemRegistry.get("npm")
        assert npm is not None
        real = type(npm).parse_manifest

        def parse(self, content):
            if content.path == "broken.json":
                raise ValueError("damaged")
            return real(self, content)

        monkeypatch.setattr(type(npm), "parse_manifest", parse)
        result = Projects.result(
            (".", "no-such-ecosystem", ("x",)),
            (".", "npm", ("missing.json", "broken.json", "package.json")),
        )
        assert SbomCommand._root_component(result, tmp_path) == (None, None)
