"""What the `scan` flags turn into: the overrides, the configuration and the refusals (`cli/commands/scan/command.py`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cli.commands.scan.command import ScanCommand
from cordon_scanner.cli.main import CommandLine
from cordon_scanner.cli.parser import CommandParser
from cordon_scanner.foundation.errors import ConfigError, CordonError
from cordon_scanner.foundation.models import Confidence, RedactionMode


class _Base:
    @staticmethod
    def parse(tmp_path: Path, *flags: str) -> object:
        return CommandParser.build().parse_args(["scan", *flags, str(tmp_path)])

    @pytest.fixture(autouse=True)
    def _clean_environment(self, monkeypatch: pytest.MonkeyPatch) -> None:
        for name in ("CORDON_OFFLINE", "CORDON_CLAMAV", "CORDON_REGISTRY_TOKENS"):
            monkeypatch.delenv(name, raising=False)


class TestTarget(_Base):
    def test_verify_secrets_without_online_is_refused_before_anything_is_read(
        self, tmp_path: Path
    ) -> None:
        with pytest.raises(ConfigError, match="--verify-secrets sends each found credential"):
            ScanCommand._target(self.parse(tmp_path, "--verify-secrets"))

    def test_a_target_that_does_not_exist_is_refused_with_a_hint(self, tmp_path: Path) -> None:
        args = CommandParser.build().parse_args(["scan", str(tmp_path / "nope")])
        with pytest.raises(CordonError, match="target does not exist"):
            ScanCommand._target(args)

    def test_host_reads_a_filesystem_root_so_a_file_is_refused(self, tmp_path: Path) -> None:
        target = tmp_path / "f.txt"
        target.write_text("x", encoding="utf-8")
        args = CommandParser.build().parse_args(["scan", "--host", str(target)])
        with pytest.raises(ConfigError, match="is not a directory"):
            ScanCommand._target(args)


class TestOverrides(_Base):
    def test_each_flag_becomes_the_setting_it_names(self, tmp_path: Path) -> None:
        args = self.parse(
            tmp_path,
            "--confidence",
            "high",
            "--evidence",
            "hash_only",
            "--rules",
            "pack.yaml",
            "--reachability",
            "--no-expand",
            "--clamav",
            "/run/clamd.sock",
            "--keyring",
            "keys.gpg",
            "--rule-module-data",
            "mod=data.json",
            "--judge",
            "local",
            "--judge-blocks",
            "--judge-max-calls",
            "0",
        )
        overrides = ScanCommand._overrides(args)
        assert overrides["confidence_threshold"] is Confidence.parse("high")
        assert overrides["evidence"] is RedactionMode("hash_only")
        assert overrides["extra_rule_paths"] == ("pack.yaml",)
        assert overrides["reachability"] is True
        assert overrides["expand_archives"] is False
        assert overrides["clamav"] == "/run/clamd.sock"
        assert overrides["keyrings"] == ("keys.gpg",)
        assert overrides["rule_module_data"] == (("mod", "data.json"),)
        assert overrides["judge"] == "local"
        assert overrides["judge_blocks"] is True
        assert overrides["judge_max_calls"] == 1

    def test_a_rule_module_data_without_a_file_is_refused_by_name(self, tmp_path: Path) -> None:
        args = self.parse(tmp_path, "--rule-module-data", "mod")
        with pytest.raises(ConfigError, match="MODULE=FILE, not 'mod'"):
            ScanCommand._overrides(args)

    def test_a_confidence_level_that_does_not_exist_is_a_config_error_not_a_crash(
        self, tmp_path: Path
    ) -> None:
        with pytest.raises(ConfigError):
            ScanCommand._overrides(self.parse(tmp_path, "--confidence", "certain-ish"))

    def test_a_registry_token_that_is_not_a_variable_name_is_refused(self, tmp_path: Path) -> None:
        args = self.parse(
            tmp_path, "--registry-token", "https://registry.example.invalid=not a name"
        )
        with pytest.raises(ConfigError):
            ScanCommand._overrides(args)


class TestConfigure(_Base):
    def test_a_cache_directory_and_the_hardening_switch_reach_the_configuration(
        self, tmp_path: Path
    ) -> None:
        args = self.parse(tmp_path, "--cache-dir", str(tmp_path / "cache"), "--hardening")
        config, _ = ScanCommand._configure(args, tmp_path, ScanCommand._overrides(args))
        assert str(config.cache_dir) == str(tmp_path / "cache")
        assert config.policy.hardening is True

    def test_a_fail_on_level_that_does_not_exist_is_named_as_the_flag(self, tmp_path: Path) -> None:
        args = self.parse(tmp_path, "--fail-on", "extreme")
        with pytest.raises(ConfigError, match="--fail-on:"):
            ScanCommand._configure(args, tmp_path, ScanCommand._overrides(args))

    def test_the_cloud_policy_flag_and_a_policy_file_cannot_both_name_the_policy(
        self, tmp_path: Path
    ) -> None:
        policy = tmp_path / "policy.yaml"
        policy.write_text("version: 1\n", encoding="utf-8")
        args = self.parse(tmp_path, "--cloud-policy", "--policy", str(policy))
        with pytest.raises(ConfigError, match="both name the organisation policy"):
            ScanCommand._configure(args, tmp_path, {})


class _Tree:
    @staticmethod
    def tree(tmp_path: Path) -> Path:
        root = tmp_path / "project"
        (root / "src").mkdir(parents=True)
        (root / "src" / "app.py").write_text("print('hello')\n", encoding="utf-8")
        (root / "README.md").write_text("# project\n", encoding="utf-8")
        return root

    @staticmethod
    def scan(*argv: str) -> int:
        return CommandLine.main(
            ["scan", *argv, "--offline", "--no-color", "-q", "--format", "json"]
        )


class TestSelection(_Tree):
    def test_a_progress_line_is_drawn_when_asked_for(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = self.tree(tmp_path)
        assert (
            CommandLine.main(["scan", str(root), "--offline", "--no-color", "--progress", "always"])
            == 0
        )
        assert capsys.readouterr().err

    def test_include_restricts_the_scan_to_matching_paths(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = self.tree(tmp_path)
        assert self.scan(str(root), "--include", "src/*") == 0
        assert json.loads(capsys.readouterr().out)["stats"]["files_scanned"] == 1
        assert self.scan(str(root)) == 0
        assert json.loads(capsys.readouterr().out)["stats"]["files_scanned"] == 2

    def test_only_and_never_detectors_are_honoured(self, tmp_path: Path) -> None:
        root = self.tree(tmp_path)
        assert self.scan(str(root), "--detector", "secrets") == 0
        assert self.scan(str(root), "--no-detector", "secrets") == 0

    def test_an_organisations_advisory_database_replaces_the_bundled_one(
        self, tmp_path: Path
    ) -> None:
        root = self.tree(tmp_path)
        database = tmp_path / "advisories.json"
        database.write_text("[]", encoding="utf-8")
        assert self.scan(str(root), "--advisories", str(database)) == 0
        assert self.scan(str(root), "--detector", "secrets", "--advisories", str(database)) == 0

    def test_host_reads_the_target_as_an_installed_systems_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner import Scanner

        seen: list[Any] = []
        real = Scanner.scan

        def scan_host(self: Any, target: Any, home: Any) -> Any:
            seen.append((Path(target).name, home))
            return real(self, target)

        monkeypatch.setattr(Scanner, "scan_host", scan_host, raising=False)
        root = self.tree(tmp_path)
        assert self.scan(str(root), "--host") == 0
        assert seen == [("project", None)]
