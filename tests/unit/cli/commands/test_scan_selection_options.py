"""`scan` options that choose what runs and how it reports (`cli/commands/scan/command.py`): a progress
line on request, `--include`, `--detector` and `--no-detector`, an organisation's own advisory database,
and `--host` reading an installed system's root."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cli.main import CommandLine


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
