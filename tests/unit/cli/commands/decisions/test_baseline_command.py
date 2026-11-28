"""`baseline`: a missing target is refused, `create` with the default name writes the file beside the
target (in the folder scanned, or beside a scanned file), and an unknown action is refused."""

from __future__ import annotations

import argparse
from pathlib import Path

import pytest

from cordon_scanner.cli.commands.baseline import BaselineCommand
from cordon_scanner.foundation.errors import ConfigError, CordonError


class Baselines:
    """Helpers for test_baseline_command.py: the arguments `baseline` is given."""

    @staticmethod
    def args(
        target: Path, action: str | None, output: str = "cordon-baseline.json"
    ) -> argparse.Namespace:
        return argparse.Namespace(
            target=str(target), policy=None, baseline_command=action, output=output,
            baseline_file="cordon-baseline.json", all_files=False,
        )  # fmt: skip


class TestBaseline:
    def test_a_missing_target_is_refused(self, tmp_path) -> None:
        with pytest.raises(CordonError, match="does not exist"):
            BaselineCommand.run(Baselines.args(tmp_path / "gone", "create"))

    def test_the_default_file_is_written_beside_the_target(self, tmp_path, monkeypatch) -> None:
        monkeypatch.chdir(tmp_path)
        project = tmp_path / "project"
        project.mkdir()
        (project / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")
        BaselineCommand.run(Baselines.args(project / "index.js", None))
        assert (project / "cordon-baseline.json").is_file()
        assert not (tmp_path / "cordon-baseline.json").exists()

    def test_an_unknown_action_is_refused(self, tmp_path) -> None:
        (tmp_path / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")
        with pytest.raises(ConfigError, match="unknown baseline action"):
            BaselineCommand.run(Baselines.args(tmp_path, "merge"))
