"""The egg-info a snapshot's registration reads is written from its own pyproject.toml, wherever the version is kept: a static
version, a setuptools dynamic attribute, or Cordon's own build backend's version file."""

from __future__ import annotations

from pathlib import Path

import pytest
from bench.proof.egginfo import EggInfo

BASE = """[project]
name = "cordon-scanner"
{version}
[project.scripts]
cordon-scanner = "cordon_scanner.cli:main"
[project.entry-points."cordon.detectors"]
b = "pkg.b:B"
a = "pkg.a:A"
"""


class Snapshots:
    @staticmethod
    def static(root: Path) -> Path:
        (root / "pyproject.toml").write_text(
            BASE.format(version='version = "0.5.1"'), encoding="utf-8"
        )
        return root

    @staticmethod
    def setuptools(root: Path) -> Path:
        (root / "src" / "cordon_scanner").mkdir(parents=True)
        (root / "src" / "cordon_scanner" / "version.py").write_text(
            '__version__: str = "0.6.3"\n', encoding="utf-8"
        )
        text = BASE.format(version='dynamic = ["version"]')
        text += (
            '[tool.setuptools.dynamic]\nversion = {attr = "cordon_scanner.version.__version__"}\n'
        )
        (root / "pyproject.toml").write_text(text, encoding="utf-8")
        return root

    @staticmethod
    def own_backend(root: Path) -> Path:
        (root / "src" / "cordon_scanner").mkdir(parents=True)
        (root / "src" / "cordon_scanner" / "version.py").write_text(
            "__version__ = '0.7.0'\n", encoding="utf-8"
        )
        text = (
            BASE.format(version="")
            + '[tool.cordon-build]\nversion-file = "src/cordon_scanner/version.py"\n'
        )
        (root / "pyproject.toml").write_text(text, encoding="utf-8")
        return root


class TestTheVersion:
    @pytest.mark.parametrize(
        ("made", "expected"),
        [("static", "0.5.1"), ("setuptools", "0.6.3"), ("own_backend", "0.7.0")],
    )
    def test_it_is_read_where_the_snapshot_keeps_it(
        self, tmp_path: Path, made: str, expected: str
    ) -> None:
        root = getattr(Snapshots, made)(tmp_path)
        name, version, _ = EggInfo.write(root)
        assert (name, version) == ("cordon-scanner", expected)
        assert f"Version: {expected}\n" in (
            root / "src/cordon_scanner.egg-info/PKG-INFO"
        ).read_text(encoding="utf-8")

    def test_a_version_file_with_no_version_in_it_is_an_error_not_a_guess(
        self, tmp_path: Path
    ) -> None:
        root = Snapshots.own_backend(tmp_path)
        (root / "src" / "cordon_scanner" / "version.py").write_text(
            "NOTHING = 1\n", encoding="utf-8"
        )
        with pytest.raises(ValueError, match="no version"):
            EggInfo.write(root)


class TestTheEntryPoints:
    def test_every_group_is_written_sorted_with_the_scripts_as_console_scripts(
        self, tmp_path: Path
    ) -> None:
        root = Snapshots.static(tmp_path)
        _, _, groups = EggInfo.write(root)
        assert groups == ["console_scripts", "cordon.detectors"]
        text = (root / "src/cordon_scanner.egg-info/entry_points.txt").read_text(encoding="utf-8")
        assert text == (
            "[console_scripts]\ncordon-scanner = cordon_scanner.cli:main\n\n"
            "[cordon.detectors]\na = pkg.a:A\nb = pkg.b:B\n"
        )
        assert (root / "src/cordon_scanner.egg-info/top_level.txt").read_text(
            encoding="utf-8"
        ) == "cordon_scanner\n"

    def test_the_command_prints_one_line_and_refuses_the_wrong_arguments(
        self, tmp_path: Path, capsys
    ) -> None:
        assert EggInfo.main([str(Snapshots.static(tmp_path))]) == 0
        assert capsys.readouterr().out.startswith("egg-info cordon-scanner 0.5.1 entry groups")
        assert EggInfo.main([]) == 2
