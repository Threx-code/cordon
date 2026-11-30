"""The wheel check names every data file and module of the snapshot that the built wheel lacks, and only those."""

from __future__ import annotations

import zipfile
from pathlib import Path

from bench.proof.wheelcheck import WheelCheck


class Snapshot:
    @staticmethod
    def made(root: Path) -> Path:
        package = root / "src" / "cordon_scanner"
        (package / "rules" / "yara" / "upstream").mkdir(parents=True)
        (package / "__init__.py").write_text("", encoding="utf-8")
        (package / "engine.py").write_text("", encoding="utf-8")
        (package / "data.json").write_text("{}", encoding="utf-8")
        (package / "rules" / "yara" / "cordon-builtin.yar").write_text("", encoding="utf-8")
        (package / "rules" / "yara" / "upstream" / "third-party.yar").write_text(
            "", encoding="utf-8"
        )
        (package / "__pycache__").mkdir()
        (package / "__pycache__" / "engine.cpython-312.pyc").write_bytes(b"")
        return root

    @staticmethod
    def wheel(path: Path, names: list[str]) -> Path:
        with zipfile.ZipFile(path, "w") as archive:
            for name in names:
                archive.writestr(name, "")
        return path


ALL = [
    "cordon_scanner/__init__.py",
    "cordon_scanner/engine.py",
    "cordon_scanner/data.json",
    "cordon_scanner/rules/yara/cordon-builtin.yar",
]


class TestTheWheel:
    def test_a_wheel_with_everything_is_complete_and_the_upstream_yara_sources_stay_out_of_it(
        self, tmp_path: Path
    ) -> None:
        root = Snapshot.made(tmp_path / "snap")
        wheel = Snapshot.wheel(tmp_path / "a.whl", ALL)
        lost_data, lost_modules, data, modules = WheelCheck.missing(root, wheel)
        assert (lost_data, lost_modules, data, modules) == ([], [], 3, 2)

    def test_a_missing_data_file_and_a_missing_module_are_each_named(self, tmp_path: Path) -> None:
        root = Snapshot.made(tmp_path / "snap")
        wheel = Snapshot.wheel(
            tmp_path / "a.whl", ["cordon_scanner/__init__.py", "cordon_scanner/data.json"]
        )
        lost_data, lost_modules, _, _ = WheelCheck.missing(root, wheel)
        assert lost_data == ["cordon_scanner/rules/yara/cordon-builtin.yar"]
        assert lost_modules == ["cordon_scanner/engine.py"]

    def test_the_command_exits_one_when_something_is_missing_and_zero_when_nothing_is(
        self, tmp_path: Path, capsys
    ) -> None:
        root = Snapshot.made(tmp_path / "snap")
        assert WheelCheck.main([str(root), str(Snapshot.wheel(tmp_path / "ok.whl", ALL))]) == 0
        assert "missing 0" in capsys.readouterr().out
        assert WheelCheck.main([str(root), str(Snapshot.wheel(tmp_path / "bad.whl", ALL[:2]))]) == 1
        assert "MISSING cordon_scanner/data.json" in capsys.readouterr().out

    def test_with_the_wrong_number_of_arguments_it_says_how_it_is_used(self, capsys) -> None:
        assert WheelCheck.main(["one"]) == 2
        assert "SNAPSHOT_DIR WHEEL" in capsys.readouterr().out
