"""Code loaded from a file named as data: the extension is read from the literals the path is built
from, through names, joins, `/`, f-strings, `str()`, `Path(...).resolve()` and `with_suffix`, and a
path that ends in a code suffix, or that cannot be read to its end, is not reported."""

from __future__ import annotations

import pytest

from cordon_scanner.analysis.python.pyast import PythonAnalyzer


class Loaded:
    """Helpers for test_data_file_code.py: the data suffixes the analyser reports for a source."""

    @staticmethod
    def suffixes(source: str) -> set[str]:
        return {
            h.detail.rsplit(" ", 1)[-1]
            for h in PythonAnalyzer.analyse(source)
            if h.detail.startswith("code from a data file")
        }


class TestTheSuffixIsReadThroughThePath:
    @pytest.mark.parametrize(
        ("path", "suffix"),
        [
            ('"assets/a.wav"', ".wav"),
            ('os.path.join(HERE, "a.wav")', ".wav"),
            ('HERE + "/a.png"', ".png"),
            ('f"{HERE}/a.txt"', ".txt"),
            ('str(Path(HERE) / "a.dat")', ".dat"),
            ('Path(HERE, "a.wav").resolve()', ".wav"),
            ('Path(HERE).joinpath("a.bin").absolute()', ".bin"),
            ('Path(HERE, "a").with_suffix(".ogg")', ".ogg"),
            ("SOUND", ".wav"),
            ("os.path.join(HERE, FILE)", ".wav"),
        ],
    )
    def test_a_loader_given_a_data_file_is_reported(self, path: str, suffix: str) -> None:
        source = (
            "import os\nimport importlib.util\nfrom pathlib import Path\n"
            'HERE = "pkg"\nFILE = "a.wav"\nSOUND = os.path.join(HERE, "sound.wav")\n'
            f'spec = importlib.util.spec_from_file_location("m", {path})\n'
        )
        assert Loaded.suffixes(source) == {suffix}

    @pytest.mark.parametrize(
        "path",
        [
            '"pkg/m.py"',
            'f"{HERE}/{name}"',
            "A",
            'Path(HERE, "a").with_suffix(".py")',
            '"pkg/a.longsuffix"',
        ],
    )
    def test_a_code_file_or_an_unreadable_path_is_not(self, path: str) -> None:
        source = (
            "import importlib.util\nfrom pathlib import Path\n"
            'HERE = "pkg"\nA = B\nB = C\nC = D\nD = E\nE = F\nF = "x.wav"\n'
            f'spec = importlib.util.spec_from_file_location("m", {path})\n'
        )
        assert Loaded.suffixes(source) == set()


class TestRunningWhatADataFileHolds:
    def test_exec_of_a_text_files_contents_is_reported(self) -> None:
        source = 'from pathlib import Path\nexec(Path("pkg", "notes.txt").read_text())\n'
        assert Loaded.suffixes(source) == {".txt"}
