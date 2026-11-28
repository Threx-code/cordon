"""A payload carried encoded, written out and made runnable or run: the file is the same file however
its path is spelled at each step (`p`, `str(p)`, `p.resolve()`, `p.absolute()`), a compiled copy of
it is dropped too, and a chmod that sets no execute bit, or a file nothing decoded, is not reported."""

from __future__ import annotations

import ast

import pytest

from cordon_scanner.analysis.python.flows.decoded_drops import DecodedDrops
from cordon_scanner.analysis.python.pyast import PythonAnalyzer


class Dropper:
    """Helpers for test_decoded_drops.py: a file that decodes a blob to `p`, and what is reported."""

    HEAD = (
        "import base64, os, stat, runpy, py_compile\nfrom pathlib import Path\n"
        'data = base64.b64decode("aGVsbG8=")\np = Path("/tmp/x.py")\n'
    )

    @staticmethod
    def found(body: str) -> list[str]:
        return sorted(
            h.detail
            for h in PythonAnalyzer.analyse(Dropper.HEAD + body)
            if "decoded file" in h.detail
        )


class TestOneFileHoweverItIsSpelled:
    @pytest.mark.parametrize(
        "write",
        ["p.write_bytes(data)\n", 'with open(str(p), "wb") as f:\n    f.write(data)\n'],
    )
    @pytest.mark.parametrize(
        "chmod",
        [
            "os.chmod(p, 0o755)\n",
            "os.chmod(str(p), 0o755)\n",
            "os.chmod(p.resolve(), stat.S_IXUSR)\n",
            "p.absolute().chmod(0o700)\n",
        ],
    )
    def test_a_decoded_file_made_runnable(self, write: str, chmod: str) -> None:
        found = Dropper.found(write + chmod)
        assert len(found) == 1 and found[0].endswith("makes a decoded file runnable")

    def test_a_chmod_without_an_execute_bit_is_not_reported(self) -> None:
        body = "p.write_bytes(data)\nos.chmod(p, 0o644)\nos.chmod(p)\np.chmod()\n"
        assert Dropper.found(body) == []

    def test_another_file_beside_it_is_not_the_decoded_file(self) -> None:
        assert Dropper.found('p.write_bytes(data)\nos.chmod(p.with_name("y"), 0o755)\n') == []


class TestACompiledCopy:
    @pytest.mark.parametrize(
        "compiled",
        [
            'py_compile.compile(str(p), "/tmp/x.pyc")\n',
            'py_compile.compile(p, cfile="/tmp/x.pyc")\n',
        ],
    )
    def test_is_dropped_too(self, compiled: str) -> None:
        body = "p.write_bytes(data)\n" + compiled + 'runpy.run_path("/tmp/x.pyc")\n'
        assert Dropper.found(body) == ["runpy.run_path runs a decoded file as code"]

    def test_of_a_file_nothing_decoded_is_not(self) -> None:
        body = 'p.write_bytes(data)\npy_compile.compile("/tmp/o.py", "/tmp/y.pyc")\nrunpy.run_path("/tmp/y.pyc")\n'
        assert Dropper.found(body) == []


class TestModuleNames:
    def test_a_tree_that_is_not_a_module_binds_nothing(self) -> None:
        assert DecodedDrops._module_bound_names(ast.parse("1", mode="eval")) == frozenset()
