"""No test is skipped for the platform it runs on.

A test that cannot run on Windows or macOS asserts what that platform does instead (its own contract, or the product's seam for it
simulated), so every platform runs every test. A `skipif` or a `skip` whose condition reads `os.name` or `sys.platform` is the gap
this closes. The files are read as syntax, so how a call is laid out over lines does not hide one.
"""

from __future__ import annotations

import ast
from pathlib import Path

from support import ROOT

PLATFORM_READS = frozenset(
    {("os", "name"), ("sys", "platform"), ("platform", "system"), ("os", "uname")}
)
SKIPS = frozenset({"skipif", "skip", "importorskip"})


class PlatformSkips:
    @staticmethod
    def reads_platform(node: ast.AST) -> bool:
        return any(
            isinstance(part, ast.Attribute)
            and isinstance(part.value, ast.Name)
            and (part.value.id, part.attr) in PLATFORM_READS
            for part in ast.walk(node)
        )

    @staticmethod
    def called(node: ast.Call) -> str:
        function = node.func
        return function.attr if isinstance(function, ast.Attribute) else getattr(function, "id", "")

    @staticmethod
    def in_file(path: Path, source: str) -> list[int]:
        """The lines of a skip whose condition reads the platform: a `skipif`/`skip` call with it in an argument, or a `skip` call
        inside an `if` that tests it."""
        tree = ast.parse(source)
        found: list[int] = []
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and PlatformSkips.called(node) in SKIPS
                and any(PlatformSkips.reads_platform(arg) for arg in [*node.args, *node.keywords])
            ):
                found.append(node.lineno)
            if isinstance(node, ast.If) and PlatformSkips.reads_platform(node.test):
                found.extend(
                    inner.lineno
                    for statement in node.body
                    for inner in ast.walk(statement)
                    if isinstance(inner, ast.Call) and PlatformSkips.called(inner) in {"skip"}
                )
        return found

    @staticmethod
    def everywhere() -> dict[str, list[int]]:
        own = ROOT / "tests" / "unit" / "repository" / "boundary" / "test_no_platform_skips.py"
        out: dict[str, list[int]] = {}
        for path in sorted((ROOT / "tests").rglob("*.py")):
            if path == own:
                continue
            lines = PlatformSkips.in_file(path, path.read_text(encoding="utf-8"))
            if lines:
                out[path.relative_to(ROOT).as_posix()] = sorted(set(lines))
        return out


class TestNoTestIsSkippedForItsPlatform:
    def test_no_skip_reads_the_platform(self) -> None:
        assert not PlatformSkips.everywhere(), (
            "assert what this platform does instead of skipping: " + str(PlatformSkips.everywhere())
        )

    def test_the_check_sees_each_layout_of_a_skip(self) -> None:
        one_line = "import pytest, os\n@pytest.mark.skipif(os.name == 'nt', reason='x')\ndef test_a(): pass\n"
        many_lines = "import pytest, sys\n@pytest.mark.skipif(\n    sys.platform\n    == 'win32',\n    reason='x',\n)\ndef test_a(): pass\n"
        inside = "import pytest, sys\ndef test_a():\n    if sys.platform == 'darwin':\n        pytest.skip('x')\n"
        quiet = "import pytest\n@pytest.mark.skipif(not Probes.symlinks_work(), reason='x')\ndef test_a(): pass\n"
        found = PlatformSkips.in_file
        assert found(Path("a.py"), one_line)
        assert found(Path("a.py"), many_lines)
        assert found(Path("a.py"), inside)
        assert not found(Path("a.py"), quiet)
