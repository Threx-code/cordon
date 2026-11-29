"""Which function bodies an install never reaches (`analysis/python/reachability.py`): commands a
maintainer types by name, decorated and dunder functions, a source that does not parse, and the cap on
how many functions the walk will reason about."""

from __future__ import annotations

import pytest

from cordon_scanner.analysis.python import reachability
from cordon_scanner.analysis.python.reachability import CallReachability


def deferred(sources: dict[str, str]) -> set[tuple[str, int]]:
    return {(path, first) for path, first, _ in CallReachability.deferred_lines(sources, sources)}


SETUP_BY_HAND = """\
import sys
from setuptools import setup, Command

command = sys.argv[-1]


def publish():
    pass


def build_docs():
    pass


def version():
    return "1.0"


class TestCommand(Command):
    def run(self):
        pass


class Clean(Command):
    def run(self):
        pass


if command == "publish":
    publish()
elif sys.argv[1] == "docs":
    build_docs()
else:
    setup(name="p", version=version(), cmdclass={"test": TestCommand, 1: Clean, "clean": Clean.run})
"""


class TestCommandsRunByHand:
    def test_a_branch_a_maintainer_types_is_not_install_time_but_its_else_is(self) -> None:
        lines = deferred({"setup.py": SETUP_BY_HAND})
        assert ("setup.py", 8) in lines  # publish
        assert ("setup.py", 12) in lines  # build_docs
        assert ("setup.py", 16) not in lines  # version, called from the else side
        assert ("setup.py", 21) in lines  # TestCommand.run, registered only under "test"

    def test_a_comparison_with_an_install_command_still_runs(self) -> None:
        source = (
            "import sys\nfrom setuptools import setup\n\n\ndef helper():\n    pass\n\n\n"
            'if sys.argv[-1] == "install":\n    helper()\nsetup(name="p")\n'
        )
        assert ("setup.py", 6) not in deferred({"setup.py": source})

    def test_a_test_that_is_not_a_single_equality_is_not_a_command(self) -> None:
        source = (
            "import sys\n\n\ndef helper():\n    pass\n\n\n"
            'if sys.argv[-1] in ("a", "b"):\n    helper()\n'
        )
        assert ("setup.py", 5) not in deferred({"setup.py": source})


class TestAlwaysReachable:
    def test_decorated_and_dunder_functions_are_never_deferred(self) -> None:
        source = (
            "import functools\n\n\n@functools.cache\ndef cached():\n    pass\n\n\n"
            "class Box:\n    def __enter__(self):\n        return self\n\n    def unused(self):\n        pass\n"
        )
        lines = deferred({"m.py": source})
        assert ("m.py", 6) not in lines
        assert ("m.py", 11) not in lines
        assert ("m.py", 14) in lines

    def test_a_main_guard_names_only_dunder_name_and_main(self) -> None:
        guard = CallReachability.is_main_guard
        import ast

        assert guard(ast.parse('if __name__ == "__main__":\n    pass').body[0])
        assert not guard(ast.parse('if name == "__main__":\n    pass').body[0])
        assert not guard(ast.parse("if ready:\n    pass").body[0])
        assert not guard(ast.parse("x = 1").body[0])


class TestWhatIsNotReasonedAbout:
    def test_a_source_that_does_not_parse_defers_nothing(self) -> None:
        assert deferred({"bad.py": "def broken(:\n"}) == set()

    def test_a_hook_with_no_source_is_skipped(self) -> None:
        assert CallReachability.deferred_lines(["gone.py"], {}) == frozenset()

    def test_past_the_function_cap_nothing_is_deferred(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(reachability, "MAX_FUNCTIONS", 1)
        source = "def a():\n    pass\n\n\ndef b():\n    pass\n"
        assert deferred({"m.py": source}) == set()
