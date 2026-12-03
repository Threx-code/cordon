"""What importing a package runs, through the import forms and call shapes that are rarely met: aliases, star imports, classes called on a class, `super()`, runners handed methods, and an excepthook (`analysis/python/reachability.py`)."""

from __future__ import annotations

from cordon_scanner.analysis.python.reachability import LoadReach


class _Kit:
    @staticmethod
    def deferred(files: dict[str, str], *, without_main: bool = False) -> dict[str, set[int]]:
        """Per file, the first line of each function body that importing the package never runs."""
        found = LoadReach.deferred_lines(list(files), files, without_main=without_main)
        out: dict[str, set[int]] = {}
        for path, first, _last in found:
            out.setdefault(path, set()).add(first)
        return out


class TestBindings:
    def test_a_module_imported_under_an_alias_is_followed_by_that_alias(self) -> None:
        files = {
            "p-1/pkg/__init__.py": "import pkg.core as c\nc.boot()\n",
            "p-1/pkg/core.py": "def boot():\n    pass\ndef idle():\n    pass\n",
        }
        assert _Kit.deferred(files) == {"p-1/pkg/core.py": {4}}

    def test_a_star_import_brings_the_functions_of_the_module_it_names(self) -> None:
        files = {
            "p-1/pkg/__init__.py": "from pkg.core import *\nboot()\n",
            "p-1/pkg/core.py": "def boot():\n    pass\ndef idle():\n    pass\n",
        }
        assert _Kit.deferred(files) == {"p-1/pkg/core.py": {4}}

    def test_a_name_bound_by_an_import_of_something_that_is_not_a_module_binds_nothing(
        self,
    ) -> None:
        files = {
            "p-1/pkg/__init__.py": "from pkg.core import thing\nthing.run()\n",
            "p-1/pkg/core.py": "thing = object()\ndef idle():\n    pass\n",
        }
        assert _Kit.deferred(files) == {"p-1/pkg/core.py": {3}}


class TestCalls:
    def test_a_method_called_on_a_class_and_on_a_super_call_is_reached(self) -> None:
        files = {
            "p-1/pkg/__init__.py": (
                "class Base:\n    def make(self):\n        pass\n"
                "class Child(Base):\n    def make(self):\n        super().make()\n"
                "Child.make(None)\n"
            ),
        }
        assert _Kit.deferred(files) == {}

    def test_a_method_called_on_a_name_that_is_not_a_class_is_not_resolved(self) -> None:
        files = {
            "p-1/pkg/__init__.py": "def f():\n    pass\nf.attr()\n",
        }
        assert _Kit.deferred(files) == {"p-1/pkg/__init__.py": {2}}

    def test_a_call_through_a_subscript_or_a_lambda_goes_nowhere(self) -> None:
        files = {
            "p-1/pkg/__init__.py": "def f():\n    pass\ntable = [f]\ntable[0]()\n(lambda: f())()\n",
        }
        assert _Kit.deferred(files) == {"p-1/pkg/__init__.py": {2}}


class TestRunners:
    def test_a_method_or_a_module_function_handed_to_a_runner_runs(self) -> None:
        files = {
            "p-1/pkg/__init__.py": (
                "import atexit\nimport threading\nfrom pkg import worker\n"
                "class Job:\n    def __init__(self):\n        atexit.register(self.stop)\n"
                "    def stop(self):\n        pass\n"
                "Job()\nthreading.Thread(target=worker.run).start()\n"
            ),
            "p-1/pkg/worker.py": "def run():\n    pass\ndef idle():\n    pass\n",
        }
        assert _Kit.deferred(files) == {"p-1/pkg/worker.py": {4}}

    def test_an_excepthook_assigned_a_function_runs_it_and_a_definition_dunder_runs_on_import(
        self,
    ) -> None:
        files = {
            "p-1/pkg/__init__.py": (
                "import sys\ndef hook(*a):\n    pass\nsys.excepthook = hook\n"
                "class Meta:\n    def __init_subclass__(cls):\n        pass\n"
            ),
        }
        assert _Kit.deferred(files) == {}


class TestPackagesThatCannotBeRead:
    def test_a_path_with_no_source_and_one_that_does_not_parse_defer_nothing_and_stop_nothing(
        self,
    ) -> None:
        files = {
            "p-1/pkg/__init__.py": "def f():\n    pass\nf()\n",
            "p-1/pkg/broken.py": "def (:\n",
        }
        found = LoadReach.deferred_lines([*files, "p-1/pkg/missing.py"], files)
        assert found == frozenset()

    def test_a_name_followed_through_more_than_eight_star_imports_is_given_up_on(self) -> None:
        files = {f"p-1/pkg/m{i}.py": f"from pkg.m{i + 1} import *\n" for i in range(10)}
        files["p-1/pkg/m10.py"] = "def deep():\n    pass\n"
        files["p-1/pkg/__init__.py"] = "from pkg.m0 import *\ndeep()\n"
        assert "p-1/pkg/m10.py" in _Kit.deferred(files)

    def test_main_is_not_a_root_when_asked_for_the_import_only_view(self) -> None:
        files = {
            "p-1/pkg/__init__.py": "def idle():\n    pass\n",
            "p-1/pkg/__main__.py": "from pkg import idle\nidle()\n",
        }
        assert _Kit.deferred(files) == {}
        assert _Kit.deferred(files, without_main=True) == {"p-1/pkg/__init__.py": {2}}
