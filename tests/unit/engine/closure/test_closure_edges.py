"""Import closures at their edges: a chain of imports past the depth limit, a second reading of a file whose name cannot be a module,
and a startup closure whose files do not parse."""

from __future__ import annotations

from cordon_scanner.engine.closure import MAX_DEPTH, ImportClosure, StartupClosure
from cordon_scanner.foundation.paths import ContainerPaths


class TestAChainOfImports:
    def test_files_past_the_depth_limit_are_not_followed(self) -> None:
        sources = {f"a{i}.py": f"import a{i + 1}" for i in range(MAX_DEPTH + 3)}
        sources[f"a{MAX_DEPTH + 3}.py"] = ""
        reached = ImportClosure.resolve({"a0.py"}, sources)
        assert "a1.py" in reached
        assert f"a{MAX_DEPTH + 3}.py" not in reached


class TestSecondReadings:
    def test_a_file_whose_stem_is_not_a_name_is_no_module(self) -> None:
        reading = ContainerPaths.reading("pkg/1bad.js", "javascript")
        assert ImportClosure.hidden_modules([reading]) == {}


class TestAStartupThatDoesNotParse:
    def test_a_file_that_does_not_parse_defers_nothing(self) -> None:
        sources = {"a.py": "def broken(:\n", "b.py": "x = 1\n"}
        assert (
            StartupClosure._through_instances(["a.py", "b.py"], sources, frozenset()) == frozenset()
        )
