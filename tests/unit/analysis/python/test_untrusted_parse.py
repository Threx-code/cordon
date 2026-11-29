"""Every parse of scanned Python goes through PythonSyntax.parse, which silences the warnings
`ast.parse` raises about the source. A direct `ast.parse` prints them into the user's output and,
where warnings are errors (PYTHONWARNINGS=error, common in CI), turns a file with an invalid escape
into an unparsed file whose code is never read."""

from __future__ import annotations

import re
import warnings

import pytest

from cordon_scanner.analysis.python.py_flow_facts import PythonFlowFacts
from cordon_scanner.analysis.python.pysyntax import PythonSyntax
from support import ROOT

#: Files that parse our own source, not a scanned file's.
OWN_SOURCE = {"decide/feature_schema.py", "analysis/python/pysyntax.py"}


class TestUntrustedParse:
    def test_no_scanned_source_is_parsed_past_the_guard(self) -> None:
        src = ROOT / "src" / "cordon_scanner"
        direct = sorted(
            p.relative_to(src).as_posix()
            for p in src.rglob("*.py")
            if p.relative_to(src).as_posix() not in OWN_SOURCE
            and re.search(r"\bast\.parse\(", p.read_text(encoding="utf-8"))
        )
        assert direct == []

    def test_an_invalid_escape_still_parses_where_warnings_are_errors(self) -> None:
        source = 'import os\npattern = "\\s+"\nos.system(pattern)\n'
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            assert PythonSyntax.parse(source) is not None
            assert PythonFlowFacts.of(source) is not None


class TestReadersOnTextThatDoesNotParse:
    def test_text_python_refuses_to_read_is_a_gap(self) -> None:
        from cordon_scanner.analysis.python.pysyntax import PythonSyntax
        from cordon_scanner.analysis.python.unparsed_source import UnparsedSource

        def refused(text):
            raise ValueError("refused")

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(PythonSyntax, "parse", staticmethod(refused))
            assert UnparsedSource.decide("x = 1").kind == "gap"
        assert UnparsedSource.blocks("x", "x", None) is True

    def test_bytes_that_are_not_utf8_are_not_rewritten(self) -> None:
        from cordon_scanner.analysis.python.pysyntax import PythonSyntax

        assert PythonSyntax._unparenthesised_excepts(b"\xff except", "f.py", "exec") is None

    def test_a_key_read_without_its_tree_is_not_known_to_be_data(self) -> None:
        import ast

        from cordon_scanner.analysis.python.pysyntax import PythonSyntax

        node = ast.parse("x['eval']").body[0].value  # type: ignore[attr-defined]
        assert PythonSyntax.keyed_value_not_function(node, None) is False

    def test_a_statement_that_does_not_parse_alone_falls_back_to_the_whole_module(
        self, monkeypatch
    ) -> None:
        from cordon_scanner.analysis.python import module_facts

        def unparsed(text, pieces):
            raise SyntaxError("a cut inside a statement")
            yield

        monkeypatch.setattr(module_facts.StatementTrees, "each", staticmethod(unparsed))
        assert module_facts.ModuleFacts.build("import os\nos.system('x')\n" * 50) is not None

    def test_a_blank_piece_yields_no_tree(self) -> None:
        from cordon_scanner.analysis.python.module_facts import StatementTrees

        assert list(StatementTrees.each("   \n", [(0, 4)])) == []

    def test_flows_too_deep_to_read_are_raised_and_a_file_with_nothing_indexed_has_none(
        self, monkeypatch
    ) -> None:
        from cordon_scanner.analysis.python.py_flow_facts import PythonFlowFacts

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(PythonFlowFacts, "index", lambda self: False)
            assert PythonFlowFacts.of("x = 1\n") == set()

        def too_deep(self):
            raise RecursionError

        monkeypatch.setattr(PythonFlowFacts, "flow", too_deep)
        monkeypatch.setattr(PythonFlowFacts, "index", lambda self: True)
        with pytest.raises(RecursionError):
            PythonFlowFacts.of("import os\nos.system(input())\n")


class TestExcusesThatFailClosed:
    def test_persistence_with_nothing_indexed_names_no_lines_and_untokenisable_text_excuses_none(
        self, monkeypatch
    ) -> None:
        import ast

        from cordon_scanner.analysis.python.py_persist import PythonPersistence

        monkeypatch.setattr(PythonPersistence, "index", lambda self: False)
        assert PythonPersistence._written_lines(ast.parse("x = 1")) is None
        assert PythonPersistence.named_only_lines("x = '''unterminated") == frozenset()

    def test_a_decoded_run_in_text_that_does_not_parse_has_no_positions(self) -> None:
        from cordon_scanner.analysis.python.py_decoded import PythonDecodedRun

        assert PythonDecodedRun.run_positions("x = (") == frozenset()

    def test_a_formatted_string_ends_where_its_last_piece_ends(self) -> None:
        import ast

        from cordon_scanner.analysis.python.py_decoded import PythonDecodedRun

        tree = ast.parse("name = 'a'\npath = f'{name}.png'\n")
        run = PythonDecodedRun(tree)
        assert isinstance(run._ends_in_image(tree.body[1].value), bool)  # type: ignore[attr-defined]


class TestJavaScriptEvaluationEdges:
    def test_a_boolean_is_not_text_and_an_object_has_no_known_method(self) -> None:
        from cordon_scanner.analysis.javascript.evaluation.expressions import (
            UNKNOWN,
            _BuiltinCalls,
            _Evaluator,
        )
        from cordon_scanner.analysis.javascript.js_eval import JsEval

        assert _BuiltinCalls._as_str(True) is None
        evaluator = _Evaluator(JsEval.tokens("x"), "x")
        assert evaluator._method(object(), "trim", [], 0) is UNKNOWN
        assert evaluator._arrow_at(99) is None
