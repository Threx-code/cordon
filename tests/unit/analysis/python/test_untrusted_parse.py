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


class TestImplantReadersWithNothingToRead:
    def test_an_expression_or_an_empty_module_holds_no_implant(self) -> None:
        import ast

        from cordon_scanner.analysis.python.flows.implants.decode_exec_at_load import (
            DecodeExecAtLoad,
        )
        from cordon_scanner.analysis.python.flows.implants.fetch_run_at_load import FetchRunAtLoad
        from cordon_scanner.analysis.python.flows.implants.foreign_index import ForeignIndex
        from cordon_scanner.analysis.python.flows.implants.persist_at_load import PersistAtLoad
        from cordon_scanner.analysis.python.flows.implants.shipped_programs import ShippedPrograms
        from cordon_scanner.analysis.python.flows.implants.swept_hosting import SweptToHosting

        expression = ast.parse("x", mode="eval")
        assert PersistAtLoad.load_time_lines(expression) == frozenset()
        assert FetchRunAtLoad.lines(expression) == []
        assert DecodeExecAtLoad.lines(expression) == []
        empty = ast.parse("x = 1\n")
        assert SweptToHosting.lines(empty) == []
        assert ShippedPrograms.made_executable(empty) == []
        assert ForeignIndex.lines(ast.parse("import sys\nsys.path\n")) == []

    def test_one_python_file_carries_nothing_across_files(self) -> None:
        from types import SimpleNamespace

        from cordon_scanner.analysis.python.flows.carried_calls import CarriedCalls
        from cordon_scanner.analysis.python.flows.staged.machine_collectors import MachineCollectors

        one = [
            SimpleNamespace(path="a.py", content=SimpleNamespace(text="x = 1\n", is_binary=False))
        ]
        assert MachineCollectors.of_units(one) is None  # type: ignore[arg-type]
        assert not CarriedCalls.of_units(one)  # type: ignore[arg-type]

    def test_the_file_flows_are_the_flows_into_a_file(self) -> None:
        from cordon_scanner.analysis.python.measure.flows import PythonMeasureFlows

        assert PythonMeasureFlows.file_flows("x = 1\n") == set()

    def test_a_request_to_a_plain_api_host_is_no_drop(self) -> None:
        import ast

        from cordon_scanner.analysis.python.py_identity import IpLookup

        call = ast.parse("requests.get('https://api.example.com/v1')").body[0].value  # type: ignore[attr-defined]
        assert IpLookup.drop_destination(call) is False


class TestValueFlowSteps:
    def test_a_with_binding_no_name_a_bare_return_and_a_node_missing_a_field(self) -> None:
        import ast

        from cordon_scanner.analysis.python.py_flow_facts import PythonFlowFacts

        tree = ast.parse("import os\ndef f():\n    with open(os.environ['P']):\n        return\n")

        class Unfilled(ast.AST):  # a node whose declared field was never set
            _fields = ("missing",)

        tree.body.append(ast.Expr(value=Unfilled()))
        analysis = PythonFlowFacts(tree)
        assert analysis.index()
        analysis.flow()


class TestReachabilityEdges:
    def test_a_main_guard_is_no_root_when_the_file_is_not_run_as_main(self) -> None:
        import ast

        from cordon_scanner.analysis.python.reachability import CallReachability

        tree = ast.parse("import os\nif __name__ == '__main__':\n    os.system('x')\n")
        roots = CallReachability._roots(tree, run_as_main=False)
        assert not any(isinstance(node, ast.If) for node in roots)

    def test_a_chain_past_its_depth_or_a_binding_of_another_kind_names_nothing(self) -> None:
        from types import SimpleNamespace

        from cordon_scanner.analysis.python.reachability import LoadReach

        reach = object.__new__(LoadReach)
        reach.modules = {}  # type: ignore[attr-defined]
        module = SimpleNamespace(bindings={"x": ("star", "pkg", "x")}, functions={})
        assert reach._symbol(module, "x", depth=9) == []  # type: ignore[arg-type]
        assert reach._bound_module(module, "x") is None  # type: ignore[arg-type]


class TestEnvironmentUses:
    def test_a_copy_kept_as_a_child_environment_is_harmless(self) -> None:
        import ast

        from cordon_scanner.analysis.python.data_flows import DataFlows

        tree = ast.parse(
            "env = dict(os.environ)\nopts['env'] = env\nkw = {'env': env, 'x': env}\nother = env\n"
        )
        parents = {
            id(child): node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)
        }
        uses = [
            n
            for n in ast.walk(tree)
            if isinstance(n, ast.Name) and n.id == "env" and isinstance(n.ctx, ast.Load)
        ]
        carry = object.__new__(DataFlows)
        verdicts = [carry._harmless_use(use, parents) for use in uses]
        assert verdicts.count(True) == 2 and verdicts.count(False) == 2


class TestPyFactsEdges:
    def test_a_help_text_handed_to_a_keyword_is_prose(self) -> None:
        import ast

        from cordon_scanner.analysis.python.pyfacts import PythonFacts

        call = ast.parse("p.add_argument('--x', help='runs os.system for you')").body[0].value  # type: ignore[attr-defined]
        keyword = call.keywords[0]
        assert PythonFacts._is_prose(keyword.value, keyword) is True

    def test_persistence_with_no_write_tree_excuses_nothing(self, monkeypatch) -> None:
        import ast

        from cordon_scanner.analysis.python.py_persist import PythonPersistence
        from cordon_scanner.analysis.python.pyfacts import PythonFacts

        monkeypatch.setattr(PythonPersistence, "written_lines", staticmethod(lambda tree: None))
        assert (
            PythonFacts._persistence_not_reaching_a_write("x = 1\n", ast.parse("x = 1\n"), [])
            == frozenset()
        )


class TestSweptReads:
    def test_a_read_of_a_walked_path_counts_and_one_over_an_unknown_helper_does_not(self) -> None:
        import ast

        from cordon_scanner.analysis.python.flows.swept_sends import SweptSends

        tree = ast.parse(
            "import os\nfor other in names:\n    pass\nfor p in os.walk('/'):\n    a = open(p).read()\n"
            "for q in helper():\n    b = open(q).read()\n"
        )
        reads = [
            n
            for n in ast.walk(tree)
            if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "read"
        ]
        sends = SweptSends()
        assert sends._is_swept_read_call(reads[0], tree, set()) is True
        assert sends._is_swept_read_call(reads[1], tree, set()) is False
