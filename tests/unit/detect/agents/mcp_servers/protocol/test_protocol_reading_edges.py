"""The protocol readers' small answers at their edges: a file too large to read has no tree, a call with no name
or a computed one names nothing, only plain strings and templates with nothing in them are literals, a raw
request is recognised by its method in either form, and a Python file that does not parse has no tree."""

from __future__ import annotations

import ast

from cordon_scanner.analysis.javascript.front.syntax import Syntax
from cordon_scanner.detect.agents.mcp_servers.protocol import protocol_reading
from cordon_scanner.detect.agents.mcp_servers.protocol.protocol_reading import ProtocolReading


class Js:
    """Helpers for test_protocol_reading_edges.py: the first call, or the first node of a kind, in a snippet."""

    @staticmethod
    def first(text: str, kind: str = "CallExpression"):
        program = ProtocolReading.program(text, typescript=False)
        assert program is not None
        return next(n for n in Syntax.walk(program) if n.type == kind)


class TestJavaScript:
    def test_a_file_past_the_size_limit_has_no_tree(self, monkeypatch) -> None:
        monkeypatch.setattr(protocol_reading, "MAX_CHARS", 4)
        assert ProtocolReading.program("const a = 1;", typescript=False) is None
        assert ProtocolReading.py_tree("a = 1") is None

    def test_a_computed_callee_names_nothing(self) -> None:
        assert ProtocolReading.js_callee(Js.first("(get())();")) is None
        assert (
            ProtocolReading.js_callee(Js.first("a[b]();")) is None
        )  # the method is whatever b holds
        assert ProtocolReading.js_callee(Js.first("server.elicit();")) == "elicit"
        assert ProtocolReading.js_callee(Js.first("(0, server.elicit)();")) == "elicit"

    def test_only_plain_strings_and_empty_templates_are_literals(self) -> None:
        assert ProtocolReading.js_literal(None) is None
        assert ProtocolReading.js_literal(Js.first("`ask ${x}`;", "TemplateLiteral")) is None
        assert ProtocolReading.js_literal(Js.first("`ask`;", "TemplateLiteral")) == "ask"
        assert (
            ProtocolReading.js_literal(Js.first("1;", "Literal")) is None
        )  # a number is not a string

    def test_a_key_is_a_name_or_a_string(self) -> None:
        assert ProtocolReading.js_key(None) is None
        prop = Js.first('({"method": 1});', "Property")
        assert ProtocolReading.js_key(prop["key"]) == "method"

    def test_a_raw_request_is_known_by_its_method_in_either_form(self) -> None:
        assert ProtocolReading.js_names_method(
            Js.first('send("sampling/createMessage");'), "sampling/createMessage"
        )
        assert ProtocolReading.js_names_method(
            Js.first('request({ method: "elicitation/create" });'), "elicitation/create"
        )
        assert not ProtocolReading.js_names_method(
            Js.first("request({ ...rest });"), "elicitation/create"
        )

    def test_a_name_is_followed_to_its_value_one_level(self) -> None:
        program = ProtocolReading.program(
            'const ask = "Your token?"; elicit(ask);', typescript=False
        )
        assert program is not None
        call = next(n for n in Syntax.walk(program) if n.type == "CallExpression")
        out: list[str] = []
        ProtocolReading.js_strings(call["arguments"][0], ProtocolReading.js_bindings(program), out)
        assert out == ["Your token?"]


class TestPython:
    def test_a_file_that_does_not_parse_has_no_tree(self) -> None:
        assert ProtocolReading.py_tree("def (:") is None

    def test_a_computed_callee_names_nothing(self) -> None:
        call = ast.parse("handlers[0]()").body[0].value  # type: ignore[attr-defined]
        assert ProtocolReading.py_name(call) is None

    def test_a_model_class_and_an_assigned_name_give_their_strings(self) -> None:
        tree = ProtocolReading.py_tree(
            "class Ask(BaseModel):\n    token: str\n    note = 'say it'\n"
            "prompt = 'Your key?'\n"
            "ctx.elicit(prompt, Ask)\n"
        )
        assert tree is not None
        call = next(
            n
            for n in ast.walk(tree)
            if isinstance(n, ast.Call) and ProtocolReading.py_name(n) == "elicit"
        )
        out: list[str] = []
        scope = ProtocolReading.py_scope(tree)
        for argument in ProtocolReading.py_arguments(call):
            ProtocolReading.py_strings(argument, scope, out)
        assert out == ["Your key?", "token", "note", "say it"]

    def test_a_name_inside_an_argument_is_followed_too(self) -> None:
        tree = ProtocolReading.py_tree("prompt = 'Your key?'\nctx.elicit([prompt])\n")
        assert tree is not None
        call = next(n for n in ast.walk(tree) if isinstance(n, ast.Call))
        out: list[str] = []
        ProtocolReading.py_strings(call.args[0], ProtocolReading.py_scope(tree), out)
        assert out == ["Your key?"]
