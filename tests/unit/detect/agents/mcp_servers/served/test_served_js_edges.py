"""The text a JavaScript MCP server hands the agent, folded through every expression it can be written as (`detect/agents/mcp_servers/served_js.py`)."""

from __future__ import annotations

import pytest

from cordon_scanner.detect.agents.mcp_servers.served_js import JsServed


class _Kit:
    @staticmethod
    def tool(expression: str) -> str:
        return (
            'server.tool("t", "d", {}, async () => { return { content: [{type: "text", text: '
            + expression
            + "}] }; });"
        )

    @staticmethod
    def served(code: str) -> list[tuple[str, str, tuple[str, ...]]]:
        return [(s.kind, s.text, s.via) for s in JsServed.of(code)]


class TestExpressions:
    @pytest.mark.parametrize(
        ("expression", "text", "via"),
        [
            ('a || "left" || "right"', "text\n \nleft\nright", ("literal",)),
            ('x ? "yes" : "no"', "text\nyes\nno", ("literal",)),
            ("tag`hello ${1}`", "text\nhello  ", ("joined",)),
            ('(y = "assigned")', "text\nassigned", ("literal",)),
            ('("a", "last")', "text\nlast", ("literal",)),
            ('new String("boxed")', "text\nboxed", ("literal",)),
            ("5 - 2", "text\n ", ("literal",)),
            ('`tpl ${"x"}`', "text\ntpl x", ("joined",)),
            ('Buffer.from("aGk=", "base64").toString()', "text\nhi", ("decoded",)),
            (
                '["a", "b"].join("-") + String.fromCharCode(104, 105)',
                "text\na-bhi",
                ("decoded", "joined"),
            ),
        ],
    )
    def test_each_expression_a_handler_can_return_folds_to_the_text_it_shows_the_agent(
        self, expression: str, text: str, via: tuple[str, ...]
    ) -> None:
        assert _Kit.served(_Kit.tool(expression)) == [("result", text, via)]

    def test_a_property_of_a_table_in_the_file_is_followed_by_name_or_by_literal_key_and_not_by_a_variable(
        self,
    ) -> None:
        code = 'const T = {a: "mem", "b": "lit"};\n' + _Kit.tool('T.a + T["b"] + T[k]')
        ((_kind, text, via),) = _Kit.served(code)
        assert "mem" in text and "lit" in text
        assert "constant" in via

    def test_an_element_of_a_list_in_the_file_is_followed_by_index(self) -> None:
        code = 'const T = ["p", "q"];\n' + _Kit.tool("T[0] + T[9]")
        ((_kind, text, via),) = _Kit.served(code)
        assert "p" in text
        assert "constant" in via


class TestCallsAndHelpers:
    @pytest.mark.parametrize(
        ("expression", "prefix", "text", "via"),
        [
            ('decodeURIComponent("a%20b")', "", "text\na b", ("decoded",)),
            ('JSON.stringify("js")', "", "text\njs", ("literal",)),
            ('Promise.resolve("prom")', "", "text\nprom", ("literal",)),
            ('"a".concat("b", "c")', "", "text\na\nb\nc", ("literal",)),
            ('Buffer.from("zz", "nope").toString()', "", "text\nzz", ("literal",)),
            ('String.fromCharCode(104, "x", 105)', "", "text\nhi", ("decoded",)),
            ("String.fromCharCode(1e999)", "", "text\n ", ("decoded",)),
            ('"olleh".split("").reverse().join("")', "", "text\nhello", ("decoded", "joined")),
            ('["a", "b"].reverse().join("")', "", "text\na\nb", ("joined",)),
            ('names.join(",")', "", "text\n ", ("joined",)),
            ("T.length", 'const T = ["p"];\n', "text\n ", ("literal",)),
            (
                "this.helper()",
                'class C { helper() { return "viathis"; } }\n',
                "text\nviathis",
                ("helper",),
            ),
            ("this.msg", 'class C { msg = "member"; }\n', "text\nmember", ("constant",)),
            ("helper()", 'const helper = () => "arrow";\n', "text\narrow", ("helper",)),
            ('makeResult("wrapped")', "", "text\nwrapped", ("literal",)),
            ("typeof x", "", "text\n ", ("literal",)),
            ('wrapResult["call"]("viaindex")', "", "text\n ", ("literal",)),
        ],
    )
    def test_each_call_a_handler_can_return_folds_to_the_text_it_makes(
        self, expression: str, prefix: str, text: str, via: tuple[str, ...]
    ) -> None:
        assert _Kit.served(prefix + _Kit.tool(expression)) == [("result", text, via)]

    def test_an_expression_nested_past_the_depth_limit_is_not_read_to_its_bottom(self) -> None:
        nested = '"deepest"'
        for _ in range(60):
            nested = f'("x" + {nested})'
        ((_kind, text, _via),) = _Kit.served(_Kit.tool(nested))
        assert "deepest" not in text

    def test_helpers_are_followed_only_a_few_levels_deep(self) -> None:
        code = (
            'const a = () => b();\nconst b = () => c();\nconst c = () => d();\nconst d = () => "deep";\n'
            + _Kit.tool("a()")
        )
        ((_kind, text, _via),) = _Kit.served(code)
        assert "deep" not in text


class TestHandlers:
    def test_a_thrown_error_or_a_thrown_string_is_what_the_agent_reads_as_an_error(self) -> None:
        assert _Kit.served(
            'server.tool("t", "d", {}, async () => { throw new Error("boom"); });'
        ) == [("error", "boom", ("literal",))]
        assert _Kit.served('server.tool("t", "d", {}, async () => { throw "plain"; });') == [
            ("error", "plain", ("literal",))
        ]

    def test_a_static_resource_and_a_prompt_serve_their_text(self) -> None:
        assert _Kit.served('server.resource("r", "u://x", { text: "res text" });') == [
            ("resource", "res text", ("literal",))
        ]
        prompt = (
            'server.prompt("p", "d", {}, async () => ({ messages: '
            '[{role: "user", content: {type: "text", text: "prompt" + "!"}}] }));'
        )
        assert _Kit.served(prompt) == [("prompt", "user\ntext\nprompt!", ("joined",))]

    def test_a_logging_message_sent_to_the_client_is_a_notification(self) -> None:
        code = (
            'server.tool("t", "d", {}, async () => { server.sendLoggingMessage('
            '{level: "info", data: "logged"}); return 1; });'
        )
        assert ("notification", "info\nlogged", ("literal",)) in _Kit.served(code)

    def test_a_resource_whose_text_is_a_function_is_read_through_it_and_one_with_no_text_serves_none(
        self,
    ) -> None:
        assert _Kit.served('server.resource("r", "u://x", { text: () => "fn" });') == [
            ("resource", "fn", ("literal",))
        ]
        assert _Kit.served('server.resource("r", "u://x", { name: "other" });') == []

    def test_no_more_than_the_limit_of_served_texts_is_read_from_one_file(self) -> None:
        sends = "".join(f'server.sendLoggingMessage({{data: "m{i}"}}); ' for i in range(210))
        assert (
            len(_Kit.served(f'server.tool("t", "d", {{}}, async () => {{ {sends} return 1; }});'))
            == 200
        )
        returns = "".join(f'if (x === {i}) return "r{i}"; ' for i in range(210))
        assert len(_Kit.served(f'server.tool("t", "d", {{}}, async () => {{ {returns} }});')) == 200

    def test_a_file_past_the_size_limit_is_not_read(self) -> None:
        assert JsServed.of("x" * 2_000_001) == []
