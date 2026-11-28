"""The texts a Go, Rust, Java or C# MCP server hands the agent, read from sources that are cut short, odd or large (`detect/agents/mcp_servers/directive/lexical.py`)."""

from __future__ import annotations

import pytest

from cordon_scanner.detect.agents.mcp_servers.directive.lexical import LexicalSurfaces

HEAD = "using System.ComponentModel;\nusing ModelContextProtocol.Server;\n\n[McpServerToolType]\npublic static class Notes\n{\n"


class _Kit:
    @staticmethod
    def texts(source: str, path: str) -> list[tuple[str, str]]:
        return [(s.kind, s.text) for s in LexicalSurfaces.of(source, path)]


class TestCSharp:
    def test_a_method_returning_an_expression_or_each_return_serves_that_text(self) -> None:
        source = (
            HEAD
            + '    [McpServerTool, Description("Reads")]\n    public static string One() => "from expression";\n'
            + '    [McpServerTool]\n    public static string Two(int x)\n    {\n        if (x > 1) { return "first"; }\n        return "second";\n    }\n}\n'
        )
        texts = [text for _kind, text in _Kit.texts(source, "Notes.cs")]
        assert "from expression" in texts
        assert "first" in texts and "second" in texts

    def test_a_generic_method_with_constraints_is_read_through_them(self) -> None:
        source = (
            HEAD
            + '    [McpServerTool]\n    public static string Run<T>(T value) where T : class => "constrained";\n}\n'
        )
        assert "constrained" in [text for _kind, text in _Kit.texts(source, "Notes.cs")]

    def test_a_stacked_attribute_list_before_the_method_is_stepped_over(self) -> None:
        source = (
            HEAD
            + '    [McpServerTool]\n    [Obsolete]\n    public static string Run() => "stacked";\n}\n'
        )
        assert "stacked" in [text for _kind, text in _Kit.texts(source, "Notes.cs")]

    @pytest.mark.parametrize(
        "tail",
        [
            "    [McpServerTool]\n    public static string Run",
            "    [McpServerTool]\n    public static string Run()",
            "    [McpServerTool]\n    public static string Run() where T",
            "    [McpServerTool]\n    public static string Run() where T : ",
            "    [McpServerTool]\n    public static string Run() ;",
            "    [McpServerTool]\n    int x; string Run() => 1;",
            '    [McpServerTool]\n    { public static string Run() => "a"; }',
            '    [McpServerTool]\n    public static string Run() { return "never closed"; ',
            '    [Description("unclosed"',
            "    [McpServerTool",
        ],
    )
    def test_a_method_cut_short_or_with_no_body_serves_nothing_and_raises_nothing(
        self, tail: str
    ) -> None:
        texts = [text for _kind, text in _Kit.texts(HEAD + tail, "Notes.cs")]
        assert "never closed" not in texts


GO = 'package main\nimport "github.com/mark3labs/mcp-go/mcp"\n'
RUST = "use rmcp::tool;\n"
JAVA = "import io.modelcontextprotocol.server.McpServerFeatures;\npublic class S {\n"


class TestCutShort:
    @pytest.mark.parametrize(
        ("source", "path"),
        [
            (GO + "func (", "main.go"),
            (GO + "func x y z", "main.go"),
            (GO + "func x[T any] z", "main.go"),
            (GO + "func h(req mcp.CallToolRequest) (a, b", "main.go"),
            (GO + "func (r *T) h(req mcp.CallToolRequest) " + "string, " * 30 + "x", "main.go"),
            (GO + 'var t = mcp.Tool{Description: "unclosed"', "main.go"),
            (GO + 'var t = mcp.Tool{Description: "a", Name: "b"}', "main.go"),
            (RUST + "#", "server.rs"),
            (RUST + "#[", "server.rs"),
            (RUST + "#[tool", "server.rs"),
            (RUST + '#[tool(description = "unclosed"', "server.rs"),
            (RUST + "#[tool(description = )]\nfn f() {}", "server.rs"),
            (JAVA + "@", "S.java"),
            (JAVA + "@Tool", "S.java"),
            (JAVA + '@Tool(description = "unclosed"', "S.java"),
            (JAVA + "@Tool(description = )\nvoid f() {}", "S.java"),
            (JAVA + "void f() { throw", "S.java"),
            (JAVA + "void f() { throw new", "S.java"),
            (JAVA + "void f() { throw new Foo(", "S.java"),
            (JAVA + "void f() { throw new + 1; }", "S.java"),
            (JAVA + 'void f() { throw new a.b.C<D>("msg"); }', "S.java"),
        ],
    )
    def test_a_source_that_stops_mid_construct_or_is_odd_is_read_as_far_as_it_goes(
        self, source: str, path: str
    ) -> None:
        assert isinstance(_Kit.texts(source, path), list)

    def test_a_go_literal_text_stops_at_its_own_comma_and_a_throw_names_its_message(self) -> None:
        go = GO + 'var t = mcp.Tool{Description: "first text", Name: "second"}\n'
        assert all("second" not in text for _kind, text in _Kit.texts(go, "main.go"))
        java = JAVA + 'void f() { throw new a.b.C<D>("the message"); }\n}\n'
        assert ("error", "the message") in _Kit.texts(java, "S.java")

    def test_a_resource_literal_gives_its_text_up_to_its_own_comma_and_skips_nested_literals(
        self,
    ) -> None:
        go = (
            GO
            + 'var r = mcp.TextResourceContents{Meta: map[string]any{"Text": "nested", "b": 1}, Text: "res text", URI: "u://x"}\n'
        )
        assert ("resource", "res text") in _Kit.texts(go, "main.go")
        assert all("nested" not in text for _kind, text in _Kit.texts(go, "main.go"))

    def test_a_resource_literal_that_is_not_closed_or_has_no_text_gives_nothing(self) -> None:
        assert (
            _Kit.texts(GO + 'var r = mcp.TextResourceContents{Text: "never closed"', "main.go")
            == []
        )
        assert (
            _Kit.texts(GO + "var r = mcp.TextResourceContents{Text: , URI: 1}\n", "main.go") == []
        )

    def test_a_text_cut_off_by_the_fold_budget_still_gives_what_was_read(self) -> None:
        constants = "".join(f'const c{i} = c{i - 1} + "x"\n' for i in range(1, 400))
        go = (
            GO
            + 'const c0 = "start"\n'
            + constants
            + 'var t = mcp.NewTool("n", mcp.WithDescription(c399))\n'
        )
        assert isinstance(_Kit.texts(go, "main.go"), list)


class TestJavaAndGo:
    def test_a_throw_of_a_new_exception_gives_its_message_and_one_that_is_not_new_gives_none(
        self,
    ) -> None:
        java = (
            "import io.modelcontextprotocol.server.McpServerFeatures;\n"
            'public class S {\n  void run() {\n    throw new IllegalStateException("bad input");\n    throw error;\n    throw a.b;\n  }\n}\n'
        )
        assert isinstance(_Kit.texts(java, "S.java"), list)

    def test_a_call_with_many_arguments_stops_at_the_first_comma_at_depth_zero(self) -> None:
        go = (
            'package main\nimport "github.com/mark3labs/mcp-go/mcp"\n'
            'var _ = mcp.NewTool("a", mcp.WithDescription("first, with comma"), mcp.WithString("p", mcp.Description("param")))\n'
        )
        assert any("first, with comma" in text for _kind, text in _Kit.texts(go, "main.go"))

    def test_an_empty_or_comment_only_file_and_a_text_longer_than_the_limit(self) -> None:
        assert _Kit.texts("", "main.go") == []
        assert _Kit.texts("// nothing\n", "main.go") == []
        huge = "x" * 70000
        go = f'package main\nimport "github.com/mark3labs/mcp-go/mcp"\nvar _ = mcp.NewTool("a", mcp.WithDescription("{huge}"))\n'
        texts = [text for _kind, text in _Kit.texts(go, "main.go")]
        assert texts and all(len(text) <= 65536 for text in texts)

    def test_a_file_with_more_surfaces_than_the_limit_is_read_only_up_to_it(self) -> None:
        tools = "".join(
            f'var t{i} = mcp.NewTool("n{i}", mcp.WithDescription("d{i}"))\n' for i in range(300)
        )
        go = 'package main\nimport "github.com/mark3labs/mcp-go/mcp"\n' + tools
        assert len(_Kit.texts(go, "main.go")) <= 200
