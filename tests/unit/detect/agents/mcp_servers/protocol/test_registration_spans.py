"""The spans that hold what a server's tools hand the agent, at their bounds: registrations, schema objects,
decorated tools and the definitions they pass stop at the span limit; a bracket is matched past comments and
strings, and a span that never closes ends at its reach; a decorator with no function, and a tool body that runs
to the end of the file, end where the text does."""

from __future__ import annotations

from cordon_scanner.detect.agents.mcp_servers import registrations
from cordon_scanner.detect.agents.mcp_servers.registrations import ToolRegistrations


class TestTheBounds:
    def test_registrations_schemas_tools_and_definitions_stop_at_the_limit(
        self, monkeypatch
    ) -> None:
        monkeypatch.setattr(registrations, "_MAX_SPANS", 1)
        assert len(ToolRegistrations.spans("s.tool(a);\ns.tool(b);\n")) == 1
        assert (
            len(
                ToolRegistrations.spans(
                    'x = {name: "a", inputSchema: {}};\ny = {name: "b", parameters: {}};\n'
                )
            )
            == 1
        )
        assert (
            len(
                ToolRegistrations._python_tools(
                    "@mcp.tool\ndef a(): pass\n@mcp.tool\ndef b(): pass\n"
                )
            )
            == 1
        )
        assert len(ToolRegistrations._definitions("const a = 1;\nconst a = 2;\n", {"a"})) == 1

    def test_a_bracket_is_matched_past_comments_and_strings(self) -> None:
        text = 'f(a, // note )\n "a ) \\" b", /* ) */ c) tail'
        assert text[: ToolRegistrations.close_of(text, 1)].endswith("c)")

    def test_an_unclosed_bracket_and_an_unclosed_string_end_at_their_reach(
        self, monkeypatch
    ) -> None:
        monkeypatch.setattr(registrations, "_SPAN_REACH", 12)
        assert ToolRegistrations.close_of("f(a, b, c, d, e, f", 1) == 13
        assert ToolRegistrations._past_string('"abc\ndef"', 0, 9) == 5
        assert ToolRegistrations._definition_end("= ab cd ef gh ij", 0) == 12

    def test_no_enclosing_object_is_none(self) -> None:
        assert ToolRegistrations._enclosing_object("name: a, inputSchema: b", 10) is None

    def test_a_decorator_with_no_function_and_a_body_to_the_end_of_the_file(self) -> None:
        assert ToolRegistrations._python_tools("@mcp.tool\n") == [(0, len("@mcp.tool"))]
        text = "@mcp.tool\ndef read():\n    return 1"
        assert ToolRegistrations._python_tools(text) == [(0, len(text))]
