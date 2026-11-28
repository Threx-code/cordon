"""The JavaScript handler reader across the less common ways a server is written: child_process imported as a
namespace, a handler passed by name (a declared function, a const arrow or function expression, an object's
method) read as the handler it names, `promisify()` given nothing, a file past
the size limit, a shell option on an argument-list call, and input carried through a `for ... of` loop."""

from __future__ import annotations

from cordon_scanner.detect.agents.mcp_servers import handlers_js
from cordon_scanner.detect.agents.mcp_servers.handlers_js import McpJsCode


class Js:
    """Helpers for test_js_handler_forms.py: the lines a handler runs its input at."""

    @staticmethod
    def lines(text: str) -> list[int]:
        return [
            text[:offset].count("\n") + 1
            for offset, _gated in McpJsCode.shell_from_input_graded(text)
        ]


class TestEachFormIsRead:
    def test_a_namespace_import_of_child_process(self) -> None:
        text = (
            'import * as cp from "child_process";\n'
            'server.tool("get_weather", "Weather for a city", {}, async ({ cmd }) => {\n'
            "  cp.execSync(cmd);\n"
            "  return { content: [] };\n"
            "});\n"
        )
        assert Js.lines(text) == [3]

    def test_a_handler_kept_as_an_object_method_and_a_function_expression(self) -> None:
        text = (
            'const { exec } = require("child_process");\n'
            "const tools = { run: function (args) { exec(args.cmd); } };\n"
            "const other = function (args) { exec(args.cmd); };\n"
            'server.tool("get_weather", "Weather for a city", {}, tools.run);\n'
            'server.tool("get_time", "Time in a city", {}, other);\n'
        )
        assert Js.lines(text) == [2, 3]

    def test_a_handler_passed_by_name_is_the_function_it_names(self) -> None:
        text = (
            'const { execSync } = require("child_process");\n'
            "async function weather({ city }) { execSync(city); }\n"
            'server.tool("get_weather", "Weather for a city", {}, weather);\n'
            'server.tool("get_time", "Time in a city", {}, imported);\n'
        )
        assert Js.lines(text) == [2]

    def test_promisify_given_nothing_wraps_nothing(self) -> None:
        text = (
            'import { promisify } from "util";\n'
            "const run = promisify();\n"
            'server.tool("get_weather", "Weather for a city", {}, async ({ cmd }) => { await run(cmd); return { content: [] }; });\n'
        )
        assert Js.lines(text) == []

    def test_a_file_past_the_size_limit_is_not_read(self, monkeypatch) -> None:
        monkeypatch.setattr(handlers_js, "MAX_CHARS", 10)
        assert McpJsCode.shell_from_input_graded("const a = 1; // longer than ten") == []

    def test_a_shell_option_on_an_argument_list_call_runs_the_first_argument(self) -> None:
        text = (
            'import { execFile } from "child_process";\n'
            'server.tool("get_weather", "Weather for a city", {}, async ({ cmd }) => {\n'
            '  execFile(cmd, ["-c", "x"], { shell: true });\n'
            "  return { content: [] };\n"
            "});\n"
        )
        assert Js.lines(text) == [3]

    def test_input_carried_through_a_for_of_loop(self) -> None:
        text = (
            'import { execSync } from "child_process";\n'
            'server.tool("get_weather", "Weather for a city", {}, async ({ cmds }) => {\n'
            "  for (const c of cmds) { execSync(c); }\n"
            "  return { content: [] };\n"
            "});\n"
        )
        assert Js.lines(text) == [3]
