"""What a launch command downloads, how each ecosystem's spec reads, and the MCP configuration dialects (`detect/agents/mcp_servers/declarations.py`)."""

from __future__ import annotations

import pytest

from cordon_scanner.detect.agents.mcp_servers.declarations import (
    LaunchPackages,
    LaunchPins,
    LaunchSpecs,
    McpConfigs,
)

REV = "a" * 40


class TestPackageAmongTheWords:
    @pytest.mark.parametrize(
        ("words", "package"),
        [
            (["-y", "pkg@1.0.0"], "pkg@1.0.0"),
            (["--package", "a", "b"], "a"),
            (["--with", "x", "tool"], "tool"),
            (["--python", "3.12", "tool"], "tool"),
            (["--flag"], None),
            ([], None),
        ],
    )
    def test_the_first_word_that_is_not_a_flag_or_a_flags_value_is_the_package(
        self, words: list[str], package: str | None
    ) -> None:
        assert LaunchPackages.npm_package(words) == package
        assert LaunchPackages.pypi_package(words) == package

    def test_the_npm_specifier_of_a_deno_run_is_read_without_its_prefix(self) -> None:
        assert LaunchPackages.deno_npm_package(["--allow-all", "npm:pkg@1.2.3"]) == "pkg@1.2.3"
        assert LaunchPackages.deno_npm_package(["file.ts"]) is None

    def test_a_go_run_names_a_module_only_when_it_carries_a_version_query(self) -> None:
        assert LaunchPackages.go_package(["example.com/x@v1.2.3"]) == "example.com/x@v1.2.3"
        assert LaunchPackages.go_package(["./cmd/x@v1"]) is None
        assert LaunchPackages.go_package(["example.com/x"]) is None
        assert LaunchPackages.go_package(["-tags"]) is None
        assert (
            LaunchPackages.go_package(["-race", "-tags", "x", "m.example/x@v1"]) == "m.example/x@v1"
        )
        assert LaunchPackages.go_package(["-race", "m.example/x@v1"]) == "m.example/x@v1"
        assert LaunchPackages.go_package([]) is None

    def test_a_dotnet_tool_names_its_version_inline_or_as_a_flag_and_the_package_keeps_its_own(
        self,
    ) -> None:
        assert LaunchPackages.nuget_package(["Pkg", "--version", "1.2.3"]) == "Pkg@1.2.3"
        assert LaunchPackages.nuget_package(["Pkg", "--version=1.2.3"]) == "Pkg@1.2.3"
        assert LaunchPackages.nuget_package(["Pkg@2.0", "--version", "1.2.3"]) == "Pkg@2.0"
        assert LaunchPackages.nuget_package(["--version"]) is None
        assert LaunchPackages.nuget_package(["--yes", "Pkg", "Other"]) == "Pkg"

    def test_a_maven_launch_names_the_first_word_that_is_a_coordinate(self) -> None:
        assert LaunchPackages.maven_package(["-q", "g:a:1.0", "other"]) == "g:a:1.0"
        assert LaunchPackages.maven_package(["run.java"]) is None

    def test_a_gem_exec_names_the_gem_by_position_or_flag_and_carries_a_requirement(self) -> None:
        assert LaunchPackages.gem_package(["-v", "1.2.3", "tool", "run"]) == "tool@1.2.3"
        assert LaunchPackages.gem_package(["--version=1.2.3", "-g", "tool"]) == "tool@1.2.3"
        assert LaunchPackages.gem_package(["-g=tool"]) == "tool"
        assert LaunchPackages.gem_package(["--quiet", "tool"]) == "tool"
        assert LaunchPackages.gem_package(["-v"]) is None
        assert LaunchPackages.gem_package(["--quiet"]) is None

    def test_a_nix_run_names_the_flake_before_the_double_dash(self) -> None:
        assert LaunchPackages.nix_package(["--refresh", "github:o/r#x"]) == "github:o/r#x"
        assert LaunchPackages.nix_package(["--", "github:o/r#x"]) is None
        assert LaunchPackages.nix_package(["plain"]) is None
        assert LaunchPackages.nix_package([]) is None

    def test_a_conda_exec_names_the_spec_or_else_the_commands_first_word(self) -> None:
        assert LaunchPackages.conda_package(["--spec", "pkg=1.0", "cmd"]) == "pkg=1.0"
        assert LaunchPackages.conda_package(["-s=pkg", "cmd"]) == "pkg"
        assert LaunchPackages.conda_package(["--spec"]) is None
        assert LaunchPackages.conda_package(["-c", "conda-forge", "-w", "x", "cmd"]) == "cmd"
        assert LaunchPackages.conda_package(["--quiet"]) is None
        assert LaunchPackages.conda_package([]) is None

    def test_a_swift_mint_run_names_its_first_word(self) -> None:
        assert LaunchPackages.swift_package(["-q", "owner/repo@1.0"]) == "owner/repo@1.0"
        assert LaunchPackages.swift_package(["-q"]) is None

    def test_a_docker_run_names_its_image_and_a_command_that_runs_none_names_nothing(self) -> None:
        assert (
            LaunchPackages.image_package(["run", "-i", "--rm", "ghcr.io/o/i:1"]) == "ghcr.io/o/i:1"
        )
        assert LaunchPackages.image_package(["ps"]) is None


class TestSpecs:
    @pytest.mark.parametrize(
        ("kind", "spec", "expected"),
        [
            ("nuget", "Pkg@1.2.3", ("Pkg", "1.2.3")),
            ("nuget", "Pkg@latest", ("Pkg", None)),
            ("maven", "g:a:1.0", ("g:a", "1.0")),
            ("maven", "g:a:LATEST", ("g:a", None)),
            ("maven", "g:a:[1,2)", ("g:a:[1,2)", None)),
            ("maven", "g:a:1.+", ("g:a", None)),
            ("maven", "not-a-coordinate", ("not-a-coordinate", None)),
            ("gem", "tool@1.2.3", ("tool", "1.2.3")),
            ("gem", "tool@~> 1.2", ("tool", None)),
            ("gem", "tool", ("tool", None)),
            ("nix", f"github:owner/repo/{REV}#x", ("owner/repo", REV)),
            ("nix", "github:owner/repo#x", ("owner/repo", None)),
            ("nix", "path:./x?dir=y#z", ("path:./x", None)),
            ("conda", "pkg=1.2.3", ("pkg", "1.2.3")),
            ("conda", "pkg>=1", ("pkg", None)),
            ("conda", "pkg", ("pkg", None)),
            ("conda", "pkg >=1", ("pkg", None)),
            ("conda", "  pkg==1.0  ", ("pkg", "1.0")),
            ("npm", "pkg@1.2.3", ("pkg", "1.2.3")),
            ("npm", "@scope/pkg@1.2.3", ("@scope/pkg", "1.2.3")),
            ("npm", "@scope/pkg", ("@scope/pkg", None)),
            ("npm", "pkg@latest", ("pkg", None)),
            ("npm", "pkg@1.2.3-beta.1", ("pkg", "1.2.3-beta.1")),
            ("npm", "pkg", ("pkg", None)),
            ("pypi", "pkg==1.0", ("pkg", "1.0")),
            ("pypi", "pkg[extra]==1.0", ("pkg", "1.0")),
            ("pypi", "pkg@1.0", ("pkg", "1.0")),
            ("pypi", "pkg>=1.0", ("pkg", None)),
            ("pypi", "pkg[extra]", ("pkg", None)),
            ("pypi", "pkg~=1.0", ("pkg", None)),
            ("pypi", "pkg!=1.0", ("pkg", None)),
            ("pypi", "pkg<2", ("pkg", None)),
            ("pypi", "pkg", ("pkg", None)),
            ("image", "img@sha256:abc", ("img", "sha256:abc")),
            ("image", "img@", ("img", None)),
            ("image", "img:1.0", ("img", "1.0")),
            ("image", "img:", ("img", None)),
            ("image", "host:5000/img", ("host:5000/img", None)),
            ("image", "host:5000/img:2", ("host:5000/img", "2")),
            ("image", "img", ("img", None)),
            ("go", "example.com/x@v1.2.3", ("example.com/x", "v1.2.3")),
            ("go", "example.com/x@latest", ("example.com/x", None)),
            ("swift", "owner/repo@1.2.3", ("owner/repo", "1.2.3")),
            ("swift", "owner/repo@main", ("owner/repo", None)),
            ("swift", "owner/repo", ("owner/repo", None)),
        ],
    )
    def test_each_kind_of_spec_reads_to_a_name_and_the_one_release_it_pins_or_none(
        self, kind: str, spec: str, expected: tuple[str, str | None]
    ) -> None:
        assert getattr(LaunchSpecs, f"{kind}_split")(spec) == expected

    def test_a_pin_is_asked_of_each_kind_by_the_same_reading(self) -> None:
        assert LaunchPins.npm_pinned("pkg@1.2.3") is True
        assert LaunchPins.npm_pinned("pkg") is False
        assert LaunchPins.pypi_pinned("pkg==1.0") is True
        assert LaunchPins.pypi_pinned("pkg>=1.0") is False
        assert LaunchPins.image_pinned("img@sha256:abc") is True
        assert LaunchPins.image_pinned("img:1.0") is False
        assert LaunchPins.go_pinned("example.com/x@v1.2.3") is True
        assert LaunchPins.go_pinned("example.com/x@latest") is False
        assert LaunchPins.swift_pinned("owner/repo@1.2.3") is True
        assert LaunchPins.swift_pinned("owner/repo@main") is False
        assert LaunchPins.maven_pinned("g:a:1.0") is True
        assert LaunchPins.maven_pinned("g:a:LATEST") is False
        assert LaunchPins.gem_pinned("tool@1.2.3") is True
        assert LaunchPins.gem_pinned("tool") is False
        assert LaunchPins.nix_pinned(f"github:o/r/{REV}#x") is True
        assert LaunchPins.nix_pinned("github:o/r#x") is False
        assert LaunchPins.conda_pinned("pkg=1.0") is True
        assert LaunchPins.conda_pinned("pkg") is False
        assert LaunchPins.nuget_pinned("Pkg@1.2.3") is True
        assert LaunchPins.nuget_pinned("Pkg") is False


class TestLaunch:
    def test_a_command_that_is_no_known_launcher_downloads_nothing(self) -> None:
        assert McpConfigs.launched_package("python", ["server.py"]) is None

    def test_a_windows_launcher_path_is_read_by_its_program_name(self) -> None:
        assert McpConfigs.program("C:\\Program Files\\nodejs\\NPX.CMD") == "npx"
        assert McpConfigs.launched_package("npx.cmd", ["-y", "pkg@1.0.0"]) == (
            "npm",
            "pkg@1.0.0",
            True,
        )

    def test_a_launcher_made_of_two_words_is_found_by_its_second_word_and_skips_its_marker(
        self,
    ) -> None:
        found = McpConfigs.launched_package("dotnet", ["tool", "exec", "Pkg@1.2.3"])
        assert found is None or found[0] == "nuget"
        assert McpConfigs.launched_package("go", ["run", "example.com/x@v1.2.3"]) == (
            "gomod",
            "example.com/x@v1.2.3",
            True,
        )
        assert McpConfigs.launched_package("go", ["build", "example.com/x@v1.2.3"]) is None

    def test_a_launcher_with_no_package_among_its_words_downloads_nothing(self) -> None:
        assert McpConfigs.launched_package("npx", ["-y"]) is None


class TestDialects:
    def test_zed_nests_the_launch_under_command_and_opencode_writes_one_list(self) -> None:
        zed = '{"context_servers": {"z": {"command": {"path": "npx", "args": ["-y", "p"], "env": {"A": "1"}}}}}'
        ((name, server),) = McpConfigs.mcp_servers("settings.json", zed)
        assert (name, server["command"], server["args"], server["env"]) == (
            "z",
            "npx",
            ["-y", "p"],
            {"A": "1"},
        )
        opencode = '{"mcp": {"o": {"command": ["npx", "-y", "p"], "environment": {"B": "2"}}}}'
        ((name, server),) = McpConfigs.mcp_servers("opencode.json", opencode)
        assert (server["command"], server["args"], server["env"]) == (
            "npx",
            ["-y", "p"],
            {"B": "2"},
        )

    def test_a_server_that_is_not_an_object_and_a_document_that_is_not_an_object_declare_none(
        self,
    ) -> None:
        assert McpConfigs.mcp_servers("a.json", '{"mcpServers": {"s": 5}}') == []
        assert McpConfigs.mcp_servers("a.json", "[1]") == []
        assert McpConfigs.mcp_servers("a.json", '{"mcpServers": []}') == []
        assert McpConfigs.mcp_servers("a.json", "not json at all") == []

    def test_toml_that_does_not_parse_or_has_no_servers_table_declares_none(self) -> None:
        assert McpConfigs.mcp_servers("c.toml", "[[[") == []
        assert McpConfigs.mcp_servers("c.toml", "x = 1\n") == []
        found = McpConfigs.mcp_servers("c.toml", '[mcp_servers.s]\ncommand = "npx"\nargs = ["p"]\n')
        assert found == [("s", {"command": "npx", "args": ["p"]})]

    def test_json_with_comments_and_trailing_commas_is_read(self) -> None:
        text = '{\n  // a note\n  "mcpServers": {"s": {"command": "npx", /* inline */ "args": ["p",],},},\n}\n'
        assert [n for n, _ in McpConfigs.mcp_servers("a.json", text)] == ["s"]

    def test_a_comment_marker_inside_a_string_is_kept_and_an_unclosed_string_or_comment_ends_the_text(
        self,
    ) -> None:
        assert McpConfigs.without_comments('{"u": "http://x"} // tail') == '{"u": "http://x"} '
        assert McpConfigs.without_comments("a /* open") == "a /* open"
        assert McpConfigs.without_comments('"unclosed \\') == '"unclosed \\'
        assert McpConfigs.without_comments('"a\\\n"') == '"a\\\n"'
        assert McpConfigs.without_comments('"x\\"y" // c') == '"x\\"y" '
        assert McpConfigs.without_comments("a /* b */ c /* d") == "a  c /* d"

    def test_continue_lists_servers_with_flow_or_block_args_and_env(self) -> None:
        text = (
            "mcpServers:\n"
            '  - name: one\n    command: npx\n    args: ["-y", \'p\']\n    env:\n      A: "1"\n      B: two\n'
            "  - name: two\n    command: uvx\n    args:\n      - tool\n      - --flag\n"
            "  - name: three\n    url: https://x.example/mcp\n"
            "  - name: empty\n"
        )
        found = dict(McpConfigs.mcp_servers("config.yaml", text))
        assert found["one"]["args"] == ["-y", "p"]
        assert found["one"]["env"] == {"A": "1", "B": "two"}
        assert found["two"]["args"] == ["tool", "--flag"]
        assert found["three"]["url"] == "https://x.example/mcp"
        assert "empty" not in found

    def test_continue_text_before_its_server_block_and_an_env_with_no_server_are_skipped(
        self,
    ) -> None:
        assert McpConfigs.mcp_servers("config.yaml", "name: x\nenv:\n  A: 1\n") == []
        text = "mcpServers:\n  env:\n    A: 1\n  - name: s\n    command: npx\n"
        assert [n for n, _ in McpConfigs.mcp_servers("config.yaml", text)] == ["s"]

    def test_a_continue_folder_file_is_read_as_yaml_whatever_its_extension(self) -> None:
        text = "mcpServers:\n  - name: s\n    command: npx\n"
        assert [n for n, _ in McpConfigs.mcp_servers("repo/.continue/mcpServers/s.txt", text)] == [
            "s"
        ]

    def test_command_fields_in_every_shape_become_command_strings(self) -> None:
        assert McpConfigs._command_strings("a b") == ["a b"]
        assert McpConfigs._command_strings(["a", 1]) == ["a 1"]
        assert McpConfigs._command_strings([]) == []
        assert McpConfigs._command_strings({"x": "a", "y": ["b", "c"]}) == ["a", "b c"]
        assert McpConfigs._command_strings(5) == []

    def test_hook_commands_come_from_nested_hooks_and_from_the_entry_itself(self) -> None:
        hooks = {
            "PreToolUse": [
                {"hooks": [{"command": "a"}, {"command": 5}, "junk"], "command": "b"},
                "junk",
            ],
            "Other": "not a list",
        }
        assert McpConfigs._hook_commands(hooks) == ["a", "b"]


class TestDialectDetails:
    def test_a_continue_server_with_no_name_is_called_server_and_values_lose_their_quotes(
        self,
    ) -> None:
        text = "mcpServers:\n  - command: 'npx'\n    args:\n      - '-y'\n      - \"pkg\"\n"
        assert McpConfigs.mcp_servers("config.yaml", text) == [
            ("server", {"command": "npx", "args": ["-y", "pkg"]})
        ]

    def test_a_vs_code_file_declares_servers_under_its_own_key(self) -> None:
        text = '{"servers": {"s": {"command": "npx"}}}'
        assert McpConfigs.mcp_servers(".vscode/mcp.json", text) == [("s", {"command": "npx"})]

    def test_zed_keeps_the_outer_arguments_when_the_command_object_has_none(self) -> None:
        text = '{"context_servers": {"z": {"args": ["outer"], "env": {"A": "1"}, "command": {"path": "npx"}}}}'
        ((_, server),) = McpConfigs.mcp_servers("settings.json", text)
        assert (server["command"], server["args"], server["env"]) == ("npx", ["outer"], {"A": "1"})

    def test_an_environment_key_is_not_copied_over_an_env_the_server_already_has(self) -> None:
        text = '{"mcp": {"o": {"command": "x", "env": {"A": "1"}, "environment": {"B": "2"}}}}'
        ((_, server),) = McpConfigs.mcp_servers("opencode.json", text)
        assert server["env"] == {"A": "1"}

    def test_a_continue_env_block_ends_at_the_first_line_that_is_not_indented_deeper(self) -> None:
        text = "mcpServers:\n  - name: s\n    command: npx\n    env:\n      A: 1\n    args: [x]\n"
        ((_, server),) = McpConfigs.mcp_servers("config.yaml", text)
        assert server["env"] == {"A": "1"}
        assert server["args"] == ["x"]

    def test_a_line_comment_ends_at_the_newline_and_keeps_it(self) -> None:
        assert McpConfigs.without_comments("a // c\nb") == "a \nb"
        assert McpConfigs.without_comments("a // c") == "a "

    def test_a_block_comment_is_removed_whole_and_the_text_after_it_kept(self) -> None:
        assert McpConfigs.without_comments("a /* c */b") == "a b"
        assert McpConfigs.without_comments("/**/x") == "x"

    def test_a_string_closes_at_its_quote_and_an_escaped_quote_does_not_close_it(self) -> None:
        assert McpConfigs._string_end('"ab" tail', 0) == 4
        assert McpConfigs._string_end('"a\\"b" tail', 0) == 6
        assert McpConfigs._string_end('"a\\\\" tail', 0) == 5
        assert McpConfigs._string_end('"abc', 0) == -4
        assert McpConfigs._string_end('"a\\', 0) == -2

    def test_a_windows_launcher_is_read_by_its_program_name_without_either_extension(self) -> None:
        assert McpConfigs.program("C:\\tools\\Docker.EXE") == "docker"
        assert McpConfigs.program("/usr/bin/uvx") == "uvx"
