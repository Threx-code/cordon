"""A command that fetches a release and runs it in one step is checked like an install: the package it names, and a warning for each flag that moves where it comes from (`mcp/packages.py`)."""

from __future__ import annotations

import pytest

from cordon_scanner.detect.agents.mcp_servers.declarations import McpConfigs
from cordon_scanner.mcp.packages import ECOSYSTEMS, InstallCommand

REV = "a" * 40


class _Kit:
    @staticmethod
    def packages(text: str) -> list[tuple[str, str, str | None]]:
        return [(p.ecosystem, p.name, p.version) for p in InstallCommand.parse(text).packages]


class TestLaunchersNameAPackage:
    @pytest.mark.parametrize(
        ("command", "expected"),
        [
            ("go run example.com/x/cmd@v1.2.3", ("gomod", "example.com/x/cmd", "v1.2.3")),
            ("dnx Acme.Tool@1.2.3 --yes", ("nuget", "Acme.Tool", "1.2.3")),
            ("dotnet dnx Acme.Tool --version 1.2.3", ("nuget", "Acme.Tool", "1.2.3")),
            ("dotnet tool exec Acme.Tool --version 2.0.0", ("nuget", "Acme.Tool", "2.0.0")),
            ("jbang org.acme:tool:1.0.0 arg", ("maven", "org.acme:tool", "1.0.0")),
            ("gem exec -v 1.2.3 notes-server run", ("rubygems", "notes-server", "1.2.3")),
            (f"nix run github:owner/repo/{REV}#x", ("nix", "owner/repo", REV)),
            ("deno run npm:pkg@1.2.3", ("npm", "pkg", "1.2.3")),
            ("pixi exec --spec notes=1.0 notes", ("conda", "notes", "1.0")),
            ("mint run owner/repo@1.2.3", ("swift", "owner/repo", "1.2.3")),
        ],
    )
    def test_each_launcher_command_names_the_package_it_runs(
        self, command: str, expected: tuple[str, str, str | None]
    ) -> None:
        assert _Kit.packages(command) == [expected]

    def test_a_command_that_runs_a_local_package_or_no_package_names_none(self) -> None:
        assert _Kit.packages("go run ./cmd/tool") == []
        assert _Kit.packages("docker ps") == []
        assert _Kit.packages("deno run main.ts") == []
        assert _Kit.packages("jbang script.java") == []

    def test_a_container_image_is_scanned_as_an_image_not_checked_as_an_installed_package(
        self,
    ) -> None:
        assert _Kit.packages("docker run --rm -i ghcr.io/o/img:1.2") == []
        assert _Kit.packages("podman run -i quay.io/o/img:2") == []

    def test_every_ecosystem_a_server_is_launched_from_is_one_a_package_check_accepts(self) -> None:
        assert McpConfigs.launcher_ecosystems() <= set(ECOSYSTEMS)


class TestFlagsThatMoveTheSource:
    @pytest.mark.parametrize(
        ("command", "flag"),
        [
            ("dotnet dnx Acme.Tool --source https://feed.invalid/index.json", "--source"),
            ("dotnet tool exec Acme.Tool --add-source https://feed.invalid/v3", "--add-source"),
            ("dotnet dnx Acme.Tool --source=https://feed.invalid/index.json", "--source"),
            ("jbang --repos https://repo.invalid/m2 org.acme:tool:1.0.0", "--repos"),
            ("gem exec --source https://gems.invalid notes-server", "--source"),
            ("gem exec -s https://gems.invalid notes-server", "-s"),
            ("pixi exec -c https://conda.invalid/chan notes", "-c"),
            ("pixi exec --channel https://conda.invalid/chan notes", "--channel"),
        ],
    )
    def test_a_flag_that_names_another_source_is_warned_of_and_its_value_is_not_the_package(
        self, command: str, flag: str
    ) -> None:
        parsed = InstallCommand.parse(command)
        assert len(parsed.packages) == 1
        assert parsed.packages[0].name in {"Acme.Tool", "org.acme:tool", "notes-server", "notes"}
        assert len(parsed.warnings) == 1 and parsed.warnings[0].startswith(flag)

    def test_a_second_source_is_called_dependency_confusion(self) -> None:
        parsed = InstallCommand.parse(
            "dotnet tool exec Acme.Tool --add-source https://feed.invalid/v3"
        )
        assert "dependency confusion" in parsed.warnings[0]


class TestToolsDeclareTheirOwnFlags:
    def test_the_npm_family_reads_each_tools_own_valued_flags(self) -> None:
        # -w names a workspace in npm, and is a switch in pnpm: its next word is a package.
        assert _Kit.packages("npm install -w web left-pad") == [("npm", "left-pad", None)]
        assert _Kit.packages("pnpm add -w left-pad") == [("npm", "left-pad", None)]

    def test_a_flag_of_pip_and_a_flag_of_gem_with_the_same_spelling_mean_their_own_thing(
        self,
    ) -> None:
        pip = InstallCommand.parse("pip install -i https://idx.invalid/simple requests")
        assert len(pip.warnings) == 1 and pip.warnings[0].startswith(
            "-i https://idx.invalid/simple"
        )
        gem = InstallCommand.parse("gem install -i /tmp/gems rake")
        assert gem.warnings == []
        assert [p.name for p in gem.packages] == ["rake"]

    @pytest.mark.parametrize(
        "command",
        [
            "cargo add --registry corp serde",
            "cargo install --index https://idx.invalid ripgrep",
            "gem install --source https://gems.invalid rake",
            "composer require --repository https://repo.invalid a/b",
            "nuget install Acme -Source https://feed.invalid",
            "dotnet add package Acme --source https://feed.invalid",
            "uvx --extra-index-url https://idx.invalid tool",
            "bunx --registry https://r.invalid pkg",
        ],
    )
    def test_every_tool_that_can_change_its_source_warns(self, command: str) -> None:
        assert len(InstallCommand.parse(command).warnings) == 1
