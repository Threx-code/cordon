"""An MCP server's own manifest, read in every ecosystem a server can be launched from (`detect/agents/mcp_servers/lookalike_names.py`)."""

from __future__ import annotations

import pytest

from cordon_scanner.detect.agents.mcp_servers.declarations import McpConfigs
from cordon_scanner.detect.agents.mcp_servers.lookalike_names import OwnPackageName
from cordon_scanner.ecosystems.launchers import NoLauncher
from cordon_scanner.ecosystems.registry import EcosystemRegistry

MANIFESTS = {
    "package.json": (
        '{"name": "notes-server", "dependencies": {"@modelcontextprotocol/sdk": "1"}}',
        "notes-server",
    ),
    "deno.json": (
        '{"name": "@acme/notes", "imports": {"sdk": "npm:@modelcontextprotocol/sdk@1"}}',
        "@acme/notes",
    ),
    "pyproject.toml": (
        '[project]\nname = "notes-server"\ndependencies = ["mcp>=1.10"]\n',
        "notes-server",
    ),
    "Cargo.toml": (
        '[package]\nname = "notes-server"\n[dependencies]\nrmcp = "0.2"\n',
        "notes-server",
    ),
    "go.mod": (
        "module example.invalid/notes\nrequire github.com/mark3labs/mcp-go v0.32.0\n",
        "example.invalid/notes",
    ),
    "Notes.csproj": (
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><PackageId>Acme.Notes</PackageId></PropertyGroup>'
        '<ItemGroup><PackageReference Include="ModelContextProtocol" Version="0.3.0" /></ItemGroup></Project>',
        "Acme.Notes",
    ),
    "pom.xml": (
        "<project><groupId>invalid.acme</groupId><artifactId>notes-server</artifactId><version>1</version>"
        "<dependencies><dependency><groupId>io.modelcontextprotocol.sdk</groupId><artifactId>mcp</artifactId>"
        "</dependency></dependencies></project>",
        "notes-server",
    ),
    "notes.gemspec": (
        'Gem::Specification.new do |spec|\n  spec.name = "notes-server"\n  spec.add_dependency "mcp", "~> 0.1"\nend\n',
        "notes-server",
    ),
    "Package.swift": (
        '// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: "NotesServer",\n'
        '  dependencies: [.package(url: "https://github.com/modelcontextprotocol/swift-sdk.git", from: "0.9.0")])\n',
        "NotesServer",
    ),
    "recipe.yaml": (
        "package:\n  name: notes-server\n  version: 1.0\nrequirements:\n  run:\n    - python\n    - mcp >=1.0\n",
        "notes-server",
    ),
}


class TestEveryLauncherEcosystem:
    @pytest.mark.parametrize(("filename", "case"), sorted(MANIFESTS.items()))
    def test_a_manifest_of_an_mcp_server_names_its_package(
        self, filename: str, case: tuple[str, str]
    ) -> None:
        text, name = case
        assert OwnPackageName.is_manifest(filename) is True
        assert OwnPackageName.of(filename, text) == name

    @pytest.mark.parametrize(("filename", "case"), sorted(MANIFESTS.items()))
    def test_the_same_manifest_without_an_mcp_sdk_names_nothing(
        self, filename: str, case: tuple[str, str]
    ) -> None:
        text, _ = case
        for marker in ("modelcontextprotocol", "ModelContextProtocol", "mcp", "rmcp"):
            text = text.replace(marker, "other")
        assert OwnPackageName.of(filename, text) is None

    def test_every_ecosystem_a_server_is_launched_from_has_a_source_manifest(self) -> None:
        covered = set(OwnPackageName.SOURCES) | set(OwnPackageName.NO_SOURCE_NAME)
        assert McpConfigs.launcher_ecosystems() <= covered

    def test_an_ecosystem_with_no_source_manifest_gives_a_reason_and_is_not_also_read(self) -> None:
        assert not set(OwnPackageName.SOURCES) & set(OwnPackageName.NO_SOURCE_NAME)
        assert all(len(reason) >= 20 for reason in OwnPackageName.NO_SOURCE_NAME.values())

    def test_every_other_ecosystem_says_in_its_own_declaration_why_no_command_launches_it(
        self,
    ) -> None:
        for ecosystem in EcosystemRegistry.all_ecosystems():
            if (
                ecosystem.id in OwnPackageName.SOURCES
                or ecosystem.id in OwnPackageName.NO_SOURCE_NAME
            ):
                continue
            assert isinstance(ecosystem.mcp_launch, NoLauncher), ecosystem.id
            assert len(ecosystem.mcp_launch.reason) >= 20, ecosystem.id

    def test_a_source_manifest_that_does_not_parse_names_nothing(self) -> None:
        assert (
            OwnPackageName.of(
                "pom.xml",
                "<project><artifactId>mcp</artifactId><dependency>io.modelcontextprotocol",
            )
            is None
        )
        assert OwnPackageName.of("Notes.csproj", "<Project><PackageId>") is None
        assert OwnPackageName.of("recipe.yaml", "package:\n  name: [\nmcp") is None

    def test_a_name_that_is_not_a_text_or_is_empty_is_no_name(self) -> None:
        sdk = '"dependencies": {"@modelcontextprotocol/sdk": "1"}'
        assert OwnPackageName.of("package.json", '{"name": 5, ' + sdk + "}") is None
        assert OwnPackageName.of("package.json", '{"name": "", ' + sdk + "}") is None
        assert OwnPackageName.of("package.json", "[" + sdk + "]") is None
