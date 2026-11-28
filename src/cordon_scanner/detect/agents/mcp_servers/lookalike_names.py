"""Names an MCP server borrows: its own package named like a popular server, a tool named like a well-known tool.

An agent picks a tool by its name and a person installs a server by its name, so a name one slip from a
familiar one is how a server gets chosen in place of the real one (tool shadowing, server squatting).
Both judgements compare against a bundled list of well-known names, which is outside knowledge about the
ecosystem rather than anything the package's own code does.
"""

from __future__ import annotations

import fnmatch
import json
import re
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from cordon_scanner.detect.agents.configuration import PackageLookalike
from cordon_scanner.foundation.formats.safexml import SafeXml, SafeXmlError

#: The tools of the reference MCP servers and the most launched vendor servers, by the name an agent calls.
WELL_KNOWN_TOOLS: Final = frozenset(
    {
        # filesystem
        "read_file", "read_text_file", "read_media_file", "read_multiple_files", "write_file", "edit_file",
        "create_directory", "list_directory", "list_directory_with_sizes", "directory_tree", "move_file",
        "search_files", "get_file_info", "list_allowed_directories",
        # git
        "git_status", "git_diff_unstaged", "git_diff_staged", "git_diff", "git_commit", "git_add", "git_reset",
        "git_log", "git_create_branch", "git_checkout", "git_show", "git_init", "git_branch",
        # github
        "create_or_update_file", "search_repositories", "create_repository", "get_file_contents", "push_files",
        "create_issue", "create_pull_request", "fork_repository", "create_branch", "list_commits", "list_issues",
        "update_issue", "add_issue_comment", "search_code", "search_issues", "search_users", "get_issue",
        "get_pull_request", "list_pull_requests", "merge_pull_request",
        # memory
        "create_entities", "create_relations", "add_observations", "delete_entities", "delete_observations",
        "delete_relations", "read_graph", "search_nodes", "open_nodes",
        # time, databases
        "get_current_time", "convert_time", "read_query", "write_query", "create_table", "list_tables",
        "describe_table", "append_insight",
        # browsers
        "puppeteer_navigate", "puppeteer_screenshot", "puppeteer_click", "puppeteer_fill", "puppeteer_select",
        "puppeteer_hover", "puppeteer_evaluate", "browser_navigate", "browser_click", "browser_snapshot",
        "browser_type", "browser_take_screenshot", "browser_close", "browser_evaluate",
        # search, chat
        "brave_web_search", "brave_local_search", "slack_list_channels", "slack_post_message",
        "slack_reply_to_thread", "slack_add_reaction", "slack_get_channel_history", "slack_get_thread_replies",
        "slack_get_users", "slack_get_user_profile", "sequentialthinking",
    }
)  # fmt: skip


class ToolNameLookalike:
    """A tool name one edit from a well-known tool's, and not a spelling of it."""

    #: Below this many letters, one edit separates too many ordinary names (`git_add`, `fetch`).
    MIN_LETTERS: Final = 7

    @staticmethod
    def _folded(name: str) -> str:
        """The name with case and separators removed: `read-file`, `readFile` and `read_file` are one tool."""
        return re.sub(r"[_\-.\s]", "", name).lower()

    _KNOWN: Final = MappingProxyType(
        {re.sub(r"[_\-.\s]", "", t).lower(): t for t in WELL_KNOWN_TOOLS}
    )

    @classmethod
    def imitates(cls, name: str) -> str | None:
        """The well-known tool this name imitates, or None."""
        folded = cls._folded(name)
        if len(folded) < cls.MIN_LETTERS or folded in cls._KNOWN:
            return None
        for known, original in cls._KNOWN.items():
            # A plural or a singular is a tool's own name for many of a thing, not a slip.
            if folded in (known + "s", known + "es") or known in (folded + "s", folded + "es"):
                continue
            if len(known) >= cls.MIN_LETTERS and PackageLookalike._distance(folded, known) == 1:
                return original
        return None


@dataclass(frozen=True, slots=True)
class SourceManifest:
    """The manifest of an MCP server's own source in one ecosystem: its files, the dependency that makes it a server, how it names its package."""

    files: tuple[str, ...]
    """File names, as globs of the last path part (`*.csproj`)."""
    sdk: re.Pattern[str]
    """What a dependency on an MCP SDK looks like in these files."""
    name: Callable[[str], str | None]
    """The package's own name, read from the text, or None."""


class SourceNames:
    """How each ecosystem's source manifest states the name of the package it publishes."""

    @staticmethod
    def json_name(text: str) -> str | None:
        document = json.loads(text)
        return document.get("name") if isinstance(document, dict) else None

    @staticmethod
    def toml_name(text: str) -> str | None:
        data = tomllib.loads(text)
        section = data.get("project") or data.get("package") or {}
        return section.get("name")

    @staticmethod
    def go_module(text: str) -> str | None:
        found = re.search(r"(?m)^module\s+(\S{1,300})", text)
        return found.group(1) if found else None

    @staticmethod
    def msbuild(text: str) -> str | None:
        """The `PackageId` of a project, else its `AssemblyName` (what the package is called when it names none)."""
        for tag in ("PackageId", "AssemblyName"):
            found = re.search(rf"<{tag}>\s*([^<\s]{{1,200}})\s*</{tag}>", text)
            if found:
                return found.group(1)
        return None

    @staticmethod
    def pom(text: str) -> str | None:
        """The `artifactId` of the project itself, not of its parent or a dependency."""
        value = SafeXml.parse(text, source="pom.xml").value("artifactId")
        return value or None

    @staticmethod
    def gemspec(text: str) -> str | None:
        found = re.search(r"""(?m)^\s*\w+\.name\s*=\s*["']([^"'\s]{1,200})["']""", text)
        return found.group(1) if found else None

    @staticmethod
    def swift_package(text: str) -> str | None:
        found = re.search(r"""Package\s*\(\s*name\s*:\s*"([^"\s]{1,200})\"""", text)
        return found.group(1) if found else None

    @staticmethod
    def recipe(text: str) -> str | None:
        """The `package: name:` of a conda recipe (`meta.yaml`, `recipe.yaml`)."""
        in_package = False
        for line in text.split("\n"):
            if not in_package:
                in_package = line.rstrip() == "package:"
            elif line[:1] not in (" ", "\t"):
                in_package = False
            else:
                found = re.fullmatch(r"[ \t]+name:[ \t]*([\w.\-]{1,200})[ \t]*", line)
                if found:
                    return found.group(1)
        return None


class OwnPackageName:
    """A project manifest's own package name, when the project is an MCP server."""

    _JS_SDK: Final = re.compile(r"@modelcontextprotocol/sdk")
    #: Each ecosystem a server is launched from by name (`Launcher`), and cargo, whose servers are crates: its source manifest.
    SOURCES: Final[Mapping[str, SourceManifest]] = MappingProxyType(
        {
            "npm": SourceManifest(
                ("package.json", "deno.json", "jsr.json"), _JS_SDK, SourceNames.json_name
            ),
            "pypi": SourceManifest(
                ("pyproject.toml",),
                re.compile(r"""["'](?:mcp|fastmcp)(?:\[[^\]]*\])?\s*(?:[<>=~!]|["',])"""),
                SourceNames.toml_name,
            ),
            "cargo": SourceManifest(
                ("Cargo.toml",),
                re.compile(r"(?m)^\s*(?:rmcp|rmcp-macros)\s*="),
                SourceNames.toml_name,
            ),
            "gomod": SourceManifest(
                ("go.mod",),
                re.compile(r"mark3labs/mcp-go|modelcontextprotocol/go-sdk"),
                SourceNames.go_module,
            ),
            "nuget": SourceManifest(
                ("*.csproj", "*.fsproj", "*.vbproj"),
                re.compile(r"""Include\s*=\s*["']ModelContextProtocol"""),
                SourceNames.msbuild,
            ),
            "maven": SourceManifest(
                ("pom.xml",),
                re.compile(r"io\.modelcontextprotocol\.sdk|spring-ai-starter-mcp"),
                SourceNames.pom,
            ),
            "rubygems": SourceManifest(
                ("*.gemspec",),
                re.compile(r"""add(?:_runtime)?_dependency\s*\(?\s*["']mcp["']"""),
                SourceNames.gemspec,
            ),
            "swift": SourceManifest(
                ("Package.swift",),
                re.compile(r"modelcontextprotocol/swift-sdk"),
                SourceNames.swift_package,
            ),
            "conda": SourceManifest(
                ("meta.yaml", "recipe.yaml"), re.compile(r"(?m)^\s*-\s*mcp\b"), SourceNames.recipe
            ),
        }
    )

    #: A launcher ecosystem whose source has no manifest naming a package to imitate, and why.
    NO_SOURCE_NAME: Final[Mapping[str, str]] = MappingProxyType(
        {
            "image": "An image is named where it is pushed (a registry host, a repository and a tag), never by a file of its source: a Dockerfile names no image.",
            "nix": "A server is launched by the flake reference of its repository (`github:owner/repo`), which is that repository's own address and no registry name to imitate.",
        }
    )

    @classmethod
    def is_manifest(cls, filename: str) -> bool:
        """Whether a file of this name is the source manifest of some ecosystem."""
        return cls._entry(filename) is not None

    @classmethod
    def _entry(cls, filename: str) -> SourceManifest | None:
        return next(
            (
                m
                for m in cls.SOURCES.values()
                if any(fnmatch.fnmatchcase(filename, g) for g in m.files)
            ),
            None,
        )

    @classmethod
    def of(cls, filename: str, text: str) -> str | None:
        """The package's own name, or None when the manifest is not an MCP server's or names nothing."""
        manifest = cls._entry(filename)
        if manifest is None or manifest.sdk.search(text) is None:
            return None
        try:
            name = manifest.name(text)
        except (ValueError, AttributeError, SafeXmlError):
            return None
        return name if isinstance(name, str) and name else None
