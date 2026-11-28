"""The device inventory (`cloud/device.py`) at the edges: where each platform keeps its settings, a file too large or unreadable to read, MCP servers in
each shape, registries, editor extensions by folder and by manifest, what the extension verdicts report, and the payload a home directory yields.
A home is a temporary directory; nothing outside it is read."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud import CloudError
from cordon_scanner.cloud import device as device_module
from cordon_scanner.cloud.agent.report_queue import ReportQueue
from cordon_scanner.cloud.device import SCHEMA, DeviceInventory, Source
from cordon_scanner.detect.agents.extensions import ExtensionVerdicts


class Home:
    @staticmethod
    def write(home: Path, relative: str, text: str) -> Path:
        path = home / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    @staticmethod
    def extension(home: Path, editor_dir: str, folder: str, manifest: Any = None) -> Path:
        path = home / editor_dir / folder
        path.mkdir(parents=True)
        if manifest is not None:
            text = manifest if isinstance(manifest, str) else json.dumps(manifest)
            (path / "package.json").write_text(text, encoding="utf-8")
        return path


class TestWhereAPlatformKeepsItsSettings:
    def test_macos_keeps_them_under_library(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(sys, "platform", "darwin")
        home = Path("/home/dev")
        assert DeviceInventory._app_support(home) == home / "Library" / "Application Support"

    def test_windows_keeps_them_where_appdata_says_or_under_the_home(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setenv("APPDATA", "/roaming")
        assert DeviceInventory._app_support(Path("/home/dev")) == Path("/roaming")
        monkeypatch.delenv("APPDATA")
        assert DeviceInventory._app_support(Path("/home/dev")) == Path("/home/dev/AppData/Roaming")

    def test_linux_keeps_them_where_xdg_says_or_under_dot_config(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setenv("XDG_CONFIG_HOME", "/xdg")
        assert DeviceInventory._app_support(Path("/home/dev")) == Path("/xdg")
        monkeypatch.delenv("XDG_CONFIG_HOME")
        assert DeviceInventory._app_support(Path("/home/dev")) == Path("/home/dev/.config")


class TestEveryPathTheCommandMayRead:
    def test_agents_commands_and_skills_present_are_listed_by_their_logical_names(
        self, tmp_path: Path
    ) -> None:
        Home.write(tmp_path, ".claude/agents/reviewer.md", "x")
        Home.write(tmp_path, ".claude/commands/deploy.md", "x")
        Home.write(tmp_path, ".claude/skills/pdf/SKILL.md", "x")
        Home.write(tmp_path, ".claude/skills/pdf/notes.txt", "x")
        logical = {s.logical for s in DeviceInventory.sources(tmp_path)}
        assert {
            "home/.claude/agents/reviewer.md",
            "home/.claude/commands/deploy.md",
            "home/.claude/skills/pdf/SKILL.md",
        } <= logical
        assert not any("notes.txt" in name for name in logical)

    def test_a_home_with_none_of_them_lists_only_the_fixed_ones(self, tmp_path: Path) -> None:
        logical = [s.logical for s in DeviceInventory.sources(tmp_path)]
        assert "home/.claude/settings.json" in logical
        assert not any(name.startswith("home/.claude/agents/") for name in logical)

    def test_at_most_two_hundred_of_each_folder_are_listed(self, tmp_path: Path) -> None:
        for i in range(205):
            Home.write(tmp_path, f".claude/agents/a{i:03}.md", "x")
        agents = [s for s in DeviceInventory.sources(tmp_path) if "/agents/" in s.logical]
        assert len(agents) == 200


class TestReadingAFile:
    def test_a_file_within_the_limit_is_read(self, tmp_path: Path) -> None:
        path = Home.write(tmp_path, "a.json", "{}")
        assert DeviceInventory._read(path) == b"{}"

    def test_a_missing_file_or_a_folder_is_none(self, tmp_path: Path) -> None:
        assert DeviceInventory._read(tmp_path / "missing") is None
        assert DeviceInventory._read(tmp_path) is None

    def test_a_file_past_the_limit_is_not_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = Home.write(tmp_path, "big.json", "x" * 11)
        monkeypatch.setattr(device_module, "MAX_FILE_BYTES", 10)
        assert DeviceInventory._read(path) is None

    def test_a_file_that_cannot_be_opened_is_none(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = Home.write(tmp_path, "a.json", "{}")

        def refuse(self: Path) -> bytes:
            raise PermissionError("denied")

        monkeypatch.setattr(Path, "read_bytes", refuse)
        assert DeviceInventory._read(path) is None


class TestTheHostOfAnAddress:
    @pytest.mark.parametrize(
        ("url", "host"),
        [
            ("https://mcp.example.org/path?key=secret", "https://mcp.example.org"),
            ("  http://localhost:8080/x ", "http://localhost"),
            ("not a url", ""),
            ("", ""),
        ],
    )
    def test_only_the_scheme_and_host_are_kept(self, url: str, host: str) -> None:
        assert DeviceInventory._host(url) == host


class TestMcpServersInEachShape:
    def test_an_address_is_reported_as_its_host_whichever_key_names_it(self) -> None:
        servers = {
            "a": {"url": "https://a.example.org/x?token=1"},
            "b": {"serverUrl": "https://b.example.org"},
            "c": {"httpUrl": "https://c.example.org"},
        }
        entries = DeviceInventory._mcp_entries("claude-code", "home/.claude.json", servers)
        assert [(e["name"], e["transport"], e["endpoint"]) for e in entries] == [
            ("a", "http", "https://a.example.org"),
            ("b", "http", "https://b.example.org"),
            ("c", "http", "https://c.example.org"),
        ]

    def test_a_command_is_reported_by_its_name_with_the_package_it_launches(self) -> None:
        servers = {"files": {"command": "/usr/bin/npx", "args": ["-y", "left-pad@1.3.0", 5, None]}}
        (entry,) = DeviceInventory._mcp_entries("claude-code", "home/.claude.json", servers)
        assert (entry["transport"], entry["command"]) == ("stdio", "npx")
        assert (entry["ecosystem"], entry["package"], entry["pinned"]) == (
            "npm",
            "left-pad@1.3.0",
            True,
        )

    def test_a_command_that_launches_no_package_names_none(self) -> None:
        (entry,) = DeviceInventory._mcp_entries(
            "codex", "home/.codex/config.toml", {"local": {"command": "./server"}}
        )
        assert entry == {
            "tool": "codex",
            "config": "home/.codex/config.toml",
            "name": "local",
            "transport": "stdio",
            "command": "server",
        }

    @pytest.mark.parametrize(
        "servers", [None, [], "x", {"a": "not a mapping"}, {"a": {"command": 5}}]
    )
    def test_anything_else_yields_a_bare_entry_or_none(self, servers: Any) -> None:
        entries = DeviceInventory._mcp_entries("t", "l", servers)
        assert all(set(e) == {"tool", "config", "name"} for e in entries)
        assert len(entries) == (1 if servers == {"a": {"command": 5}} else 0)


class TestTheRegistryAFileNames:
    def source(self, kind: str) -> Source:
        return Source("npm" if kind == "npmrc" else "pip", Path("x"), "home/x", kind)

    def test_npm_names_its_registry_or_the_public_one(self) -> None:
        named = b"//host/:_authToken=secret\nregistry = https://npm.corp.example/repo/\n"
        assert DeviceInventory._registry_of(self.source("npmrc"), named) == {
            "manager": "npm",
            "registry": "https://npm.corp.example",
        }
        assert DeviceInventory._registry_of(self.source("npmrc"), b"") == {
            "manager": "npm",
            "registry": "https://registry.npmjs.org",
        }

    @pytest.mark.parametrize(
        ("text", "registry"),
        [
            ("[global]\nindex-url = https://pip.corp.example/simple\n", "https://pip.corp.example"),
            (
                "[install]\nindex-url = https://install.corp.example/simple\n",
                "https://install.corp.example",
            ),
            ("[global]\ntimeout = 5\n", "https://pypi.org"),
        ],
    )
    def test_pip_names_its_index_or_the_public_one(self, text: str, registry: str) -> None:
        assert DeviceInventory._registry_of(self.source("pip"), text.encode()) == {
            "manager": "pip",
            "registry": registry,
        }

    def test_a_pip_file_that_does_not_parse_names_nothing(self) -> None:
        assert DeviceInventory._registry_of(self.source("pip"), b"no section header\n") is None

    def test_no_token_ever_reaches_the_payload(self) -> None:
        raw = b"registry=https://npm.corp.example/\n//npm.corp.example/:_authToken=npm_SECRET\n"
        assert "SECRET" not in json.dumps(DeviceInventory._registry_of(self.source("npmrc"), raw))


class TestEditorExtensions:
    def test_the_manifest_names_an_extension_before_its_folder_does(self, tmp_path: Path) -> None:
        folder = Home.extension(
            tmp_path,
            ".vscode/extensions",
            "whatever-1.0.0",
            {"publisher": "Pub", "name": "Tool", "version": "2.5.0"},
        )
        assert DeviceInventory._extension_identity(folder) == ("pub.tool", "2.5.0")

    def test_a_manifest_with_no_version_has_an_empty_one(self, tmp_path: Path) -> None:
        folder = Home.extension(tmp_path, "e", "x", {"publisher": "p", "name": "n"})
        assert DeviceInventory._extension_identity(folder) == ("p.n", "")

    @pytest.mark.parametrize(
        "manifest", ["not json", {"name": "only"}, {"publisher": "only"}, "[1]"]
    )
    def test_a_manifest_that_does_not_say_who_published_what_falls_back_to_the_folder(
        self, tmp_path: Path, manifest: Any
    ) -> None:
        folder = Home.extension(tmp_path, "e", "pub.tool-1.2.3", manifest)
        assert DeviceInventory._extension_identity(folder) == ("pub.tool", "1.2.3")

    @pytest.mark.parametrize(
        ("name", "identity"),
        [
            ("Pub.Tool-1.2.3", ("pub.tool", "1.2.3")),
            ("pub.tool-1.2.3-darwin-arm64", ("pub.tool", "1.2.3")),
            ("pub.tool-1.2.3-beta.1", ("pub.tool", "1.2.3-beta.1")),
            ("NoVersionHere", ("noversionhere", "")),
        ],
    )
    def test_a_folder_name_is_read_as_publisher_name_and_version(
        self, tmp_path: Path, name: str, identity: tuple[str, str]
    ) -> None:
        folder = Home.extension(tmp_path, "e", name)
        assert DeviceInventory._extension_identity(folder) == identity

    def test_a_name_past_the_file_system_limit_is_not_matched_by_the_pattern(
        self, tmp_path: Path
    ) -> None:
        name = "a" * 300 + ".b-1.2.3"
        folder = tmp_path / "e" / name
        assert DeviceInventory._extension_identity(folder) == (name.lower(), "")

    def test_each_editors_folder_is_listed_with_the_editor_and_hidden_ones_are_not(
        self, tmp_path: Path
    ) -> None:
        Home.extension(tmp_path, ".vscode/extensions", "pub.one-1.0.0")
        Home.extension(tmp_path, ".cursor/extensions", "pub.two-2.0.0")
        Home.extension(tmp_path, ".vscode/extensions", ".obsolete")
        (tmp_path / ".vscode" / "extensions" / "a-file").write_text("x", encoding="utf-8")
        assert DeviceInventory.installed_extensions(tmp_path) == [
            {"editor": "vscode", "id": "pub.one", "version": "1.0.0"},
            {"editor": "cursor", "id": "pub.two", "version": "2.0.0"},
        ]
        assert DeviceInventory._extensions(tmp_path) == ["pub.one-1.0.0", "pub.two-2.0.0"]

    def test_a_folder_that_cannot_be_listed_is_skipped_and_the_rest_are_not(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Home.extension(tmp_path, ".vscode/extensions", "pub.one-1.0.0")
        Home.extension(tmp_path, ".cursor/extensions", "pub.two-2.0.0")
        real = Path.iterdir

        def iterdir(self: Path) -> Any:
            if ".vscode" in self.parts:
                raise PermissionError("denied")
            return real(self)

        monkeypatch.setattr(Path, "iterdir", iterdir)
        assert [e["id"] for e in DeviceInventory.installed_extensions(tmp_path)] == ["pub.two"]

    def test_no_more_than_the_most_are_listed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(device_module, "MAX_EXTENSIONS", 2)
        for i in range(4):
            Home.extension(tmp_path, ".vscode/extensions", f"pub.e{i}-1.0.0")
        assert len(DeviceInventory.installed_extensions(tmp_path)) == 2
        assert len(DeviceInventory._extensions(tmp_path)) == 2


class Intel:
    """Stands in for the extension intel file: what Microsoft removed and what is widely installed."""

    def __init__(self, removed: dict[str, Any], popular: list[str]) -> None:
        self.data = {"removed": removed, "popular": popular}

    def get(self, key: str) -> Any:
        return self.data.get(key)


class TestWhatTheExtensionVerdictsReport:
    @staticmethod
    def judge(
        monkeypatch: pytest.MonkeyPatch,
        installed: list[dict[str, str]],
        *,
        removed: dict[str, Any] | None = None,
        popular: list[str] | None = None,
        osv: Any = None,
    ) -> list[dict[str, Any]]:
        from cordon_scanner.intel.store import datafile

        monkeypatch.setattr(
            datafile.IntelDataFile,
            "newest",
            staticmethod(lambda name: Intel(removed or {}, popular or [])),
        )
        monkeypatch.setattr(ExtensionVerdicts, "osv", staticmethod(lambda identifier, version: osv))
        return DeviceInventory.extension_findings(installed)

    @staticmethod
    def entry(identifier: str, version: str = "1.0.0", editor: str = "vscode") -> dict[str, str]:
        return {"editor": editor, "id": identifier, "version": version}

    def test_a_malicious_record_is_critical_and_names_the_version(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (found,) = self.judge(
            monkeypatch,
            [self.entry("pub.bad")],
            osv=("MALWARE.EXTENSION.KNOWN.001", "OSV MAL-1 lists it"),
        )
        assert (found["rule_id"], found["severity"], found["category"]) == (
            "MALWARE.EXTENSION.KNOWN.001",
            "critical",
            "malicious",
        )
        assert found["path"] == "extensions/vscode:pub.bad@1.0.0"
        assert (
            "vscode has the extension pub.bad@1.0.0 installed: OSV MAL-1 lists it"
            in found["message"]
        )

    def test_a_record_naming_other_versions_is_low(self, monkeypatch: pytest.MonkeyPatch) -> None:
        (found,) = self.judge(
            monkeypatch,
            [self.entry("pub.mixed", "")],
            osv=("SUSPECT.EXTENSION.MALICIOUS_VERSIONS.001", "other versions were"),
        )
        assert found["severity"] == "low"
        assert found["path"] == "extensions/vscode:pub.mixed"

    @pytest.mark.parametrize(
        ("reason", "rule", "severity"),
        [
            ("Malware", "MALWARE.EXTENSION.REMOVED.001", "critical"),
            ("Potentially malicious behaviour", "MALWARE.EXTENSION.REMOVED.001", "critical"),
            ("Policy violation", "SUSPECT.EXTENSION.REMOVED.001", "high"),
        ],
    )
    def test_an_extension_microsoft_removed_is_reported_by_why(
        self, monkeypatch: pytest.MonkeyPatch, reason: str, rule: str, severity: str
    ) -> None:
        (found,) = self.judge(
            monkeypatch, [self.entry("pub.gone")], removed={"pub.gone": {"reason": reason}}
        )
        assert (found["rule_id"], found["severity"]) == (rule, severity)
        assert f"removed from the Visual Studio Marketplace for: {reason}." in found["message"]

    def test_a_removal_with_no_stated_reason_reports_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert self.judge(monkeypatch, [self.entry("pub.gone")], removed={"pub.gone": {}}) == []

    def test_a_name_one_character_from_a_popular_one_is_a_lookalike(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (found,) = self.judge(
            monkeypatch, [self.entry("ms-python.pythom")], popular=["ms-python.python"]
        )
        assert found["rule_id"] == "SUSPECT.EXTENSION.LOOKALIKE.001"
        assert "differs from the widely installed ms-python.python" in found["message"]

    def test_a_popular_extension_and_an_unrelated_one_are_not_reported(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        installed = [self.entry("ms-python.python"), self.entry("acme.unrelated-tool")]
        assert self.judge(monkeypatch, installed, popular=["ms-python.python"]) == []

    def test_with_no_popular_list_nothing_is_compared(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert self.judge(monkeypatch, [self.entry("ms-python.pythom")], popular=[]) == []

    def test_the_fingerprint_is_stable_and_differs_by_extension(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        osv = ("MALWARE.EXTENSION.KNOWN.001", "listed")
        one = self.judge(monkeypatch, [self.entry("pub.a")], osv=osv)[0]["fingerprint"]
        again = self.judge(monkeypatch, [self.entry("pub.a")], osv=osv)[0]["fingerprint"]
        other = self.judge(monkeypatch, [self.entry("pub.b")], osv=osv)[0]["fingerprint"]
        assert one == again != other
        assert len(one) == 16


class TestTheHooksEachProductRuns:
    def test_a_settings_file_that_is_not_json_installs_no_hook_that_can_be_read(
        self, tmp_path: Path
    ) -> None:
        Home.write(tmp_path, ".claude/settings.json", "not json")
        assert DeviceInventory._hooks(tmp_path, {"claude-code"}) == {"claude-code": False}

    def test_settings_that_run_no_cordon_hook_say_so(self, tmp_path: Path) -> None:
        Home.write(tmp_path, ".claude/settings.json", json.dumps({"hooks": {}}))
        assert DeviceInventory._hooks(tmp_path, {"claude-code"}) == {"claude-code": False}


class TestThePayloadAHomeYields:
    @staticmethod
    def home(tmp_path: Path) -> Path:
        Home.write(tmp_path, ".claude/CLAUDE.md", "Be careful.\n")
        Home.write(
            tmp_path,
            ".claude.json",
            json.dumps(
                {
                    "mcpServers": {"web": {"url": "https://web.example.org/mcp"}},
                    "projects": {
                        "/work/app": {
                            "mcpServers": {
                                "db": {"command": "/usr/bin/uvx", "args": ["db-mcp==1.0"]}
                            }
                        },
                        "/work/other": "not a mapping",
                    },
                }
            ),
        )
        Home.write(tmp_path, ".codex/config.toml", '[mcp_servers.local]\ncommand = "./srv"\n')
        Home.write(tmp_path, ".npmrc", "registry=https://npm.corp.example/\n")
        Home.write(
            tmp_path, ".pip/pip.conf", "[global]\nindex-url = https://pip.corp.example/simple\n"
        )
        Home.write(
            tmp_path,
            ".config/Claude/claude_desktop_config.json",
            json.dumps({"mcpServers": {"fs": {"command": "npx", "args": ["fs-mcp"]}}}),
        )
        Home.extension(tmp_path, ".vscode/extensions", "pub.one-1.0.0")
        Home.extension(tmp_path, ".vscode-server-insiders/extensions", "pub.two-2.0.0")
        return tmp_path

    @pytest.fixture(autouse=True)
    def _platform(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)

    def test_the_inventory_names_what_was_read_and_nothing_else(self, tmp_path: Path) -> None:
        payload = DeviceInventory.collect(self.home(tmp_path))
        inventory = payload["inventory"]
        assert payload["schema"] == SCHEMA
        assert sorted(payload["read"]) == sorted(
            [
                "home/.claude/CLAUDE.md",
                "home/.claude.json",
                "home/.codex/config.toml",
                "home/.npmrc",
                "home/.pip/pip.conf",
                "home/claude_desktop_config.json",
            ]
        )
        assert inventory["tools"] == [
            "claude-code",
            "claude-desktop",
            "codex",
            "npm",
            "pip",
            "vscode",
        ]
        assert {(m["tool"], m["name"]) for m in inventory["mcp_servers"]} == {
            ("claude-code", "web"),
            ("claude-code", "db"),
            ("codex", "local"),
            ("claude-desktop", "fs"),
        }
        assert {r["manager"]: r["registry"] for r in inventory["registries"]} == {
            "npm": "https://npm.corp.example",
            "pip": "https://pip.corp.example",
        }
        assert inventory["extensions"] == ["pub.one-1.0.0", "pub.two-2.0.0"]
        assert "extensions_not_verified" not in inventory

    def test_the_collection_status_is_carried_when_the_caller_gives_one(
        self, tmp_path: Path
    ) -> None:
        payload = DeviceInventory.collect(tmp_path, {"state": "complete"})
        assert payload["collection"] == {"state": "complete"}
        assert "collection" not in DeviceInventory.collect(tmp_path)

    def test_a_configuration_that_does_not_parse_adds_no_servers(self, tmp_path: Path) -> None:
        Home.write(tmp_path, ".claude.json", "{ not json")
        Home.write(tmp_path, ".codex/config.toml", "= not toml")
        Home.write(tmp_path, ".pip/pip.conf", "no section header\n")
        Home.write(tmp_path, ".config/Claude/claude_desktop_config.json", "{ not json")
        payload = DeviceInventory.collect(tmp_path)
        assert payload["inventory"]["mcp_servers"] == []
        assert payload["inventory"]["registries"] == []
        assert "home/.claude.json" in payload["read"]

    @pytest.mark.parametrize("document", [[], "text", 5])
    def test_a_claude_configuration_that_is_not_a_mapping_adds_no_servers(
        self, tmp_path: Path, document: Any
    ) -> None:
        Home.write(tmp_path, ".claude.json", json.dumps(document))
        assert DeviceInventory.collect(tmp_path)["inventory"]["mcp_servers"] == []

    def test_an_mcp_file_that_is_a_list_has_no_servers_but_is_still_read(
        self, tmp_path: Path
    ) -> None:
        Home.write(tmp_path, ".config/Claude/claude_desktop_config.json", "[]")
        payload = DeviceInventory.collect(tmp_path)
        assert payload["inventory"]["mcp_servers"] == []
        assert "home/claude_desktop_config.json" in payload["read"]

    def test_extensions_checked_on_disk_report_which_could_not_be_verified(
        self, tmp_path: Path
    ) -> None:
        payload = DeviceInventory.collect(self.home(tmp_path), verify_extensions=True)
        assert "extensions_not_verified" in payload["inventory"]
        assert isinstance(payload["findings"], list)

    def test_the_device_is_named_by_keyed_identifiers_never_the_user(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("USER", "alice")
        one = DeviceInventory._device()
        monkeypatch.setenv("USER", "bob")
        two = DeviceInventory._device()
        assert "alice" not in json.dumps(one)
        assert one["user"] != two["user"] and one["install_id"] == two["install_id"]
        assert (len(one["user"]), len(one["install_id"])) == (16, 32)


class Queue:
    """Records how the report was handed to the queue."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        monkeypatch.setattr(
            ReportQueue,
            "post",
            staticmethod(lambda payload, **kw: self.record("post", kw) or "receipt-post"),
        )
        monkeypatch.setattr(
            ReportQueue,
            "deliver",
            staticmethod(
                lambda payload, store, **kw: self.record("deliver", kw) or "receipt-deliver"
            ),
        )

    def record(self, name: str, keywords: dict[str, Any]) -> None:
        self.calls.append((name, keywords))


class TestSendingTheReport:
    def test_without_a_token_nothing_is_sent(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("CORDON_DEVICE_TOKEN", raising=False)
        queue = Queue(monkeypatch)
        with pytest.raises(CloudError, match="CORDON_DEVICE_TOKEN is not set"):
            DeviceInventory.report({})
        assert queue.calls == []

    def test_the_environment_token_is_used_when_none_is_given(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CORDON_DEVICE_TOKEN", "from-env")
        queue = Queue(monkeypatch)
        assert DeviceInventory.report({}, url="https://cloud.example") == "receipt-post"
        assert queue.calls[0][1]["token"] == "from-env"

    def test_a_given_token_wins_and_a_store_makes_the_report_wait_when_it_cannot_be_sent(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CORDON_DEVICE_TOKEN", "from-env")
        queue = Queue(monkeypatch)
        receipt = DeviceInventory.report({}, token="given", store=object())  # type: ignore[arg-type]
        assert receipt == "receipt-deliver"
        assert queue.calls[0][0] == "deliver" and queue.calls[0][1]["token"] == "given"


class TestWhichEditorAnExtensionBelongsTo:
    @pytest.mark.parametrize(
        ("folder", "tool"),
        [
            (".vscode/extensions", "vscode"),
            (".vscode-insiders/extensions", "vscode"),
            (".vscode-server/extensions", "vscode"),
            (".vscode-server-insiders/extensions", "vscode"),
            (".cursor-server/extensions", "cursor"),
            (".windsurf/extensions", "windsurf"),
        ],
    )
    def test_the_remote_and_insiders_builds_are_the_editor_itself(
        self, tmp_path: Path, folder: str, tool: str
    ) -> None:
        Home.extension(tmp_path, folder, "pub.one-1.0.0")
        assert DeviceInventory.collect(tmp_path)["inventory"]["tools"] == [tool]
