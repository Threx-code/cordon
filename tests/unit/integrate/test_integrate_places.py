"""The places beyond the CI job: hooks, agents, the firewall, the deploy gate, organisation rules,
build files and the shared config."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING

import pytest

from cordon_scanner.cli.main import CommandLine
from cordon_scanner.ecosystems.registry import EcosystemRegistry
from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.foundation.formats.datayaml import DataYaml
from cordon_scanner.integrate.ci import CiJobs, JobSettings
from cordon_scanner.integrate.explained import Explained
from cordon_scanner.integrate.installers import InstallStep
from cordon_scanner.integrate.places import (
    TOKEN,
    Agents,
    BuildFiles,
    Deploy,
    Firewall,
    Hooks,
    Organisation,
    RepoConfig,
)
from cordon_scanner.integrate.project import ProjectFacts

if TYPE_CHECKING:
    from pathlib import Path

URL = "https://firewall.example.internal"


def run(capsys: pytest.CaptureFixture[str], root: Path, *argv: str) -> tuple[int, dict]:  # type: ignore[type-arg]
    code = CommandLine.run(["integrate", "--path", str(root), "--format", "json", *argv])
    out = capsys.readouterr().out
    return code, (json.loads(out) if code == 0 else {})


class TestHooks:
    def test_a_new_pre_commit_file_holds_both_hooks(self, tmp_path: Path) -> None:
        placement = Hooks.place(tmp_path)
        [write] = placement.writes
        document = DataYaml.load(Explained.render(write.lines, "#"))
        hooks = document["repos"][0]["hooks"]
        assert [h["stages"] for h in hooks] == [["pre-commit"], ["pre-push"]]
        assert "--staged" in hooks[0]["entry"]

    def test_an_existing_pre_commit_file_is_not_merged_into(self, tmp_path: Path) -> None:
        (tmp_path / ".pre-commit-config.yaml").write_text("repos: []\n")
        placement = Hooks.place(tmp_path)
        assert [w.path for w in placement.writes] == [".cordon/hooks/pre-commit-repo.yaml"]
        assert placement.manual


class TestAgents:
    def test_claude_code_asks_cordon_before_bash_and_skills(self, tmp_path: Path) -> None:
        [write] = Agents.place(tmp_path, "claude-code").writes
        settings = json.loads("".join(f"{line.text}\n" for line in write.lines))
        [entry] = settings["hooks"]["PreToolUse"]
        assert entry["matcher"] == "Bash|Skill"
        assert entry["hooks"][0]["command"] == "cordon-scanner agent hook"

    def test_existing_agent_settings_are_never_rewritten(self, tmp_path: Path) -> None:
        (tmp_path / ".claude").mkdir()
        (tmp_path / ".claude" / "settings.json").write_text('{"model": "x"}\n')
        placement = Agents.place(tmp_path, "claude-code")
        assert not placement.writes
        assert "PreToolUse" in placement.manual[0]

    @pytest.mark.parametrize(
        ("agent", "path", "command"),
        [
            ("cursor", ".cursor/hooks.json", "cordon-scanner agent hook --format cursor"),
            (
                "gemini-cli",
                ".gemini/settings.json",
                "cordon-scanner agent hook --format gemini-cli",
            ),
        ],
    )
    def test_cursor_and_gemini_get_their_own_hook_file(
        self, tmp_path: Path, agent: str, path: str, command: str
    ) -> None:
        [write] = Agents.place(tmp_path, agent).writes
        assert write.path == path
        assert command in "".join(line.text for line in write.lines)

    @pytest.mark.parametrize("agent", sorted(Agents.NOT_YET))
    def test_an_agent_cordon_does_not_answer_yet_says_so(self, tmp_path: Path, agent: str) -> None:
        placement = Agents.place(tmp_path, agent)
        assert not placement.writes and placement.notes


class TestFirewall:
    def test_the_url_must_be_https_with_no_path(self) -> None:
        for bad in ("http://firewall.example.internal", "https://x/npm/", "firewall"):
            with pytest.raises(ConfigError):
                Firewall.host(bad)

    @pytest.mark.parametrize("ecosystem", [e.id for e in EcosystemRegistry.all_ecosystems()])
    def test_every_ecosystem_is_routed_or_says_why_not(
        self, tmp_path: Path, ecosystem: str
    ) -> None:
        placement = Firewall.place(tmp_path, [ecosystem], URL)
        assert placement.writes or placement.manual or placement.env or len(placement.notes) > 1

    def test_no_token_is_ever_written_into_a_file(self, tmp_path: Path) -> None:
        ecosystems = [e.id for e in EcosystemRegistry.all_ecosystems()]
        placement = Firewall.place(tmp_path, ecosystems, URL)
        for write in placement.writes:
            for line in write.lines:
                assert not re.search(r"_authToken=(?!\$\{)", line.text)
                assert "password>" not in line.text or "${env." in line.text

    def test_the_env_script_stops_without_the_token(self, tmp_path: Path) -> None:
        placement = Firewall.place(tmp_path, ["pypi", "gomod"], URL)
        [script] = [w for w in placement.writes if w.path == Firewall.ENV_SCRIPT]
        assert any(f"{TOKEN}:?" in line.text for line in script.lines)
        assert placement.env["GOPROXY"].endswith("/go/")
        assert ",direct" not in placement.env["GOPROXY"]

    def test_ci_install_steps_load_the_firewall_and_take_the_token_from_secrets(self) -> None:
        step = InstallStep("web", "npm", ("ci",), "installs exactly the lockfile")
        settings = JobSettings(steps=(step,), firewall=True)
        github = Explained.render(CiJobs.lines("github", settings), "#")
        assert "cd web && . ../.cordon/firewall/env.sh && cordon-scanner npm ci" in github
        assert "${{ secrets.CORDON_FIREWALL_TOKEN }}" in github
        jenkins = Explained.render(CiJobs.lines("jenkins", settings), "//")
        assert "withCredentials" in jenkins


class TestDeploy:
    def test_the_ci_check_fails_closed(self) -> None:
        placement = Deploy.place("ci")
        [write] = placement.writes
        text = "\n".join(line.text for line in write.lines)
        assert "allowed" in text and "exit 1" in text
        assert "CORDON_DEPLOY_TOKEN:?" in text

    @pytest.mark.parametrize("kind", ["kubernetes", "argo", "flux"])
    def test_a_cluster_gate_is_connected_from_the_console(self, kind: str) -> None:
        placement = Deploy.place(kind)
        assert not placement.writes
        assert "Deploys and clusters" in placement.manual[0]


class TestOrganisation:
    def test_github_requires_the_workflow_on_every_repository(self) -> None:
        [write] = Organisation.place(["github"]).writes
        text = "\n".join(line.text for line in write.lines)
        assert '"type": "workflows"' in text and "~ALL" in text

    def test_gitlab_gets_a_compliance_pipeline(self) -> None:
        [write] = Organisation.place(["gitlab"]).writes
        assert DataYaml.load(Explained.render(write.lines, "#"))["include"]


class TestBuildFiles:
    def test_install_lines_are_found_and_rewritten(self, tmp_path: Path) -> None:
        (tmp_path / "Dockerfile").write_text(
            "FROM node:22\nRUN npm ci\nRUN pip install -r requirements.txt\nRUN cordon-scanner npm ci\n"
        )
        (tmp_path / "Makefile").write_text("deps:\n\tgo mod download\n")
        manual = BuildFiles.place(tmp_path, ProjectFacts.read(tmp_path)).manual
        assert any("Dockerfile:2" in m and "cordon-scanner npm ci" in m for m in manual)
        assert any("Dockerfile:3" in m and "cordon-scanner pip install" in m for m in manual)
        assert not any("Dockerfile:4" in m for m in manual)
        assert any("Makefile:2" in m and "cordon-scanner go mod download" in m for m in manual)

    def test_installed_copies_are_not_read(self, tmp_path: Path) -> None:
        (tmp_path / "node_modules" / "x").mkdir(parents=True)
        (tmp_path / "node_modules" / "x" / "Dockerfile").write_text("RUN npm ci\n")
        assert not BuildFiles.place(tmp_path, ProjectFacts.read(tmp_path)).manual


class TestRepoConfig:
    def test_written_only_when_the_project_has_none(self, tmp_path: Path) -> None:
        assert RepoConfig.place(tmp_path).writes
        (tmp_path / ".cordon.yml").write_text("version: 1\n")
        assert not RepoConfig.place(tmp_path).writes


class TestTheCommand:
    def test_everything_at_once_then_removed_exactly(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (tmp_path / "package.json").write_text('{"scripts": {"setup": "npm install"}}\n')
        (tmp_path / "package-lock.json").write_text("{}\n")
        (tmp_path / ".github" / "workflows").mkdir(parents=True)
        (tmp_path / ".github" / "workflows" / "ci.yml").write_text("on: push\n")
        (tmp_path / ".claude").mkdir()
        before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
        code, result = run(capsys, tmp_path, "--write")
        assert code == 0
        written = {c["path"] for c in result["changes"]}
        assert {"cordon.yaml", ".pre-commit-config.yaml", ".claude/settings.json"} <= written
        assert any("package.json" in m for m in result["by_hand"])
        code, _ = run(capsys, tmp_path, "firewall", "--firewall-url", URL, "--write")
        assert code == 0
        assert "registry=" in (tmp_path / ".npmrc").read_text()
        assert CommandLine.run(["integrate", "remove", "--path", str(tmp_path), "--write"]) == 0
        after = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
        assert after == before

    def test_firewall_without_its_url_is_refused(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert CommandLine.run(["integrate", "--path", str(tmp_path), "firewall"]) == 3
        assert "--firewall-url" in capsys.readouterr().err

    def test_each_place_can_be_named_alone(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        for argv in (["hooks"], ["agent", "claude-code"], ["deploy", "ci"], ["docker"], ["config"]):
            code, result = run(capsys, tmp_path, *argv)
            assert code == 0, argv
            assert result["changes"] or result["by_hand"] or result["notes"], argv
