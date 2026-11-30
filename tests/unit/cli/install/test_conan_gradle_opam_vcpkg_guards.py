"""The guarded installs of conan, gradle, opam and vcpkg: each reads what the project pins, scans it, and runs the real tool
only after a clean verdict; a block runs nothing and exits 1. vcpkg also needs the clone it reads ports from, named by a flag
or the environment, and refuses to guess (`cli/commands/install/locked/`)."""

from __future__ import annotations

from pathlib import Path

import pytest
from install_kit import GuardKit

from cordon_scanner.cli.commands.install.locked.conan import ConanTools
from cordon_scanner.cli.commands.install.locked.gradle import GradleTools
from cordon_scanner.cli.commands.install.locked.opam import OpamTools
from cordon_scanner.cli.commands.install.locked.vcpkg import VcpkgTools
from cordon_scanner.sources.install.managers.conan import ConanPlanner
from cordon_scanner.sources.install.managers.gradle import GradlePlanner
from cordon_scanner.sources.install.managers.opam import OpamPlanner
from cordon_scanner.sources.install.managers.vcpkg.planner import VcpkgPlanner
from cordon_scanner.sources.install.plan import InstallPlan, InstallRefused


class TestWhichCommandLinesAreGuarded:
    @pytest.mark.parametrize(
        ("tools", "planner"),
        [
            (ConanTools, ConanPlanner),
            (GradleTools, GradlePlanner),
            (OpamTools, OpamPlanner),
            (VcpkgTools, VcpkgPlanner),
        ],
    )
    def test_each_tool_asks_its_planner(
        self, tools, planner, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        GuardKit.stub(monkeypatch, planner, "installs", lambda args: args == ["go"])
        assert tools.installs(["go"]) is True
        assert tools.installs(["other"]) is False


class TestConan:
    def test_a_clean_lock_runs_conan_offline_in_the_project(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        plan = InstallPlan("conan", [GuardKit.file()])
        GuardKit.stub(monkeypatch, ConanPlanner, "plan", lambda *a, **k: plan)
        GuardKit.stub(monkeypatch, ConanPlanner, "offline", lambda args: ["--offline", *args])
        context = GuardKit.context(code=3)
        assert ConanTools.conan("/bin/conan", ["install", "."], context) == 3
        assert context.ran == [(["/bin/conan", "--offline", "install", "."], Path.cwd(), None)]
        assert context.checked == [plan]

    def test_a_blocked_lock_runs_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        GuardKit.stub(monkeypatch, ConanPlanner, "plan", lambda *a, **k: InstallPlan("conan"))
        context = GuardKit.context(blocks=True)
        assert ConanTools.conan("/bin/conan", ["install", "."], context) == 1
        assert context.ran == [] and "install BLOCKED" in GuardKit.said(context)


class TestGradle:
    def test_a_clean_project_runs_gradle_with_its_strict_flags(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        plan = InstallPlan("gradle", [GuardKit.file()])
        GuardKit.stub(monkeypatch, GradlePlanner, "plan", lambda project: plan)
        GuardKit.stub(monkeypatch, GradlePlanner, "strict", lambda args: ["--strict", *args])
        context = GuardKit.context(code=0)
        assert GradleTools.gradle("/bin/gradle", ["build"], context) == 0
        assert context.ran == [(["/bin/gradle", "--strict", "build"], Path.cwd(), None)]

    def test_a_blocked_project_runs_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        GuardKit.stub(monkeypatch, GradlePlanner, "plan", lambda project: InstallPlan("gradle"))
        GuardKit.stub(monkeypatch, GradlePlanner, "strict", lambda args: list(args))
        context = GuardKit.context(blocks=True)
        assert GradleTools.gradle("/bin/gradle", ["build"], context) == 1
        assert context.ran == []


class TestOpam:
    def test_a_clean_switch_seeds_the_cache_then_runs_opam(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        plan = InstallPlan("opam", [GuardKit.file()])
        seeded: list[object] = []
        GuardKit.stub(monkeypatch, OpamPlanner, "plan", lambda project: plan)
        GuardKit.stub(monkeypatch, OpamPlanner, "cache", lambda: tmp_path / "cache")
        GuardKit.stub(
            monkeypatch,
            OpamPlanner,
            "seed",
            lambda files, into, cache: seeded.append((files, cache)),
        )
        context = GuardKit.context(code=5)
        assert OpamTools.opam("/bin/opam", ["install", "."], context) == 5
        assert seeded == [(plan.files, tmp_path / "cache")]
        assert context.ran == [(["/bin/opam", "install", "."], Path.cwd(), None)]

    def test_a_blocked_switch_seeds_and_runs_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        GuardKit.stub(monkeypatch, OpamPlanner, "plan", lambda project: InstallPlan("opam"))
        GuardKit.stub(
            monkeypatch, OpamPlanner, "seed", lambda *a: pytest.fail("seeded a blocked install")
        )
        context = GuardKit.context(blocks=True)
        assert OpamTools.opam("/bin/opam", ["install"], context) == 1
        assert context.ran == []


class TestVcpkg:
    def test_the_clone_comes_from_the_flag_before_the_environment(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("VCPKG_ROOT", "/from/env")
        assert VcpkgTools.root(["install", "--vcpkg-root=/from/flag"]) == Path("/from/flag")
        assert VcpkgTools.root(["install"]) == Path("/from/env")

    def test_with_no_clone_named_it_refuses_rather_than_guess(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("VCPKG_ROOT", raising=False)
        with pytest.raises(InstallRefused, match="VCPKG_ROOT"):
            VcpkgTools.root(["install"])

    def test_a_clean_manifest_is_seeded_and_run_with_the_planners_environment(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("VCPKG_ROOT", str(tmp_path / "clone"))
        plan = InstallPlan("vcpkg", [GuardKit.file()])
        GuardKit.stub(monkeypatch, VcpkgPlanner, "plan", lambda args, project, ports: plan)
        GuardKit.stub(monkeypatch, VcpkgPlanner, "seed", lambda plan, files, seed: None)
        GuardKit.stub(
            monkeypatch,
            VcpkgPlanner,
            "environment",
            lambda seed, env: {"X_VCPKG_ASSET_SOURCES": "x"},
        )
        context = GuardKit.context(code=0)
        assert VcpkgTools.vcpkg("/bin/vcpkg", ["install"], context) == 0
        assert context.ran == [
            (["/bin/vcpkg", "install"], Path.cwd(), {"X_VCPKG_ASSET_SOURCES": "x"})
        ]

    def test_the_ports_the_planner_reads_are_the_clones_at_the_baseline(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.sources.install.managers.vcpkg import ports

        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("VCPKG_ROOT", str(tmp_path / "clone"))
        made: list[tuple[Path, str]] = []

        class Ports:
            def __init__(self, root: Path, baseline: str) -> None:
                made.append((root, baseline))

        monkeypatch.setattr(ports, "VcpkgPorts", Ports)
        GuardKit.stub(
            monkeypatch,
            VcpkgPlanner,
            "plan",
            lambda args, project, reader: (reader("a" * 40), InstallPlan("vcpkg"))[1],
        )
        context = GuardKit.context(blocks=True)
        assert VcpkgTools.vcpkg("/bin/vcpkg", ["install"], context) == 1
        assert made == [(tmp_path / "clone", "a" * 40)] and context.ran == []
