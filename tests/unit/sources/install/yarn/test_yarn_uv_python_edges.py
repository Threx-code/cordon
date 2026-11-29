"""The yarn, uv and Python-environment planners at their edges: a project with no manifest or no lock, a version yarn will not say,
tooling a project carries, lock entries that are local or have no record, uv's arguments in every spelling, and poetry locks that name
sources Cordon cannot pin."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, ClassVar

import pytest

from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.sources.install import python_env
from cordon_scanner.sources.install.plan import InstallRefused, Subprocesses
from cordon_scanner.sources.install.python_env import HashedRequirements, ProjectFiles, TargetPython
from cordon_scanner.sources.install.registries import InstallRegistries
from cordon_scanner.sources.install.uv import UvPlanner
from cordon_scanner.sources.install.yarn import YarnPlanner

CLASSIC = """# yarn lockfile v1

"local@^1.0.0":
  version "1.0.0"
  resolved "file:../local"

"bare@^1.0.0":
  version "1.0.0"
"""


class Run:
    """A runner answering `--version` and the install separately."""

    def __init__(
        self,
        version: str = "1.22.19",
        install_code: int = 0,
        err: str = "",
        writes: dict[str, str] | None = None,
        version_code: int = 0,
    ) -> None:
        self.version, self.install_code, self.err = version, install_code, err
        self.writes, self.version_code = writes or {}, version_code
        self.manifest: str | None = None

    def __call__(self, argv: list[str], cwd: Path, env: dict[str, str]) -> Any:
        if argv[1:] == ["--version"]:
            return subprocess.CompletedProcess(argv, self.version_code, self.version, "")
        self.manifest = (cwd / "package.json").read_text(encoding="utf-8")
        for name, text in self.writes.items():
            (cwd / name).write_text(text, encoding="utf-8")
        return subprocess.CompletedProcess(argv, self.install_code, "", self.err)


class TestYarnPlans:
    def test_a_project_with_no_manifest_resolves_from_an_empty_one(self, tmp_path: Path) -> None:
        runner = Run(writes={"yarn.lock": "# yarn lockfile v1\n"})
        plan = YarnPlanner.plan(tmp_path, ["install"], runner, "yarn", InstallRegistries())
        assert runner.manifest == "{}\n" and plan.files == []

    def test_a_resolve_that_failed_says_why(self, tmp_path: Path) -> None:
        runner = Run(install_code=1, err="network down")
        with pytest.raises(InstallRefused, match=r"could not resolve the install:\nnetwork down"):
            YarnPlanner.plan(tmp_path, [], runner, "yarn", InstallRegistries())

    def test_a_resolve_that_wrote_no_lock_is_said_so(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"wrote no yarn.lock"):
            YarnPlanner.plan(tmp_path, [], Run(), "yarn", InstallRegistries())

    def test_a_version_yarn_will_not_say_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"could not tell which yarn"):
            YarnPlanner.plan(
                tmp_path, [], Run(version="", version_code=1), "yarn", InstallRegistries()
            )

    def test_the_projects_own_release_and_plugins_travel_with_it(self, tmp_path: Path) -> None:
        release = tmp_path / ".yarn" / "releases"
        release.mkdir(parents=True)
        (release / "yarn.cjs").write_text("// yarn", encoding="utf-8")
        assert YarnPlanner.tooling(tmp_path) == [".yarn/releases/yarn.cjs"]


class TestYarnLocks:
    def test_local_code_and_entries_with_no_source_are_not_packages(self) -> None:
        assert YarnPlanner.classic_files(CLASSIC, InstallRegistries()) == []

    def test_an_entry_the_registry_has_no_dist_record_for_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(InstallRegistries, "fetch", lambda self, url, ecosystem: b"{}")
        text = '"foo@npm:^1.0.0":\n  version: 1.0.0\n  resolution: "foo@npm:1.0.0"\n'
        with pytest.raises(InstallRefused, match=r"no dist record for foo@1.0.0"):
            YarnPlanner.modern_files(text, tmp_path, InstallRegistries())

    def test_a_registry_server_is_read_from_the_project_without_its_trailing_slash(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / ".yarnrc.yml").write_text(
            'nodeLinker: node-modules\nnpmRegistryServer: "https://r.example/"\n', encoding="utf-8"
        )
        assert YarnPlanner.registry_server(tmp_path) == "https://r.example"
        assert YarnPlanner.registry_server(tmp_path / "none") == "https://registry.npmjs.org"


class TestUvArguments:
    @pytest.mark.parametrize(
        ("args", "expected"),
        [
            (["--python=3.12", "x"], "3.12"),
            (["-p", "3.11"], "3.11"),
            (["--python", "3.10"], "3.10"),
            (["x"], None),
            (["--python"], None),
        ],
    )
    def test_the_interpreter_is_named_in_any_spelling(
        self, args: list[str], expected: str | None
    ) -> None:
        assert UvPlanner._python_flag(args) == expected

    def test_requirements_are_the_arguments_that_are_not_options_or_option_values(self) -> None:
        args = ["-r", "req.txt", "numpy", "--python", "3.12", "-q", "-c", "c.txt", "pandas"]
        assert UvPlanner._specs(args) == ["numpy", "pandas"]

    def test_requirement_files_are_resolved_against_the_directory(self, tmp_path: Path) -> None:
        assert UvPlanner._requirement_files(["-r", "a.txt", "--requirement"], tmp_path) == [
            str((tmp_path / "a.txt").resolve())
        ]

    def test_local_entries_and_their_hash_lines_are_dropped_from_a_compile(self) -> None:
        compiled = "a==1 \\\n    --hash=sha256:aa\n-e ./x\n    --hash=sha256:bb\n/abs/p\nb==2\n"
        assert UvPlanner._registry_lines(compiled) == "a==1 \\\n    --hash=sha256:aa\nb==2\n"

    def test_the_flags_cordon_sets_itself_are_not_passed_on(self) -> None:
        assert UvPlanner._own(["x", "--no-sync", "--frozen", "--dev"]) == ["x", "--dev"]

    def test_export_flags_keep_their_values_in_either_spelling(self) -> None:
        flags = UvPlanner._export_flags(
            ["--extra", "dev", "--group=docs", "--unknown", "--package"]
        )
        assert flags == ["--extra=dev", "--group=docs", "--package="]


class TestUvProjects:
    def test_no_manifest_and_no_python_are_refused(self, tmp_path: Path) -> None:
        assert UvPlanner.members(tmp_path) == []
        with pytest.raises(InstallRefused, match=r"no pyproject.toml here"):
            UvPlanner.project("sync", [], Run(), "uv", None, InstallRegistries(), tmp_path)  # type: ignore[arg-type]

    def test_a_manifest_that_is_not_toml_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "pyproject.toml").write_text("= not toml", encoding="utf-8")
        with pytest.raises(InstallRefused, match=r"pyproject.toml could not be read"):
            UvPlanner.members(tmp_path)

    def test_no_interpreter_to_install_into_is_refused(self, tmp_path: Path) -> None:
        class NoPython:
            def __call__(self, argv: list[str], cwd: Path, env: dict[str, str]) -> Any:
                return subprocess.CompletedProcess(argv, 1, "", "")

        with pytest.raises(InstallRefused, match=r"found no Python environment"):
            UvPlanner.target(NoPython(), "uv", tmp_path, None)

    @pytest.mark.parametrize(
        ("verb", "args", "said"),
        [
            ("add", ["requests"], "uv could not add without building"),
            ("lock", ["--locked"], "uv could not lock without building"),
        ],
    )
    def test_a_resolve_that_failed_says_what_it_was_doing(
        self, tmp_path: Path, verb: str, args: list[str], said: str
    ) -> None:
        (tmp_path / "pyproject.toml").write_text("[project]\nname = 'a'\n", encoding="utf-8")
        failing = Run(install_code=1, err="no wheel")
        failing.__class__ = type("Failing", (Run,), {})

        def run(argv: list[str], cwd: Path, env: dict[str, str]) -> Any:
            return subprocess.CompletedProcess(argv, 1, "", "no wheel")

        with pytest.raises(InstallRefused, match=said):
            UvPlanner.project(verb, args, run, "uv", None, InstallRegistries(), tmp_path)  # type: ignore[arg-type]


class TestThePipThatResolves:
    def test_a_tool_that_is_not_installed_is_passed_over_and_no_pip_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        def missing(tool: str, path: str | None = None) -> str:
            raise ConfigError("not here")

        monkeypatch.setattr(Subprocesses, "executable", staticmethod(missing))

        def broken(argv: list[str], cwd: Path, env: dict[str, str]) -> Any:
            return subprocess.CompletedProcess(argv, 1, "", "")

        with pytest.raises(InstallRefused, match=r"finds none on this machine"):
            TargetPython.resolver(broken, tmp_path)
        assert python_env is not None


class TestPoetryLocks:
    def test_a_lock_that_is_not_toml_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"poetry.lock could not be read"):
            HashedRequirements.from_poetry("= bad")

    def test_a_git_source_is_refused_and_a_local_one_is_the_persons_own(self) -> None:
        local = '[[package]]\nname = "l"\nversion = "1"\n[package.source]\ntype = "directory"\nurl = "../l"\n'
        assert HashedRequirements.from_poetry(local) == ""
        git = local.replace("directory", "git")
        with pytest.raises(InstallRefused, match=r"l comes from git"):
            HashedRequirements.from_poetry(git)

    def test_a_package_with_no_sha256_is_refused(self) -> None:
        text = (
            '[[package]]\nname = "p"\nversion = "1"\nfiles = [{file = "p.whl", hash = "md5:aa"}]\n'
        )
        with pytest.raises(InstallRefused, match=r"lists no sha256 for p==1"):
            HashedRequirements.from_poetry(text)

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("python_version < '3.9'", " ; python_version < '3.9'"),
            ("  ", ""),
            (
                {"main": "os_name == 'nt'", "dev": "os_name == 'posix'"},
                " ; (os_name == 'nt') or (os_name == 'posix')",
            ),
            ({"main": ""}, ""),
            ({}, ""),
            (None, ""),
        ],
    )
    def test_a_marker_is_what_pip_will_be_asked_to_evaluate(
        self, value: Any, expected: str
    ) -> None:
        assert HashedRequirements._marker(value) == expected


class TestProjectMembers:
    def test_patterns_that_leave_the_project_or_are_not_text_are_skipped(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "pkgs" / "a").mkdir(parents=True)
        (tmp_path / "pkgs" / "a" / "pyproject.toml").write_text("", encoding="utf-8")
        (tmp_path / "pkgs" / "b").mkdir()
        found = ProjectFiles.members(tmp_path, ["pkgs/*", "/abs", "../x", 7])  # type: ignore[list-item]
        assert found == ["pkgs/a/pyproject.toml"]


class TestSmallRemainders:
    def test_a_yarn_config_that_names_no_registry_uses_the_public_one(self, tmp_path: Path) -> None:
        (tmp_path / ".yarnrc.yml").write_text("nodeLinker: node-modules\n", encoding="utf-8")
        assert YarnPlanner.registry_server(tmp_path) == "https://registry.npmjs.org"

    def test_requirements_are_written_for_pip_to_read_without_dependencies(
        self, tmp_path: Path
    ) -> None:
        target = tmp_path / "r.txt"
        assert HashedRequirements.write("a==1\n", target) == ["--no-deps", "-r", str(target)]
        assert target.read_text(encoding="utf-8") == "a==1\n"


class FakeTools:
    """uv, pip and an interpreter as one runner, answering what a local install asks."""

    EXPORT = "six==1.17.0 \\\n    --hash=sha256:" + "ab" * 32 + "\n"
    REPORT: ClassVar[dict[str, Any]] = {
        "install": [
            {
                "metadata": {"name": "six", "version": "1.17.0"},
                "download_info": {
                    "url": "https://files.pythonhosted.org/packages/s/six-1.17.0-py2.py3-none-any.whl",
                    "archive_info": {"hashes": {"sha256": "ab" * 32}},
                },
            }
        ]
    }

    def __call__(self, argv: Any, cwd: Path, env: Any) -> Any:
        argv = list(argv)
        if argv[1:3] == ["python", "find"]:
            out = "/venv/bin/python\n"
        elif argv[:2] == ["/venv/bin/python", "-I"]:
            out = json.dumps(["cpython", 3, 11, ""])
        elif argv[1:] == ["-m", "pip", "--version"]:
            out = "pip 25"
        elif "--report" in argv:
            Path(argv[argv.index("--report") + 1]).write_text(
                json.dumps(self.REPORT), encoding="utf-8"
            )
            out = ""
        elif argv[1:3] == ["pip", "compile"]:
            out = self.EXPORT
        else:
            out = ""
        return subprocess.CompletedProcess(argv, 0, out, "")


class TestALocalInstall:
    def test_the_builds_a_local_project_needs_join_the_plan_and_the_project_stays_local(
        self, tmp_path: Path
    ) -> None:
        from cordon_scanner.sources.install.pip import PipHooks
        from cordon_scanner.sources.install.plan import PackageFile

        (tmp_path / "pkg").mkdir()
        tool = PackageFile(
            "pypi",
            "setuptools",
            "70",
            "https://files.pythonhosted.org/s.whl",
            "sha256",
            b"\x01" * 32,
        )
        scanned: list[Path] = []
        hooks = PipHooks(
            lambda n, v: (v, ()),
            lambda path: scanned.append(path) or ("setuptools",),
            lambda requires: [tool],
        )
        planned = UvPlanner.pip_install(
            ["./pkg"], FakeTools(), "uv", hooks, InstallRegistries(), tmp_path
        )
        assert tool in planned.plan.files
        assert scanned == [(tmp_path / "pkg").resolve()] and planned.local == [
            str((tmp_path / "pkg").resolve())
        ]
