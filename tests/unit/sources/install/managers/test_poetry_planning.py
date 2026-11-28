"""poetry through Cordon: the private copy it locks in, the environment it installs with, and what it refuses."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.sources.install.pip import PipHooks
from cordon_scanner.sources.install.plan import InstallRefused
from cordon_scanner.sources.install.poetry import PoetryPlanner
from cordon_scanner.sources.install.registries import InstallRegistries

DIGEST = "4721f391" + "0" * 56
LOCK = f"""
[[package]]
name = "six"
version = "1.17.0"
files = [
    {{file = "six-1.17.0-py2.py3-none-any.whl", hash = "sha256:{DIGEST}"}},
]
"""
REPORT = {
    "install": [
        {
            "metadata": {"name": "six", "version": "1.17.0"},
            "download_info": {
                "url": "https://files.pythonhosted.org/packages/s/six-1.17.0-py2.py3-none-any.whl",
                "archive_info": {"hashes": {"sha256": DIGEST}},
            },
        }
    ]
}
HOOKS = PipHooks(lambda n, v: (v, ()), lambda p: (), lambda r: [])
PUBLIC = InstallRegistries()
POETRY = "/usr/bin/poetry"
PYTHON = "/venv/bin/python"


class Poetry:
    """poetry, pip and an interpreter as one stand-in runner that records every command it is given."""

    def __init__(
        self,
        *,
        check: int = 0,
        lock_code: int = 0,
        writes_lock: bool = True,
        executables: tuple[str, ...] = (PYTHON,),
        use_code: int = 0,
    ) -> None:
        self.calls: list[list[str]] = []
        self.check = check
        self.lock_code = lock_code
        self.writes_lock = writes_lock
        self.executables = list(executables)
        self.use_code = use_code

    @staticmethod
    def done(code: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess([], code, stdout, stderr)

    def __call__(self, argv: Any, cwd: Path, env: Any) -> subprocess.CompletedProcess[str]:
        argv = list(argv)
        self.calls.append(argv)
        if argv[:3] == [POETRY, "env", "info"]:
            shown = self.executables.pop(0) if len(self.executables) > 1 else self.executables[0]
            return self.done(stdout=shown + "\n")
        if argv[:3] == [POETRY, "env", "use"]:
            if self.use_code == 0:
                self.executables = [PYTHON]
            return self.done(self.use_code)
        if argv[:3] == [POETRY, "check", "--lock"]:
            return self.done(self.check)
        if argv[:2] == [PYTHON, "-I"]:
            return self.done(stdout=json.dumps(["cpython", 3, 11, ""]))
        if argv[1:] == ["-m", "pip", "--version"]:
            return self.done(stdout="pip 25")
        if "--report" in argv:
            Path(argv[argv.index("--report") + 1]).write_text(json.dumps(REPORT), encoding="utf-8")
            return self.done()
        if argv[0] == POETRY:
            if self.lock_code != 0:
                return self.done(
                    self.lock_code, stderr="Because x depends on y, version solving failed."
                )
            if self.writes_lock:
                (cwd / "poetry.lock").write_text(LOCK, encoding="utf-8")
            return self.done()
        return self.done()

    def poetry_calls(self) -> list[list[str]]:
        return [c[1:] for c in self.calls if c[0] == POETRY]


class Project:
    @staticmethod
    def made(tmp_path: Path, *, lock: bool = True, pyproject: bool = True) -> Path:
        project = tmp_path / "project"
        project.mkdir()
        if pyproject:
            (project / "pyproject.toml").write_text(
                '[tool.poetry]\nname = "mine"\n', encoding="utf-8"
            )
        if lock:
            (project / "poetry.lock").write_text(LOCK, encoding="utf-8")
        (project / "other.txt").write_text("not copied", encoding="utf-8")
        return project

    @staticmethod
    def plan(verb: str, args: list[str], run: Poetry, project: Path) -> Any:
        return PoetryPlanner.plan(verb, args, run, POETRY, HOOKS, PUBLIC, project)


class TestPlanning:
    def test_a_current_lock_is_used_as_it_is_and_installs_from_its_hashes(
        self, tmp_path: Path
    ) -> None:
        run = Poetry(check=0)
        project = Project.made(tmp_path)
        planned = Project.plan("install", [], run, project)
        assert [c[0] for c in run.poetry_calls() if c[0] in {"lock", "add"}] == []
        assert planned.python == PYTHON
        assert planned.requirements.startswith("six==1.17.0") and DIGEST in planned.requirements
        assert set(planned.plan.manifests) == {"pyproject.toml", "poetry.lock"}

    def test_a_stale_lock_is_made_again_in_the_private_copy_never_in_the_project(
        self, tmp_path: Path
    ) -> None:
        run = Poetry(check=1)
        project = Project.made(tmp_path, lock=False)
        Project.plan("sync", [], run, project)
        assert ["lock"] in run.poetry_calls()
        assert not (project / "poetry.lock").exists()

    @pytest.mark.parametrize("verb", ["remove", "update"])
    def test_a_verb_that_changes_the_lock_runs_with_lock_only_once(
        self, tmp_path: Path, verb: str
    ) -> None:
        run = Poetry()
        project = Project.made(tmp_path)
        Project.plan(verb, ["six", "--lock"], run, project)
        assert [verb, "six", "--lock"] in run.poetry_calls()

    def test_an_added_package_is_checked_for_a_wheel_first_then_locked_without_installing(
        self, tmp_path: Path
    ) -> None:
        run = Poetry()
        project = Project.made(tmp_path)
        Project.plan("add", ["six@1.17.0", "--group", "dev"], run, project)
        assert ["add", "six@1.17.0", "--group", "dev", "--lock"] in run.poetry_calls()

    def test_only_the_files_poetry_needs_are_copied(self, tmp_path: Path) -> None:
        seen: list[set[str]] = []

        class Looking(Poetry):
            def __call__(self, argv: Any, cwd: Path, env: Any) -> subprocess.CompletedProcess[str]:
                if list(argv)[:3] == [POETRY, "check", "--lock"]:
                    seen.append({p.name for p in cwd.iterdir()})
                return super().__call__(argv, cwd, env)

        Project.plan("install", [], Looking(), Project.made(tmp_path))
        assert seen == [{"pyproject.toml", "poetry.lock"}]


class TestRefusals:
    def test_a_directory_with_no_pyproject_has_nothing_to_install(self, tmp_path: Path) -> None:
        project = Project.made(tmp_path, lock=False, pyproject=False)
        with pytest.raises(InstallRefused, match=r"no pyproject\.toml here"):
            Project.plan("install", [], Poetry(), project)

    def test_poetry_that_writes_no_lock_is_refused(self, tmp_path: Path) -> None:
        project = Project.made(tmp_path, lock=False)
        with pytest.raises(InstallRefused, match=r"wrote no poetry\.lock"):
            Project.plan("install", [], Poetry(check=1, writes_lock=False), project)

    def test_a_failed_lock_shows_the_end_of_what_poetry_said(self, tmp_path: Path) -> None:
        project = Project.made(tmp_path, lock=False)
        with pytest.raises(InstallRefused, match="version solving failed"):
            Project.plan("install", [], Poetry(check=1, lock_code=1), project)

    def test_a_failed_lock_keeps_only_the_last_two_thousand_characters(
        self, tmp_path: Path
    ) -> None:
        class Loud(Poetry):
            def __call__(self, argv: Any, cwd: Path, env: Any) -> subprocess.CompletedProcess[str]:
                if list(argv)[:2] == [POETRY, "lock"]:
                    return self.done(1, stderr="x" * 5000 + "THE END")
                return super().__call__(argv, cwd, env)

        project = Project.made(tmp_path, lock=False)
        with pytest.raises(InstallRefused) as caught:
            Project.plan("install", [], Loud(check=1), project)
        assert str(caught.value).endswith("THE END") and str(caught.value).count("x") == 1993


class TestTheEnvironment:
    def test_the_interpreter_poetry_reports_is_the_one_used(self, tmp_path: Path) -> None:
        assert PoetryPlanner.environment(Poetry(), POETRY, tmp_path) == PYTHON

    def test_a_project_with_no_environment_gets_one_made_and_then_asked_again(
        self, tmp_path: Path
    ) -> None:
        run = Poetry(executables=("NA", PYTHON))
        assert PoetryPlanner.environment(run, POETRY, tmp_path) == PYTHON
        assert [POETRY, "env", "use", "python3"] in run.calls

    def test_an_environment_that_cannot_be_made_is_refused(self, tmp_path: Path) -> None:
        run = Poetry(executables=("NA",), use_code=1)
        with pytest.raises(InstallRefused, match="could not make one"):
            PoetryPlanner.environment(run, POETRY, tmp_path)


class TestThePrecheck:
    def test_an_empty_spec_asks_nothing_of_pip(self, tmp_path: Path) -> None:
        run = Poetry()
        PoetryPlanner._precheck(["", ""], run, HOOKS, PUBLIC, tmp_path, PYTHON)
        assert run.calls == []
