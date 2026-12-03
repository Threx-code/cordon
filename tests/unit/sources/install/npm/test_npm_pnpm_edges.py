"""The npm and pnpm planners at their edges: a project with no manifest, a resolve that wrote no lock, workspaces written in ways the
planners follow or refuse, lock entries that cannot be read, and integrity strings that are malformed."""

from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.sources.install.npm import NpmIntegrity, NpmPlanner
from cordon_scanner.sources.install.plan import InstallRefused
from cordon_scanner.sources.install.pnpm import PnpmLock, PnpmPlanner
from cordon_scanner.sources.install.registries import InstallRegistries


class Run:
    def __init__(self, code: int = 0, err: str = "", writes: dict[str, str] | None = None) -> None:
        self.code, self.err, self.writes = code, err, writes or {}
        self.manifest: str | None = None

    def __call__(self, argv: list[str], cwd: Path, env: dict[str, str]) -> Any:
        self.manifest = (cwd / "package.json").read_text(encoding="utf-8")
        for name, text in self.writes.items():
            (cwd / name).write_text(text, encoding="utf-8")
        return subprocess.CompletedProcess(argv, self.code, "", self.err)


class TestNpmPlans:
    def test_a_project_with_no_manifest_resolves_from_an_empty_one(self, tmp_path: Path) -> None:
        runner = Run(writes={"package-lock.json": json.dumps({"packages": {"": {}}})})
        plan = NpmPlanner.plan(tmp_path, ["install"], runner, "npm", InstallRegistries())
        assert runner.manifest == "{}\n" and plan.files == []

    def test_a_resolve_that_failed_says_why(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"could not resolve the install:\nregistry down"):
            NpmPlanner.plan(
                tmp_path, [], Run(code=1, err="registry down"), "npm", InstallRegistries()
            )

    def test_a_resolve_that_wrote_no_lock_is_said_so(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"wrote no package-lock.json"):
            NpmPlanner.plan(tmp_path, [], Run(), "npm", InstallRegistries())


class TestNpmWorkspaces:
    @staticmethod
    def manifest(tmp_path: Path, text: str) -> None:
        (tmp_path / "package.json").write_text(text, encoding="utf-8")

    def test_no_manifest_means_no_members(self, tmp_path: Path) -> None:
        assert NpmPlanner.members(tmp_path) == []

    def test_a_manifest_that_is_not_json_is_refused(self, tmp_path: Path) -> None:
        self.manifest(tmp_path, "{not json")
        with pytest.raises(InstallRefused, match=r"package.json is not valid JSON"):
            NpmPlanner.members(tmp_path)

    def test_workspaces_in_the_object_form_are_followed_and_unsafe_patterns_skipped(
        self, tmp_path: Path
    ) -> None:
        self.manifest(
            tmp_path,
            json.dumps({"workspaces": {"packages": ["pkgs/*", "/abs", "!pkgs/b", "../x"]}}),
        )
        (tmp_path / "pkgs" / "a").mkdir(parents=True)
        (tmp_path / "pkgs" / "a" / "package.json").write_text("{}", encoding="utf-8")
        (tmp_path / "pkgs" / "empty").mkdir()
        assert NpmPlanner.members(tmp_path) == ["pkgs/a/package.json"]

    def test_workspaces_that_are_not_a_list_of_paths_are_refused(self, tmp_path: Path) -> None:
        self.manifest(tmp_path, json.dumps({"workspaces": "pkgs/*"}))
        with pytest.raises(InstallRefused, match=r"is not a list of paths"):
            NpmPlanner.members(tmp_path)

    def test_more_members_than_the_limit_are_refused(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(NpmPlanner, "MAX_MEMBERS", 1)
        self.manifest(tmp_path, json.dumps({"workspaces": ["p/*"]}))
        for name in ("a", "b"):
            (tmp_path / "p" / name).mkdir(parents=True)
            (tmp_path / "p" / name / "package.json").write_text("{}", encoding="utf-8")
        with pytest.raises(InstallRefused, match=r"more than 1 workspace members"):
            NpmPlanner.members(tmp_path)


class TestNpmLocks:
    def test_a_lock_with_no_packages_map_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"no `packages` map"):
            NpmPlanner.files({"packages": []}, InstallRegistries())

    def test_an_entry_that_is_not_a_table_needs_nothing(self) -> None:
        packages = {"": {"dependencies": {"a": "1"}}, "node_modules/a": "junk"}
        assert NpmPlanner._dependents(packages) == {"node_modules/a": {"your project"}}

    def test_a_dependency_the_lock_does_not_hold_is_left_out(self) -> None:
        assert NpmPlanner._dependents({"": {"dependencies": {"zzz": "1"}}}) == {}

    def test_a_malformed_sha512_is_refused_by_name(self) -> None:
        with pytest.raises(InstallRefused, match=r"x has a malformed sha512 integrity"):
            NpmIntegrity.sha512("sha512-!!!", "x")

    def test_a_sha512_of_the_wrong_length_is_no_integrity(self) -> None:
        with pytest.raises(InstallRefused, match=r"x has no sha512 integrity"):
            NpmIntegrity.sha512("sha512-AAAA", "x")


class TestPnpmLocks:
    def test_a_resolution_that_is_not_closed_is_refused(self) -> None:
        text = (
            "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha512-x\n"
        )
        with pytest.raises(InstallRefused, match=r"unreadable resolution for a@1.0.0"):
            PnpmLock.read(text)

    def test_a_resolution_part_with_no_colon_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"unreadable resolution for k"):
            PnpmLock._flow("integrity", "k")

    def test_a_package_id_with_no_version_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"unreadable package id"):
            PnpmLock.name("plain")


class TestPnpmPlans:
    def test_a_project_with_no_manifest_resolves_from_an_empty_one(self, tmp_path: Path) -> None:
        runner = Run(writes={"pnpm-lock.yaml": "lockfileVersion: '9.0'\n"})
        plan = PnpmPlanner.plan(tmp_path, ["install"], runner, "pnpm", InstallRegistries())
        assert runner.manifest == "{}\n" and plan.files == []

    def test_a_resolve_that_failed_says_why(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"pnpm could not resolve the install:\nnope"):
            PnpmPlanner.plan(tmp_path, [], Run(code=1, err="nope"), "pnpm", InstallRegistries())

    def test_a_resolve_that_wrote_no_lock_is_said_so(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"wrote no pnpm-lock.yaml"):
            PnpmPlanner.plan(tmp_path, [], Run(), "pnpm", InstallRegistries())

    def test_no_workspace_file_means_no_members(self, tmp_path: Path) -> None:
        assert PnpmPlanner.workspace_members(tmp_path) == []

    def test_members_are_the_globs_that_stay_inside_and_hold_a_manifest(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "pnpm-workspace.yaml").write_text(
            "packages:\n  - 'pkgs/*'\n  - '!pkgs/b'\n  - ../outside\n  - /abs\n", encoding="utf-8"
        )
        (tmp_path / "pkgs" / "a").mkdir(parents=True)
        (tmp_path / "pkgs" / "a" / "package.json").write_text("{}", encoding="utf-8")
        (tmp_path / "pkgs" / "empty").mkdir()
        assert PnpmPlanner.workspace_members(tmp_path) == ["pkgs/a/package.json"]


class TestNpmLocksThatHoldPackages:
    DIGEST = base64.b64encode(bytes(range(64))).decode()
    URL = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"

    def test_a_registry_package_is_listed_with_who_asked_for_it(self) -> None:
        lock = {
            "packages": {
                "": {"dependencies": {"left-pad": "1"}},
                "node_modules/left-pad": {
                    "version": "1.3.0",
                    "resolved": self.URL,
                    "integrity": f"sha512-{self.DIGEST}",
                },
            }
        }
        [found] = NpmPlanner.files(lock, InstallRegistries())
        assert (found.name, found.requested, found.required_by) == (
            "left-pad",
            True,
            ("your project",),
        )

    def test_a_dependency_is_found_by_looking_up_through_the_enclosing_packages(self) -> None:
        packages = {
            "node_modules/y": {},
            "node_modules/a/node_modules/x": {"dependencies": {"y": "1"}},
        }
        assert NpmPlanner._dependents(packages) == {"node_modules/y": {"x"}}

    def test_the_first_integrity_that_is_sha512_is_the_one_read(self) -> None:
        assert len(NpmIntegrity.sha512(f"sha1-aaaa sha512-{self.DIGEST}", "x")) == 64

    def test_a_project_with_a_manifest_resolves_from_its_own(self, tmp_path: Path) -> None:
        (tmp_path / "package.json").write_text('{"name": "mine"}', encoding="utf-8")
        runner = Run(writes={"package-lock.json": json.dumps({"packages": {"": {}}})})
        NpmPlanner.plan(tmp_path, ["install"], runner, "npm", InstallRegistries())
        assert runner.manifest == '{"name": "mine"}'
