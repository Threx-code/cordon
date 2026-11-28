"""Conan through Cordon (`sources/install/managers/conan.py`, `cli/commands/install/conan.py`). The recipe is zlib/1.3.1's, as the
real Conan 2.9.3 client downloaded it from ConanCenter (`conan download zlib/1.3.1#cac0f6da... --only-recipe`, in a throwaway
container) and as its own `conan cache check-integrity` found it intact: `conanfile.py`, `conandata.yml` and `conanmanifest.txt`.
The client itself is replaced here by a function that answers as the real one did."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.sources.install.managers.conan import ConanPlanner
from cordon_scanner.sources.install.plan import InstallRefused
from support import ROOT

CAPTURES = ROOT / "tests/unit/sources/install/managers/conan_captures"
REVISION = "cac0f6daea041b0ccf42934163defb20"
REFERENCE = f"zlib/1.3.1#{REVISION}"


class Kit:
    @staticmethod
    def lock(project: Path, **sections: Any) -> None:
        body = {"version": "0.5", "requires": [f"zlib/1.3.1#{REVISION}%1765284699.337"], **sections}
        (project / "conan.lock").write_text(json.dumps(body), encoding="utf-8")

    @staticmethod
    def cache(tmp_path: Path, mangle: str | None = None) -> Path:
        folder = tmp_path / "cache" / "e"
        folder.mkdir(parents=True)
        shutil.copy(CAPTURES / "conanfile.py.txt", folder / "conanfile.py")
        for name in ("conandata.yml", "conanmanifest.txt"):
            shutil.copy(CAPTURES / name, folder / name)
        if mangle:
            (folder / mangle).write_text("changed", encoding="utf-8")
        return folder


class Client:
    """What `conan` answered, command by command; every command it was asked is kept."""

    def __init__(self, folder: Path, *, integrity: int = 0, download: int = 0) -> None:
        self.folder, self.integrity, self.download, self.asked = folder, integrity, download, []

    def __call__(
        self, argv: list[str], cwd: Path, env: dict[str, str]
    ) -> subprocess.CompletedProcess[str]:
        self.asked.append(list(argv))
        words = argv[1:]
        if words[0] == "download":
            return subprocess.CompletedProcess(
                argv, self.download, "", "boom" if self.download else ""
            )
        if words[:2] == ["cache", "check-integrity"]:
            return subprocess.CompletedProcess(argv, self.integrity, "", "")
        if words[:2] == ["cache", "path"]:
            return subprocess.CompletedProcess(argv, 0, f"{self.folder}\n", "")
        raise AssertionError(argv)


class TestWhatInstalls:
    @pytest.mark.parametrize(
        "args",
        [
            ["install", "."],
            ["create", "."],
            ["build", "."],
            ["graph", "info", "."],
            ["inspect", "."],
        ],
    )
    def test_a_command_that_loads_a_recipe_is_guarded(self, args: list[str]) -> None:
        assert ConanPlanner.installs(args)

    @pytest.mark.parametrize(
        "args", [[], ["--version"], ["profile", "detect"], ["list", "zlib/*"], ["remote", "list"]]
    )
    def test_a_command_that_loads_none_runs_unchanged(self, args: list[str]) -> None:
        assert not ConanPlanner.installs(args)


class TestThePlan:
    def plan(self, tmp_path: Path, client: Client, args: list[str] | None = None):
        project = tmp_path / "project"
        project.mkdir(exist_ok=True)
        Kit.lock(project)
        scratch = tmp_path / "scratch"
        scratch.mkdir(exist_ok=True)
        return ConanPlanner.plan(
            "conan", args or ["install", "."], project, scratch, client, {}
        ), scratch

    def test_each_pinned_recipe_is_downloaded_at_its_revision_checked_and_set_out_for_the_scan(
        self, tmp_path: Path
    ) -> None:
        client = Client(Kit.cache(tmp_path))
        plan, _scratch = self.plan(tmp_path, client)
        assert [a[1:3] for a in client.asked] == [
            ["download", REFERENCE],
            ["cache", "check-integrity"],
            ["cache", "path"],
        ]
        assert client.asked[0] == [
            "conan",
            "download",
            REFERENCE,
            "-r",
            "conancenter",
            "--only-recipe",
        ]
        (folder,) = plan.local
        assert (folder / "conanfile.py").read_bytes() == (
            CAPTURES / "conanfile.py.txt"
        ).read_bytes()
        assert plan.ecosystem == "conan" and not plan.files

    @pytest.mark.parametrize(
        "args",
        [
            ["install", ".", "-r", "acme"],
            ["install", ".", "--remote", "acme"],
            ["install", ".", "--remote=acme"],
            ["install", ".", "--no-lockfile"],
            ["install", ".", "--lockfile-partial"],
        ],
    )
    def test_what_would_leave_the_lock_or_the_checked_remote_is_refused(
        self, tmp_path: Path, args: list[str]
    ) -> None:
        client = Client(Kit.cache(tmp_path))
        with pytest.raises(InstallRefused, match="lock"):
            self.plan(tmp_path, client, args)
        assert client.asked == []

    def test_a_file_that_is_not_the_one_the_manifest_lists_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match="not the file its manifest lists"):
            self.plan(tmp_path, Client(Kit.cache(tmp_path, mangle="conanfile.py")))

    def test_a_file_the_manifest_does_not_list_is_refused(self, tmp_path: Path) -> None:
        folder = Kit.cache(tmp_path)
        (folder / "extra.py").write_text("print(1)", encoding="utf-8")
        with pytest.raises(InstallRefused, match="does not list"):
            self.plan(tmp_path, Client(folder))

    def test_conans_own_integrity_failure_and_a_failed_download_are_refused(
        self, tmp_path: Path
    ) -> None:
        with pytest.raises(InstallRefused, match="integrity check"):
            self.plan(tmp_path, Client(Kit.cache(tmp_path), integrity=1))
        with pytest.raises(InstallRefused, match="failed"):
            self.plan(tmp_path, Client(Kit.cache(tmp_path / "again"), download=1))

    def test_the_manifest_itself_is_the_captured_one_whose_md5s_the_files_have(
        self, tmp_path: Path
    ) -> None:
        files = ConanPlanner.verified(Kit.cache(tmp_path), REFERENCE)
        assert set(files) == {"conanfile.py", "conandata.yml"}


class TestTheLock:
    def test_no_lock_is_refused_with_the_command_that_writes_it(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match="conan lock create"):
            ConanPlanner.references(tmp_path, ["install", "."])

    def test_a_requirement_with_no_revision_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "conan.lock").write_text(
            json.dumps({"requires": ["zlib/1.3.1"]}), encoding="utf-8"
        )
        with pytest.raises(InstallRefused, match="without a recipe revision"):
            ConanPlanner.references(tmp_path, ["install", "."])

    def test_every_section_of_the_lock_is_read_once_per_reference(self, tmp_path: Path) -> None:
        other = "b" * 32
        Kit.lock(tmp_path, build_requires=[f"cmake/3.30.5#{other}%1.0", f"zlib/1.3.1#{REVISION}"])
        assert ConanPlanner.references(tmp_path, ["install", "."]) == [
            REFERENCE,
            f"cmake/3.30.5#{other}",
        ]

    def test_a_lock_named_on_the_command_line_is_the_one_read(self, tmp_path: Path) -> None:
        (tmp_path / "other.lock").write_text(
            json.dumps({"requires": [f"zlib/1.3.1#{REVISION}"]}), encoding="utf-8"
        )
        assert ConanPlanner.references(tmp_path, ["install", ".", "--lockfile=other.lock"]) == [
            REFERENCE
        ]

    @pytest.mark.parametrize("remote", ["../x", "a b"])
    def test_a_remote_name_that_is_not_one_is_refused(self, remote: str) -> None:
        with pytest.raises(InstallRefused):
            ConanPlanner.remote(["install", "-r", remote])


class TestTheRecipeIsTheOneTheLockNames:
    def test_the_revision_is_the_hash_of_the_manifests_own_lines(self, tmp_path: Path) -> None:
        listed = {
            line.split(": ")[0]: line.split(": ")[1]
            for line in (CAPTURES / "conanmanifest.txt")
            .read_text(encoding="utf-8")
            .splitlines()[1:]
        }
        assert ConanPlanner.revision_of(listed) == REVISION

    def test_a_recipe_whose_manifest_is_not_the_locked_revision_is_refused(
        self, tmp_path: Path
    ) -> None:
        other = "0" * 32
        with pytest.raises(InstallRefused, match="revision"):
            ConanPlanner.verified(Kit.cache(tmp_path), f"zlib/1.3.1#{other}")

    def test_the_plan_refuses_a_download_that_is_another_revision_than_the_lock_names(
        self, tmp_path: Path
    ) -> None:
        project = tmp_path / "project"
        project.mkdir()
        Kit.lock(project, requires=[f"zlib/1.3.1#{'1' * 32}%1.0"])
        scratch = tmp_path / "scratch"
        scratch.mkdir()
        with pytest.raises(InstallRefused, match="revision"):
            ConanPlanner.plan(
                "conan", ["install", "."], project, scratch, Client(Kit.cache(tmp_path)), {}
            )

    def test_a_manifest_that_lists_an_absolute_path_is_refused_not_read(
        self, tmp_path: Path
    ) -> None:
        outside = tmp_path / "outside.txt"
        outside.write_text("host file", encoding="utf-8")
        import hashlib

        md5 = hashlib.md5(b"host file").hexdigest()  # noqa: S324
        folder = tmp_path / "recipe"
        folder.mkdir()
        listed = {str(outside): md5}
        (folder / "conanmanifest.txt").write_text(f"1\n{outside}: {md5}\n", encoding="utf-8")
        revision = ConanPlanner.revision_of(listed)
        with pytest.raises(InstallRefused, match="not a file in its folder"):
            ConanPlanner.verified(folder, f"x/1.0#{revision}")
