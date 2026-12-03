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
        if words[:2] == ["graph", "info"]:
            return subprocess.CompletedProcess(
                argv, 0, json.dumps({"graph": {"nodes": {"0": {"ref": "conanfile"}}}}), ""
            )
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
            ["graph", "info"],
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

    def test_a_cache_that_cannot_say_where_the_recipe_is_stored_is_refused(
        self, tmp_path: Path
    ) -> None:
        class Lost(Client):
            def __call__(self, argv, cwd, env):
                if argv[1:3] == ["cache", "path"]:
                    return subprocess.CompletedProcess(argv, 1, "", "")
                return super().__call__(argv, cwd, env)

        with pytest.raises(InstallRefused, match="could not say where"):
            self.plan(tmp_path, Lost(Kit.cache(tmp_path)))

    def test_a_recipe_folder_with_no_manifest_is_refused(self, tmp_path: Path) -> None:
        folder = tmp_path / "empty"
        folder.mkdir()
        with pytest.raises(InstallRefused, match=r"no conanmanifest\.txt"):
            ConanPlanner.verified(folder, REFERENCE)

    def test_a_manifest_line_that_is_not_a_file_and_a_hash_is_refused(self, tmp_path: Path) -> None:
        folder = tmp_path / "odd"
        folder.mkdir()
        (folder / "conanmanifest.txt").write_text("1\nthis is not a listing\n", encoding="utf-8")
        with pytest.raises(InstallRefused, match="line Cordon cannot read"):
            ConanPlanner.verified(folder, REFERENCE)

    def test_the_manifest_itself_is_the_captured_one_whose_md5s_the_files_have(
        self, tmp_path: Path
    ) -> None:
        files = ConanPlanner.verified(Kit.cache(tmp_path), REFERENCE)
        assert set(files) == {"conanfile.py", "conandata.yml"}


class TestTheLock:
    def test_a_lock_that_is_not_json_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "conan.lock").write_text("{not json", encoding="utf-8")
        with pytest.raises(InstallRefused, match="not JSON"):
            ConanPlanner.references(tmp_path, ["install", "."])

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
        name = "/outside.txt"
        import hashlib

        md5 = hashlib.md5(b"host file").hexdigest()  # noqa: S324
        folder = tmp_path / "recipe"
        folder.mkdir()
        listed = {name: md5}
        (folder / "conanmanifest.txt").write_text(f"1\n{name}: {md5}\n", encoding="utf-8")
        revision = ConanPlanner.revision_of(listed)
        with pytest.raises(InstallRefused, match="not a file in its folder"):
            ConanPlanner.verified(folder, f"x/1.0#{revision}")


PACKAGE_ID = "d" * 40


class BinaryClient(Client):
    """A client whose graph holds zlib at the locked revision with one package id, and whose binary downloads into its own folder."""

    def __init__(
        self, recipe: Path, binary: Path, *, graph: Any = None, binary_download: int = 0
    ) -> None:
        super().__init__(recipe)
        self.binary, self.binary_download = binary, binary_download
        node = {"ref": f"zlib/1.3.1#{REVISION}", "package_id": PACKAGE_ID, "binary": "Missing"}
        self.graph = (
            {"graph": {"nodes": {"0": {"ref": "conanfile"}, "1": node}}} if graph is None else graph
        )

    def __call__(
        self, argv: list[str], cwd: Path, env: dict[str, str]
    ) -> subprocess.CompletedProcess[str]:
        words = argv[1:]
        if words[:2] == ["graph", "info"]:
            self.asked.append(list(argv))
            body = self.graph if isinstance(self.graph, str) else json.dumps(self.graph)
            return subprocess.CompletedProcess(argv, 0, body, "")
        if words[0] == "download" and ":" in words[1]:
            self.asked.append(list(argv))
            return subprocess.CompletedProcess(
                argv, self.binary_download, "", "no such binary" if self.binary_download else ""
            )
        if words[:2] == ["cache", "path"] and ":" in words[2]:
            self.asked.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, f"{self.binary}\n", "")
        if words[:2] == ["cache", "check-integrity"] and ":" in words[2]:
            self.asked.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, "", "")
        return super().__call__(argv, cwd, env)


class TestTheBinariesAreCheckedToo:
    @staticmethod
    def binary(tmp_path: Path) -> Path:
        folder = tmp_path / "binary"
        (folder / "lib").mkdir(parents=True)
        (folder / "lib" / "libz.a").write_bytes(b"archive")
        import hashlib

        md5 = hashlib.md5(b"archive").hexdigest()  # noqa: S324 - Conan's own manifest hash
        (folder / "conanmanifest.txt").write_text(f"1\nlib/libz.a: {md5}\n", encoding="utf-8")
        return folder

    def plan(self, tmp_path: Path, client: Client, args: list[str] | None = None):
        project = tmp_path / "project"
        project.mkdir(exist_ok=True)
        Kit.lock(project)
        scratch = tmp_path / "scratch"
        scratch.mkdir(exist_ok=True)
        return ConanPlanner.plan("conan", args or ["install", "."], project, scratch, client, {})

    def test_each_package_id_the_graph_names_is_downloaded_integrity_checked_and_set_out_for_the_scan(
        self, tmp_path: Path
    ) -> None:
        client = BinaryClient(Kit.cache(tmp_path), self.binary(tmp_path))
        plan = self.plan(tmp_path, client)
        reference = f"zlib/1.3.1#{REVISION}:{PACKAGE_ID}"
        assert ["conan", "download", reference, "-r", "conancenter"] in client.asked
        assert ["conan", "cache", "check-integrity", reference] in client.asked
        assert len(plan.local) == 2
        scanned = [p for p in plan.local if (p / "lib" / "libz.a").is_file()]
        assert len(scanned) == 1 and (scanned[0] / "lib" / "libz.a").read_bytes() == b"archive"

    def test_a_package_id_with_no_binary_on_the_remote_is_refused(self, tmp_path: Path) -> None:
        client = BinaryClient(Kit.cache(tmp_path), self.binary(tmp_path), binary_download=1)
        with pytest.raises(InstallRefused, match="no binary"):
            self.plan(tmp_path, client)

    def test_a_binary_that_is_not_the_files_its_manifest_lists_is_refused(
        self, tmp_path: Path
    ) -> None:
        binary = self.binary(tmp_path)
        (binary / "lib" / "libz.a").write_bytes(b"swapped")
        with pytest.raises(InstallRefused, match="not the file its manifest lists"):
            self.plan(tmp_path, BinaryClient(Kit.cache(tmp_path), binary))

    @pytest.mark.parametrize(
        "graph",
        [
            "not json",
            {"graph": {}},
            {"graph": {"nodes": []}},
            {"graph": {"nodes": {"1": {"ref": "zlib/1.3.1", "package_id": PACKAGE_ID}}}},
            {"graph": {"nodes": {"1": {"ref": f"zlib/1.3.1#{REVISION}", "package_id": "short"}}}},
        ],
    )
    def test_a_graph_that_is_not_one_with_pinned_revisions_and_package_ids_is_refused(
        self, tmp_path: Path, graph: Any
    ) -> None:
        with pytest.raises(InstallRefused, match="graph"):
            self.plan(
                tmp_path, BinaryClient(Kit.cache(tmp_path), self.binary(tmp_path), graph=graph)
            )

    def test_the_profile_flags_of_the_command_reach_the_graph_it_is_asked_for(
        self, tmp_path: Path
    ) -> None:
        flag = ConanPlanner.PROFILE_FLAGS[0]
        client = BinaryClient(Kit.cache(tmp_path), self.binary(tmp_path))
        self.plan(tmp_path, client, ["install", ".", flag, "mine", f"{flag}=other", "--unrelated"])
        [graph] = [argv for argv in client.asked if argv[1:3] == ["graph", "info"]]
        assert [flag, "mine", f"{flag}=other"] == [
            a for a in graph if a in (flag, "mine", f"{flag}=other")
        ]
        assert "--unrelated" not in graph

    def test_a_graph_the_client_could_not_build_is_refused_with_what_it_said(
        self, tmp_path: Path
    ) -> None:
        class Broken(BinaryClient):
            def __call__(self, argv, cwd, env):
                if argv[1:3] == ["graph", "info"]:
                    return subprocess.CompletedProcess(argv, 1, "", "no such profile")
                return super().__call__(argv, cwd, env)

        with pytest.raises(InstallRefused, match="no such profile"):
            self.plan(tmp_path, Broken(Kit.cache(tmp_path), self.binary(tmp_path)))

    def test_a_binary_larger_than_the_most_it_checks_is_refused(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        monkeypatch.setattr(ConanPlanner, "MOST_BINARY_BYTES", 3)
        with pytest.raises(InstallRefused, match="larger than Cordon checks"):
            self.plan(tmp_path, BinaryClient(Kit.cache(tmp_path), self.binary(tmp_path)))

    @pytest.mark.parametrize("flag", ["--build=missing", "--build", "-b", "--build=*"])
    def test_a_build_from_source_is_refused_because_source_runs_code_nothing_scanned(
        self, tmp_path: Path, flag: str
    ) -> None:
        with pytest.raises(InstallRefused, match="build"):
            self.plan(
                tmp_path,
                BinaryClient(Kit.cache(tmp_path), self.binary(tmp_path)),
                ["install", ".", flag],
            )


class TestTheRunIsOffline:
    @pytest.mark.parametrize("command", ["install", "create", "build", "test", "graph", "lock"])
    def test_a_command_that_resolves_is_told_to_use_the_checked_cache_only(
        self, command: str
    ) -> None:
        assert ConanPlanner.offline([command, "."]) == [command, ".", "--no-remote"]

    def test_the_flag_is_not_added_twice(self) -> None:
        assert ConanPlanner.offline(["install", ".", "--no-remote"]).count("--no-remote") == 1

    @pytest.mark.parametrize("command", ["export", "inspect", "source", "export-pkg"])
    def test_a_command_that_never_reaches_a_remote_is_left_as_it_is(self, command: str) -> None:
        assert ConanPlanner.offline([command, "."]) == [command, "."]
