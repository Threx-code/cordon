"""NuGet through Cordon: which commands restore, the lock it reads, the hashes it holds a package to."""

from __future__ import annotations

import base64
import gzip
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.sources.install.managers.nuget import NuGetPlanner
from cordon_scanner.sources.install.plan import InstallRefused
from support import requires_case_sensitive_files

DIGEST = bytes(range(64))
HASH = base64.b64encode(DIGEST).decode()
LEAF = f"{NuGetPlanner.REGISTRATION}/acme.lib/1.0.0.json"
CATALOG = "https://api.nuget.org/v3/catalog0/acme.lib.1.0.0.json"


class Nuget:
    """What nuget.org answers, by URL: bytes, a document, or an error to raise."""

    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.asked: list[str] = []

    def fetch(self, url: str, ecosystem: str) -> bytes:
        self.asked.append(url)
        answer = self.answers[url]
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, bytes) else json.dumps(answer).encode()

    @classmethod
    def publishing(
        cls, *, algorithm: str = "SHA512", package_hash: str = HASH, name: str = "Acme.Lib"
    ) -> Nuget:
        return cls(
            {
                LEAF: {"catalogEntry": CATALOG},
                CATALOG: {
                    "id": name,
                    "packageHashAlgorithm": algorithm,
                    "packageHash": package_hash,
                },
            }
        )


class Lock:
    @staticmethod
    def text(*packages: tuple[str, dict[str, Any]], framework: str = "net8.0") -> str:
        return json.dumps({"version": 1, "dependencies": {framework: dict(packages)}})

    @staticmethod
    def package(version: str = "1.0.0", content_hash: str = HASH) -> dict[str, Any]:
        return {"type": "Direct", "resolved": version, "contentHash": content_hash}


class Dotnet:
    """`dotnet` as a runner: it records commands and writes the lock a restore would write."""

    def __init__(
        self, *, lock: str | None, add_code: int = 0, restore_code: int = 0, stderr: str = ""
    ) -> None:
        self.calls: list[list[str]] = []
        self.lock = lock
        self.add_code = add_code
        self.restore_code = restore_code
        self.stderr = stderr

    def __call__(self, argv: Any, cwd: Path, env: Any) -> subprocess.CompletedProcess[str]:
        argv = list(argv)
        self.calls.append(argv)
        if argv[1] == "add":
            return subprocess.CompletedProcess([], self.add_code, "", self.stderr)
        if self.restore_code == 0 and self.lock is not None:
            (cwd / "packages.lock.json").write_text(self.lock, encoding="utf-8")
        return subprocess.CompletedProcess([], self.restore_code, "", self.stderr)


class Project:
    @staticmethod
    def made(tmp_path: Path, *, csproj: bool = True) -> Path:
        project = tmp_path / "project"
        project.mkdir()
        if csproj:
            (project / "app.csproj").write_text("<Project/>", encoding="utf-8")
        return project


class TestWhichCommandsRestore:
    @pytest.mark.parametrize(
        ("args", "installs"),
        [
            ([], False),
            (["restore"], True),
            (["build"], True),
            (["build", "--no-restore"], False),
            (["add", "package", "x"], True),
            (["add", "x", "package"], True),
            (["add", "reference", "x"], False),
            (["tool", "install", "x"], True),
            (["tool", "update", "x"], True),
            (["tool", "uninstall", "x"], False),
            (["tool"], False),
            (["new", "console"], False),
        ],
    )
    def test_a_command_restores_when_it_imports_what_a_package_ships(
        self, args: list[str], installs: bool
    ) -> None:
        assert NuGetPlanner.installs(args) is installs


class TestSavedFiles:
    @requires_case_sensitive_files
    def test_the_project_files_and_locks_are_saved_and_build_output_is_not(
        self, tmp_path: Path
    ) -> None:
        project = Project.made(tmp_path)
        for name in (
            "packages.lock.json",
            "NuGet.Config",
            "Directory.Packages.props",
            "Directory.Build.props",
            "app.sln",
            "app.slnx",
            "lib.fsproj",
            "lib.vbproj",
            "notes.txt",
        ):
            (project / name).write_text("x", encoding="utf-8")
        (project / "sub").mkdir()
        (project / "sub" / "inner.csproj").write_text("x", encoding="utf-8")
        # the lower-case spelling goes in another folder: on a case-insensitive disk (macOS, Windows) `nuget.config` and
        # `NuGet.Config` in one folder are one file
        (project / "sub" / "nuget.config").write_text("x", encoding="utf-8")
        for skipped in ("bin", "obj", "node_modules"):
            (project / skipped).mkdir()
            (project / skipped / "packages.lock.json").write_text("x", encoding="utf-8")
        assert sorted(NuGetPlanner.saved(project)) == [
            "Directory.Build.props",
            "Directory.Packages.props",
            "NuGet.Config",
            "app.csproj",
            "app.sln",
            "app.slnx",
            "lib.fsproj",
            "lib.vbproj",
            "packages.lock.json",
            "sub/inner.csproj",
            "sub/nuget.config",
        ]


class TestTheLockFile:
    def test_every_target_frameworks_packages_are_listed_and_projects_skipped(self) -> None:
        text = json.dumps(
            {
                "dependencies": {
                    "net8.0": {
                        "Acme.Lib": Lock.package("1.0.0"),
                        "Mine": {"type": "Project"},
                        "Notadict": "text",
                    },
                    "net6.0": {"Acme.Lib": Lock.package("1.0.0"), "Other": Lock.package("2.0.0")},
                    "empty": None,
                }
            }
        )
        assert NuGetPlanner.locked_packages(text) == [
            ("Acme.Lib", "1.0.0"),
            ("Acme.Lib", "1.0.0"),
            ("Other", "2.0.0"),
        ]

    def test_a_document_that_is_not_json_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"packages\.lock\.json could not be read"):
            NuGetPlanner.locked_packages("{not json")

    @pytest.mark.parametrize(
        "entry",
        [
            {"type": "Direct", "contentHash": HASH},
            {"type": "Direct", "resolved": "1.0"},
            {"type": "Direct", "resolved": "1.0", "contentHash": "not base64!"},
            {
                "type": "Direct",
                "resolved": "1.0",
                "contentHash": base64.b64encode(b"short").decode(),
            },
        ],
    )
    def test_a_package_with_no_version_or_no_sha512_is_refused_by_name(
        self, entry: dict[str, Any]
    ) -> None:
        with pytest.raises(InstallRefused, match=r"Acme\.Lib has no resolved version or SHA-512"):
            NuGetPlanner.locked_packages(Lock.text(("Acme.Lib", entry)))

    def test_a_lock_with_no_dependencies_has_none(self) -> None:
        assert NuGetPlanner.locked_packages("{}") == []


class TestWhatNugetOrgPublishes:
    def test_a_version_is_held_to_the_sha512_the_catalog_records(self) -> None:
        registry = Nuget.publishing(name="Acme.Lib")
        file = NuGetPlanner.published("Acme.Lib", "1.0.0", registry)
        assert registry.asked == [LEAF, CATALOG]
        assert (file.name, file.version, file.digest) == ("Acme.Lib", "1.0.0", DIGEST)
        assert file.url == f"{NuGetPlanner.FLAT}/acme.lib/1.0.0/acme.lib.1.0.0.nupkg"

    def test_the_catalogs_spelling_of_the_name_is_the_one_kept(self) -> None:
        assert (
            NuGetPlanner.published("acme.lib", "1.0.0", Nuget.publishing(name="Acme.Lib")).name
            == "Acme.Lib"
        )

    @pytest.mark.parametrize("name", ["", "a b", "x/y", "A" * 101 + "!"])
    def test_a_name_that_is_not_a_package_id_is_refused_before_any_request(self, name: str) -> None:
        registry = Nuget({})
        with pytest.raises(InstallRefused, match="is not a NuGet package id"):
            NuGetPlanner.published(name, "1.0.0", registry)
        assert registry.asked == []

    @pytest.mark.parametrize(
        "registry",
        [
            Nuget.publishing(algorithm="SHA256"),
            Nuget.publishing(package_hash="not base64!"),
            Nuget.publishing(package_hash=base64.b64encode(b"short").decode()),
            Nuget({LEAF: {}}),
            Nuget({LEAF: {"catalogEntry": 5}}),
        ],
    )
    def test_a_version_with_no_published_sha512_is_refused(self, registry: Nuget) -> None:
        with pytest.raises(InstallRefused, match=r"publishes no SHA-512 for Acme\.Lib 1\.0\.0"):
            NuGetPlanner.published("Acme.Lib", "1.0.0", registry)

    def test_the_algorithm_name_is_read_in_any_case(self) -> None:
        assert (
            NuGetPlanner.published("Acme.Lib", "1.0.0", Nuget.publishing(algorithm="sha512")).digest
            == DIGEST
        )

    @pytest.mark.parametrize(
        ("name", "version"), [("a b", "1.0"), ("Acme", ""), ("Acme", "1 0"), ("Acme", "v" * 65)]
    )
    def test_a_package_and_version_that_would_make_a_strange_url_are_refused(
        self, name: str, version: str
    ) -> None:
        with pytest.raises(InstallRefused, match="is not a NuGet package and version"):
            NuGetPlanner.package_file(name, version, DIGEST)

    @pytest.mark.parametrize(
        ("answer", "words"),
        [
            (b"not json", "answered nothing usable"),
            (RuntimeError("boom"), "answered nothing usable"),
            (OSError("unreachable"), "answered nothing usable"),
        ],
    )
    def test_an_answer_that_cannot_be_read_is_refused_naming_the_url(
        self, answer: Any, words: str
    ) -> None:
        with pytest.raises(InstallRefused, match=words):
            NuGetPlanner._json(
                "https://api.nuget.org/x", Nuget({"https://api.nuget.org/x": answer})
            )

    def test_a_gzip_answer_is_unpacked_and_one_that_is_not_an_object_is_empty(self) -> None:
        url = "https://api.nuget.org/x"
        assert NuGetPlanner._json(url, Nuget({url: gzip.compress(b'{"a": 1}')})) == {"a": 1}
        assert NuGetPlanner._json(url, Nuget({url: b"[1, 2]"})) == {}


class TestTools:
    INDEX = f"{NuGetPlanner.FLAT}/acme.lib/index.json"

    def test_the_newest_stable_version_is_chosen_when_none_is_named(self) -> None:
        registry = Nuget.publishing()
        registry.answers[self.INDEX] = {"versions": ["0.9.0", "1.0.0-beta", "1.0.0", "2.0.0-rc"]}
        registry.answers[f"{NuGetPlanner.REGISTRATION}/acme.lib/1.0.0.json"] = registry.answers[
            LEAF
        ]
        plan = NuGetPlanner.tool("Acme.Lib", "", registry)
        assert [f.version for f in plan.files] == ["1.0.0"] and plan.files[0].requested

    def test_a_named_version_is_used_as_it_is(self) -> None:
        registry = Nuget.publishing()
        plan = NuGetPlanner.tool("Acme.Lib", "1.0.0", registry)
        assert plan.files[0].version == "1.0.0" and self.INDEX not in registry.asked

    def test_a_package_with_only_prereleases_has_no_default(self) -> None:
        registry = Nuget({self.INDEX: {"versions": ["1.0.0-beta"]}})
        with pytest.raises(InstallRefused, match=r"no stable version of acme\.lib"):
            NuGetPlanner.tool("Acme.Lib", "", registry)

    def test_a_package_with_no_versions_listed_has_no_default(self) -> None:
        with pytest.raises(InstallRefused, match="no stable version"):
            NuGetPlanner.tool("Acme.Lib", "", Nuget({self.INDEX: {}}))

    def test_a_name_that_is_not_a_package_id_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match="is not a NuGet package id"):
            NuGetPlanner.tool("a b", "1.0", Nuget({}))


class TestResolvingTheProject:
    LOCK = Lock.text(("Acme.Lib", Lock.package()))

    def test_a_directory_with_no_project_has_nothing_to_restore(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match="nothing to restore"):
            NuGetPlanner.project(
                ["restore"],
                Dotnet(lock=None),
                "dotnet",
                Project.made(tmp_path, csproj=False),
                tmp_path / "p",
                Nuget({}),
            )

    def test_a_lock_alone_is_not_a_project(self, tmp_path: Path) -> None:
        project = Project.made(tmp_path, csproj=False)
        (project / "packages.lock.json").write_text(self.LOCK, encoding="utf-8")
        with pytest.raises(InstallRefused, match="nothing to restore"):
            NuGetPlanner.project(
                ["restore"], Dotnet(lock=None), "dotnet", project, tmp_path / "p", Nuget({})
            )

    def test_a_restore_writes_a_lock_and_the_plan_holds_the_package_and_the_files_to_put_back(
        self, tmp_path: Path
    ) -> None:
        run = Dotnet(lock=self.LOCK)
        plan = NuGetPlanner.project(
            ["restore"], run, "dotnet", Project.made(tmp_path), tmp_path / "p", Nuget.publishing()
        )
        assert run.calls[0][:5] == [
            "dotnet",
            "restore",
            "--use-lock-file",
            "--force-evaluate",
            "--packages",
        ]
        assert [f.name for f in plan.files] == ["Acme.Lib"]
        assert set(plan.manifests) == {"saved:app.csproj"}

    def test_add_package_adds_without_restoring_and_then_restores(self, tmp_path: Path) -> None:
        run = Dotnet(lock=self.LOCK)
        NuGetPlanner.project(
            ["add", "package", "Acme.Lib"],
            run,
            "dotnet",
            Project.made(tmp_path),
            tmp_path / "p",
            Nuget.publishing(),
        )
        assert run.calls[0] == ["dotnet", "add", "package", "Acme.Lib", "--no-restore"]
        assert run.calls[1][1] == "restore"

    def test_an_add_that_fails_puts_the_project_back_and_shows_why(self, tmp_path: Path) -> None:
        project = Project.made(tmp_path)
        run = Dotnet(lock=None, add_code=1, stderr="error NU1101: unable to find package")
        with pytest.raises(InstallRefused, match="could not add the package:\nerror NU1101"):
            NuGetPlanner.project(
                ["add", "package", "x"], run, "dotnet", project, tmp_path / "p", Nuget({})
            )
        assert (project / "app.csproj").read_text(encoding="utf-8") == "<Project/>"

    def test_a_restore_that_fails_removes_a_lock_it_wrote_and_shows_why(
        self, tmp_path: Path
    ) -> None:
        project = Project.made(tmp_path)
        run = Dotnet(lock=None, restore_code=1, stderr="restore failed")
        with pytest.raises(InstallRefused, match="could not resolve the restore:\nrestore failed"):
            NuGetPlanner.project(["restore"], run, "dotnet", project, tmp_path / "p", Nuget({}))
        assert not (project / "packages.lock.json").exists()

    def test_a_restore_that_wrote_no_lock_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"wrote no packages\.lock\.json"):
            NuGetPlanner.project(
                ["restore"],
                Dotnet(lock=None),
                "dotnet",
                Project.made(tmp_path),
                tmp_path / "p",
                Nuget({}),
            )

    def test_a_lock_that_cannot_be_planned_puts_the_project_back(self, tmp_path: Path) -> None:
        project = Project.made(tmp_path)
        (project / "packages.lock.json").write_text("OLD", encoding="utf-8")
        bad = Lock.text(("Acme.Lib", {"type": "Direct"}))
        with pytest.raises(InstallRefused, match="no resolved version"):
            NuGetPlanner.project(
                ["restore"], Dotnet(lock=bad), "dotnet", project, tmp_path / "p", Nuget({})
            )
        assert (project / "packages.lock.json").read_text(encoding="utf-8") == "OLD"

    def test_the_same_package_in_two_locks_is_planned_once_whatever_its_case(
        self, tmp_path: Path
    ) -> None:
        project = Project.made(tmp_path)
        (project / "sub").mkdir()
        (project / "sub" / "packages.lock.json").write_text(
            Lock.text(("ACME.LIB", Lock.package("1.0.0"))), encoding="utf-8"
        )
        (project / "obj").mkdir()
        (project / "obj" / "packages.lock.json").write_text("not read", encoding="utf-8")
        (project / "packages.lock.json").write_text(self.LOCK, encoding="utf-8")
        registry = Nuget.publishing()
        files = NuGetPlanner.files_in(project, registry)
        assert len(files) == 1 and registry.asked.count(LEAF) == 1


class TestPuttingTheProjectBack:
    def test_the_saved_files_come_back_and_a_lock_that_was_not_there_goes(
        self, tmp_path: Path
    ) -> None:
        project = Project.made(tmp_path)
        saved = {"app.csproj": b"<Project/>"}
        (project / "app.csproj").write_text("changed", encoding="utf-8")
        (project / "packages.lock.json").write_text("new", encoding="utf-8")
        (project / "obj").mkdir()
        (project / "obj" / "packages.lock.json").write_text("build output", encoding="utf-8")
        NuGetPlanner.restore(project, saved)
        assert (project / "app.csproj").read_bytes() == b"<Project/>"
        assert not (project / "packages.lock.json").exists()
        assert (project / "obj" / "packages.lock.json").exists(), "build output is not the persons"


class TestTheScannedSource:
    def test_the_command_restores_only_what_the_lock_records_from_the_scanned_source(self) -> None:
        config = Path("/c/nuget.config")
        assert NuGetPlanner.locked(["add", "package", "x"], config) == [
            "restore",
            "--locked-mode",
            "--configfile",
            str(config),
        ]
        assert NuGetPlanner.locked(["restore", "-v", "q"], config) == [
            "restore",
            "-v",
            "q",
            "--locked-mode",
            "--configfile",
            str(config),
        ]
        assert NuGetPlanner.locked(["restore", "--locked-mode"], config).count("--locked-mode") == 1
        assert NuGetPlanner.locked(["build", "-c", "Release", "--", "arg"], config) == [
            "build",
            "-c",
            "Release",
            "-p:RestoreLockedMode=true",
            "-p:RestoreConfigFile=/c/nuget.config",
            "--",
            "arg",
        ]
        assert NuGetPlanner.locked(["build"], config) == [
            "build",
            "-p:RestoreLockedMode=true",
            "-p:RestoreConfigFile=/c/nuget.config",
        ]

    def test_the_scanned_packages_are_written_under_the_names_a_folder_source_reads(
        self, tmp_path: Path
    ) -> None:
        file = NuGetPlanner.package_file("Acme.Lib", "1.0.0-Beta", DIGEST)
        scanned, source = tmp_path / "scanned", tmp_path / "source"
        scanned.mkdir()
        (scanned / file.filename).write_bytes(b"the nupkg")
        NuGetPlanner.scanned_source([file], scanned, source)
        assert (source / "acme.lib.1.0.0-beta.nupkg").read_bytes() == b"the nupkg"

    def test_the_config_has_one_source_the_folder_with_its_path_quoted(self) -> None:
        config = NuGetPlanner.source_config(Path("/tmp/a \"b\" 'd' & <c>"))
        assert "<clear />" in config and config.count("<add ") == 1
        assert "&amp;" in config and "&lt;c&gt;" in config and "&quot;b&quot;" in config
