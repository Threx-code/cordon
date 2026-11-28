"""Maven through Cordon: where the build reads artifacts, what a project may declare, and what is scanned."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.sources.install.managers.maven import MavenPlanner
from cordon_scanner.sources.install.plan import InstallRefused

SHA1 = "ab" * 20


class Repo:
    """A private Maven repository on disk: a jar with the files Maven writes beside it."""

    @staticmethod
    def jar(
        root: Path,
        coordinate: str = "org/acme/lib/1.0/lib-1.0.jar",
        *,
        origin: str | None = "central=",
        sha1: str | None = SHA1,
    ) -> Path:
        jar = root / coordinate
        jar.parent.mkdir(parents=True, exist_ok=True)
        jar.write_bytes(b"jar bytes")
        if origin is not None:
            (jar.parent / "_remote.repositories").write_text(
                f"{jar.name}>{origin}\n", encoding="utf-8"
            )
        if sha1 is not None:
            (jar.parent / (jar.name + ".sha1")).write_text(
                sha1 + "  lib-1.0.jar\n", encoding="ascii"
            )
        (jar.parent / "lib-1.0.pom").write_text("<project/>", encoding="utf-8")
        return jar


class TestWhichCommandsInstall:
    @pytest.mark.parametrize(
        ("args", "installs"),
        [
            (["package"], True),
            (["-B", "verify"], True),
            (["clean"], False),
            (["clean", "clean"], False),
            (["clean", "package"], True),
            ([], False),
            (["--version"], False),
            (["-v", "package"], False),
            (["-h"], False),
        ],
    )
    def test_a_command_installs_when_it_has_a_goal_that_builds(
        self, args: list[str], installs: bool
    ) -> None:
        assert MavenPlanner.installs(args) is installs


class TestExtensions:
    def test_an_extensions_file_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / ".mvn").mkdir()
        (tmp_path / ".mvn" / "extensions.xml").write_text("<extensions/>", encoding="utf-8")
        with pytest.raises(InstallRefused, match="declares Maven extensions"):
            MavenPlanner.refuse_extensions(tmp_path)

    @pytest.mark.parametrize(
        "pom",
        [
            "<project><build><plugins><plugin><extensions>true</extensions></plugin></plugins></build></project>",
            "<project><build>\n<extensions>\n<extension><groupId>x</groupId></extension></extensions></build></project>",
        ],
    )
    def test_a_pom_that_declares_extensions_is_refused(self, tmp_path: Path, pom: str) -> None:
        (tmp_path / "pom.xml").write_text(pom, encoding="utf-8")
        with pytest.raises(InstallRefused, match="declares Maven extensions"):
            MavenPlanner.refuse_extensions(tmp_path)

    def test_a_project_with_none_is_let_through(self, tmp_path: Path) -> None:
        (tmp_path / "pom.xml").write_text("<project/>", encoding="utf-8")
        MavenPlanner.refuse_extensions(tmp_path)

    def test_a_directory_with_no_pom_is_let_through(self, tmp_path: Path) -> None:
        MavenPlanner.refuse_extensions(tmp_path)


class TestTheOptionsThatShapeTheResolve:
    def test_profiles_modules_files_settings_and_properties_are_kept(self) -> None:
        args = [
            "-P",
            "ci",
            "-pl",
            "app",
            "-Dfoo=1",
            "--file=other.xml",
            "package",
            "-B",
            "-DskipTests",
        ]
        assert MavenPlanner.resolve_args(args) == [
            "-P",
            "ci",
            "-pl",
            "app",
            "-Dfoo=1",
            "--file=other.xml",
            "-DskipTests",
        ]

    def test_the_local_repository_is_not_the_persons_to_set_here(self) -> None:
        assert MavenPlanner.resolve_args(["-Dmaven.repo.local=/x", "-Dkeep=1"]) == ["-Dkeep=1"]

    def test_an_option_with_no_value_keeps_an_empty_one(self) -> None:
        assert MavenPlanner.resolve_args(["-P"]) == ["-P", ""]


class TestRunningMaven:
    @staticmethod
    def runner(calls: list[list[str]], code: int = 0, stdout: str = "", stderr: str = "") -> Any:
        def run(argv: Any, cwd: Path, env: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            return subprocess.CompletedProcess([], code, stdout, stderr)

        return run

    def test_go_offline_runs_with_the_private_repository_and_the_resolve_options(
        self, tmp_path: Path
    ) -> None:
        calls: list[list[str]] = []
        MavenPlanner.go_offline(
            ["-P", "ci", "package"], self.runner(calls), "mvn", tmp_path, tmp_path / "r"
        )
        assert calls == [
            [
                "mvn",
                "-B",
                "-q",
                f"-Dmaven.repo.local={tmp_path / 'r'}",
                "-P",
                "ci",
                "dependency:go-offline",
            ]
        ]

    def test_a_project_with_extensions_is_refused_before_maven_runs(self, tmp_path: Path) -> None:
        (tmp_path / ".mvn").mkdir()
        (tmp_path / ".mvn" / "extensions.xml").write_text("<extensions/>", encoding="utf-8")
        calls: list[list[str]] = []
        with pytest.raises(InstallRefused):
            MavenPlanner.go_offline([], self.runner(calls), "mvn", tmp_path, tmp_path / "r")
        assert calls == []

    def test_each_missing_artifact_is_fetched_with_its_dependencies(self, tmp_path: Path) -> None:
        calls: list[list[str]] = []
        MavenPlanner.fetch_missing(
            [("org.acme", "lib", "1.0"), ("g", "a", "2")],
            self.runner(calls),
            "mvn",
            tmp_path,
            tmp_path / "r",
        )
        assert [c[-3:] for c in calls] == [
            ["dependency:get", "-Dartifact=org.acme:lib:1.0", "-Dtransitive=true"],
            ["dependency:get", "-Dartifact=g:a:2", "-Dtransitive=true"],
        ]

    def test_a_failed_run_shows_the_end_of_what_maven_said(self, tmp_path: Path) -> None:
        run = self.runner([], code=1, stdout="q" * 3000 + "BUILD FAILURE")
        with pytest.raises(InstallRefused) as caught:
            MavenPlanner.go_offline([], run, "mvn", tmp_path, tmp_path / "r")
        assert str(caught.value).endswith("BUILD FAILURE") and "could not resolve" in str(
            caught.value
        )

    def test_stderr_is_shown_when_stdout_is_empty(self, tmp_path: Path) -> None:
        run = self.runner([], code=1, stderr="only stderr")
        with pytest.raises(InstallRefused, match="only stderr"):
            MavenPlanner.go_offline([], run, "mvn", tmp_path, tmp_path / "r")


class TestThePrivateRepository:
    def test_a_jar_from_central_is_planned_with_its_published_sha1(self, tmp_path: Path) -> None:
        Repo.jar(tmp_path)
        plan = MavenPlanner.plan(tmp_path, set())
        (file,) = plan.files
        assert (file.name, file.version, file.digest) == (
            "org.acme:lib",
            "1.0",
            bytes.fromhex(SHA1),
        )
        assert file.url == "https://repo.maven.apache.org/maven2/org/acme/lib/1.0/lib-1.0.jar"

    def test_a_jar_already_checked_is_not_planned_again(self, tmp_path: Path) -> None:
        Repo.jar(tmp_path)
        known: set[str] = set()
        MavenPlanner.plan(tmp_path, known)
        assert known == {"org/acme/lib/1.0/lib-1.0.jar"}
        assert MavenPlanner.plan(tmp_path, known).files == []

    def test_a_jar_not_laid_out_as_maven_lays_it_out_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "x").mkdir()
        (tmp_path / "x" / "stray.jar").write_bytes(b"x")
        with pytest.raises(InstallRefused, match="is not where Maven keeps an artifact"):
            MavenPlanner.plan(tmp_path, set())

    @pytest.mark.parametrize("origin", [None, "other-mirror=", "central-xyz="])
    def test_a_jar_that_did_not_come_from_central_is_refused(
        self, tmp_path: Path, origin: str | None
    ) -> None:
        Repo.jar(tmp_path, origin=origin)
        with pytest.raises(InstallRefused, match="other than Maven Central"):
            MavenPlanner.plan(tmp_path, set())

    def test_the_newer_resolvers_hashed_central_name_is_central_too(self, tmp_path: Path) -> None:
        Repo.jar(tmp_path, origin="central-" + "0f" * 8 + "=")
        assert len(MavenPlanner.plan(tmp_path, set()).files) == 1

    @pytest.mark.parametrize("sha1", [None, "nothex" + "0" * 34, "ab" * 19])
    def test_a_jar_with_no_usable_sha1_is_refused(self, tmp_path: Path, sha1: str | None) -> None:
        Repo.jar(tmp_path, sha1=sha1)
        with pytest.raises(InstallRefused, match="has no sha1 from Maven Central"):
            MavenPlanner.plan(tmp_path, set())

    def test_the_scanned_jars_and_the_poms_go_into_the_local_repository(
        self, tmp_path: Path
    ) -> None:
        private, scanned, local = tmp_path / "private", tmp_path / "scanned", tmp_path / "local"
        scanned.mkdir()
        Repo.jar(private)
        (private / "org" / "acme" / "lib" / "maven-metadata.xml").write_text(
            "<metadata/>", encoding="utf-8"
        )
        plan = MavenPlanner.plan(private, set())
        (scanned / plan.files[0].filename).write_bytes(b"the scanned bytes")
        MavenPlanner.seed(private, plan.files, scanned, local)
        assert (local / "org/acme/lib/1.0/lib-1.0.jar").read_bytes() == b"the scanned bytes"
        assert (local / "org/acme/lib/1.0/lib-1.0.pom").read_text(encoding="utf-8") == "<project/>"
        assert (local / "org/acme/lib/maven-metadata.xml").is_file()

    def test_a_jar_nobody_scanned_is_never_copied(self, tmp_path: Path) -> None:
        private, local = tmp_path / "private", tmp_path / "local"
        Repo.jar(private)
        MavenPlanner.seed(private, [], tmp_path, local)
        assert not (local / "org/acme/lib/1.0/lib-1.0.jar").exists()
        assert (local / "org/acme/lib/1.0/lib-1.0.pom").is_file()


class TestWhatTheOfflineBuildStoppedOn:
    def test_the_artifacts_named_as_absent_are_listed_once_and_in_order(self) -> None:
        output = (
            "[ERROR] org.b:two:jar:2.0 (absent)\n"
            "[ERROR] org.a:one:jar:1.0 has not been downloaded\n"
            "[ERROR] org.a:one:jar:1.0 (absent)\n"
            "[ERROR] org.c:plug:maven-plugin:3.1 (absent)\n"
            "[ERROR] org.d:cls:jar:sources:4.0 (absent)\n"
            "[ERROR] something unrelated: x:y:z\n"
        )
        assert MavenPlanner.missing(output) == [
            ("org.a", "one", "1.0"),
            ("org.b", "two", "2.0"),
            ("org.c", "plug", "3.1"),
            ("org.d", "cls", "4.0"),
        ]

    def test_an_output_that_names_nothing_gives_nothing(self) -> None:
        assert MavenPlanner.missing("BUILD FAILURE") == []


class TestWhereTheBuildReadsArtifacts:
    @pytest.fixture(autouse=True)
    def clean_environment(self, monkeypatch: pytest.MonkeyPatch) -> None:
        for name in ("MAVEN_ARGS", "MAVEN_OPTS"):
            monkeypatch.delenv(name, raising=False)

    def test_the_command_line_names_it(self, tmp_path: Path) -> None:
        found = MavenPlanner.local_repository(
            ["-Dmaven.repo.local=/data/repo", "package"], tmp_path
        )
        assert found == Path("/data/repo")

    def test_maven_args_and_maven_opts_name_it_too(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("MAVEN_ARGS", "-B -Dmaven.repo.local=/from/args")
        assert MavenPlanner.local_repository([], tmp_path) == Path("/from/args")
        monkeypatch.delenv("MAVEN_ARGS")
        monkeypatch.setenv("MAVEN_OPTS", "-Xmx1g -Dmaven.repo.local=/from/opts")
        assert MavenPlanner.local_repository([], tmp_path) == Path("/from/opts")

    def test_the_projects_maven_config_names_it_too(self, tmp_path: Path) -> None:
        (tmp_path / ".mvn").mkdir()
        (tmp_path / ".mvn" / "maven.config").write_text(
            "-B\n-Dmaven.repo.local=/from/config\n", encoding="utf-8"
        )
        assert MavenPlanner.local_repository([], tmp_path) == Path("/from/config")

    def test_the_user_settings_name_it_when_nothing_else_does(self, tmp_path: Path) -> None:
        home = tmp_path / "home"
        (home / ".m2").mkdir(parents=True)
        (home / ".m2" / "settings.xml").write_text(
            "<settings><localRepository> /srv/m2 </localRepository></settings>", encoding="utf-8"
        )
        assert MavenPlanner.local_repository([f"-Duser.home={home}"], tmp_path) == Path("/srv/m2")

    @pytest.mark.parametrize(
        "settings",
        [
            "<settings><localRepository>${user.dir}/r</localRepository></settings>",
            "<settings><localRepository></localRepository></settings>",
            "<settings><localRepository>/unclosed</settings>",
            "<settings/>",
            "<settings><localRepository>" + "/x" * 300 + "</localRepository></settings>",
        ],
    )
    def test_a_setting_that_is_empty_open_computed_or_too_long_is_not_trusted(
        self, tmp_path: Path, settings: str
    ) -> None:
        home = tmp_path / "home"
        (home / ".m2").mkdir(parents=True)
        (home / ".m2" / "settings.xml").write_text(settings, encoding="utf-8")
        assert (
            MavenPlanner.local_repository([f"-Duser.home={home}"], tmp_path)
            == home / ".m2" / "repository"
        )

    def test_otherwise_it_is_under_the_java_home(self, tmp_path: Path) -> None:
        assert MavenPlanner.local_repository([f"-Duser.home={tmp_path}"], tmp_path) == (
            tmp_path / ".m2" / "repository"
        )

    def test_java_reads_the_account_database_not_the_environment(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pwd = pytest.importorskip("pwd")
        monkeypatch.setenv("HOME", "/somewhere/else")
        assert MavenPlanner.java_home([]) == Path(pwd.getpwuid(os.getuid()).pw_dir)

    def test_an_account_with_no_entry_falls_back_to_the_home_variable(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        pwd = pytest.importorskip("pwd")

        def missing(uid: int) -> Any:
            raise KeyError(uid)

        monkeypatch.setattr(pwd, "getpwuid", missing)
        monkeypatch.setenv("HOME", str(tmp_path))
        assert MavenPlanner.java_home([]) == tmp_path

    def test_other_words_do_not_name_a_home(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pwd = pytest.importorskip("pwd")
        monkeypatch.setattr(
            pwd, "getpwuid", lambda uid: type("Entry", (), {"pw_dir": str(tmp_path)})()
        )
        assert MavenPlanner.java_home(["-B", "-Dx=1"]) == tmp_path

    def test_a_home_named_on_the_command_line_wins(self, tmp_path: Path) -> None:
        assert MavenPlanner.java_home([f"-Duser.home={tmp_path}"]) == tmp_path


class TestTheOfflineBuild:
    def test_offline_comes_first_and_is_not_repeated(self) -> None:
        assert MavenPlanner.offline("mvn", ["-o", "package", "--offline", "-B"]) == [
            "mvn",
            "--offline",
            "package",
            "-B",
        ]
