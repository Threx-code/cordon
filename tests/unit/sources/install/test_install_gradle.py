"""Gradle through Cordon (`sources/install/managers/gradle.py`, `cli/commands/install/gradle.py`). The verification metadata is
the file Gradle 8.10.2 itself wrote (`gradle --write-verification-metadata sha256 compileJava`, in a throwaway container) for a
project depending on org.slf4j:slf4j-api 2.0.9."""

from __future__ import annotations

from pathlib import Path

import pytest

from cordon_scanner.sources.install.managers.gradle import GradlePlanner
from cordon_scanner.sources.install.plan import InstallRefused
from support import ROOT

REAL = (
    ROOT / "tests/unit/sources/install/gradle_captures/gradle-verification-metadata.xml"
).read_text(encoding="utf-8")


class TestTheVerificationMetadata:
    def test_every_listed_file_is_held_to_its_sha256_on_maven_central(self) -> None:
        files = GradlePlanner.files(REAL)
        assert len(files) == 4
        jar = next(f for f in files if f.url.endswith("slf4j-api-2.0.9.jar"))
        assert (
            jar.url
            == "https://repo.maven.apache.org/maven2/org/slf4j/slf4j-api/2.0.9/slf4j-api-2.0.9.jar"
        )
        assert (jar.name, jar.version, jar.algorithm) == ("org.slf4j:slf4j-api", "2.0.9", "sha256")
        assert (
            jar.digest.hex() == "0818930dc8d7debb403204611691da58e49d42c50b6ffcfdce02dadb7c3c2b6c"
        )

    def test_the_plan_reads_the_projects_own_file(self, tmp_path: Path) -> None:
        (tmp_path / "gradle").mkdir()
        (tmp_path / GradlePlanner.METADATA).write_text(REAL, encoding="utf-8")
        plan = GradlePlanner.plan(tmp_path)
        assert plan.ecosystem == "gradle" and len(plan.files) == 4

    def test_no_metadata_is_refused_with_the_command_that_writes_it(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match="write-verification-metadata"):
            GradlePlanner.plan(tmp_path)

    def test_a_file_larger_than_the_most_it_reads_is_refused(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        (tmp_path / "gradle").mkdir()
        (tmp_path / GradlePlanner.METADATA).write_text(REAL, encoding="utf-8")
        monkeypatch.setattr(GradlePlanner, "MOST_BYTES", 10)
        with pytest.raises(InstallRefused, match="larger than Cordon reads"):
            GradlePlanner.plan(tmp_path)

    def test_xml_that_is_not_well_formed_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match="not well-formed XML"):
            GradlePlanner.files("<verification-metadata><components>")

    def test_a_file_with_no_sha256_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match="no sha256"):
            GradlePlanner.files(REAL.replace("<sha256 ", "<md5 ", 1).replace("</sha256>", "</md5>"))

    def test_trusted_artifacts_are_refused_because_gradle_does_not_verify_them(self) -> None:
        trusted = REAL.replace(
            "</configuration>",
            '<trusted-artifacts><trust group="x"/></trusted-artifacts></configuration>',
        )
        with pytest.raises(InstallRefused, match="trusted artifacts"):
            GradlePlanner.files(trusted)

    def test_a_doctype_or_entity_is_never_parsed(self) -> None:
        bomb = '<!DOCTYPE x [<!ENTITY a "aaaa">]>' + REAL.split("?>", 1)[1]
        with pytest.raises(InstallRefused, match="DOCTYPE"):
            GradlePlanner.files(bomb)

    @pytest.mark.parametrize("name", ["../x", "a/b", "a b", ""])
    def test_a_file_name_that_is_not_one_path_part_is_refused(self, name: str) -> None:
        with pytest.raises(InstallRefused):
            GradlePlanner.files(REAL.replace("slf4j-api-2.0.9.jar", name, 1))

    def test_a_group_or_version_that_would_change_the_path_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match="name Cordon cannot read"):
            GradlePlanner.files(
                REAL.replace('group="org.slf4j" name="slf4j-api"', 'group="../x" name="slf4j-api"')
            )


class TestWhatInstalls:
    @pytest.mark.parametrize(
        "args",
        [["build"], ["test", "--info"], ["--no-daemon", "run"], ["assemble"], ["dependencies"]],
    )
    def test_a_task_that_resolves_is_guarded(self, args: list[str]) -> None:
        assert GradlePlanner.installs(args)

    @pytest.mark.parametrize(
        "args",
        [
            [],
            ["--version"],
            ["-v"],
            ["help"],
            ["tasks"],
            ["wrapper", "--gradle-version", "8"],
            ["clean"],
        ],
    )
    def test_a_command_that_fetches_nothing_runs_unchanged(self, args: list[str]) -> None:
        assert not GradlePlanner.installs(args)


class TestStrictVerification:
    def test_strict_is_put_in_front_of_the_tasks(self) -> None:
        assert GradlePlanner.strict(["build", "-x", "test"]) == [
            "--dependency-verification=strict",
            "build",
            "-x",
            "test",
        ]

    def test_a_persons_strict_is_kept_once(self) -> None:
        assert GradlePlanner.strict(["--dependency-verification=strict", "build"]) == [
            "--dependency-verification=strict",
            "build",
        ]
        assert GradlePlanner.strict(["-F", "strict", "build"]) == ["-F", "strict", "build"]

    @pytest.mark.parametrize(
        "args",
        [
            ["--dependency-verification=off", "build"],
            ["-F", "lenient", "build"],
            ["-Foff", "build"],
        ],
    )
    def test_any_other_mode_is_refused(self, args: list[str]) -> None:
        with pytest.raises(InstallRefused, match="lets Gradle load files nobody checked"):
            GradlePlanner.strict(args)


class TestAnInertWordDoesNotCarryAGuardedOne:
    @pytest.mark.parametrize(
        "args",
        [
            ["build", "clean"],
            ["clean", "build"],
            ["help", "assemble"],
            ["tasks", "test"],
            ["wrapper", "build"],
            ["--version", "build"],
        ],
    )
    def test_a_resolving_task_next_to_an_inert_one_is_still_guarded(self, args: list[str]) -> None:
        assert GradlePlanner.installs(args)

    def test_a_value_after_an_option_is_not_taken_for_a_task(self) -> None:
        assert not GradlePlanner.installs(["wrapper", "--gradle-version", "8.10.2"])
        assert not GradlePlanner.installs(["clean", "help"])


class TestWritingTheMetadataDuringTheRunIsRefused:
    @pytest.mark.parametrize(
        "args",
        [
            ["--write-verification-metadata", "sha256", "build"],
            ["--write-verification-metadata=sha256", "build"],
            ["-M", "sha256", "build"],
            ["-Msha256", "build"],
            ["build", "--write-verification-metadata", "sha256"],
        ],
    )
    def test_gradle_may_not_write_the_file_it_is_held_to(self, args: list[str]) -> None:
        with pytest.raises(InstallRefused, match="write the verification metadata"):
            GradlePlanner.strict(args)


class TestTrustTheMetadataGrantsWithoutAHash:
    @pytest.mark.parametrize(
        ("what", "snippet", "where"),
        [
            (
                "ignored keys",
                '<ignored-keys><ignored-key id="ABC"/></ignored-keys>',
                "</configuration>",
            ),
            (
                "trusted keys",
                '<trusted-keys><trusted-key id="ABC"/></trusted-keys>',
                "</configuration>",
            ),
        ],
    )
    def test_each_is_refused(self, what: str, snippet: str, where: str) -> None:
        changed = REAL.replace(where, snippet + where, 1)
        assert changed != REAL
        with pytest.raises(InstallRefused, match="trust"):
            GradlePlanner.files(changed)

    def test_also_trust_inside_a_checksum_is_refused(self) -> None:
        opened = 'origin="Generated by Gradle"/>'
        assert opened in REAL
        changed = REAL.replace(
            opened,
            'origin="Generated by Gradle"><also-trust value="' + "a" * 64 + '"/></sha256>',
            1,
        )
        with pytest.raises(InstallRefused, match="trust"):
            GradlePlanner.files(changed)

    def test_verification_switched_off_in_the_file_is_refused(self) -> None:
        changed = REAL.replace(
            "<verify-metadata>true</verify-metadata>", "<verify-metadata>false</verify-metadata>"
        )
        assert changed != REAL
        with pytest.raises(InstallRefused, match="verification"):
            GradlePlanner.files(changed)


class TestOnlyMavenCentralServesPlugins:
    @staticmethod
    def project(tmp_path: Path, settings: str) -> Path:
        (tmp_path / "gradle").mkdir()
        (tmp_path / GradlePlanner.METADATA).write_text(REAL, encoding="utf-8")
        (tmp_path / "settings.gradle").write_text(settings, encoding="utf-8")
        return tmp_path

    @pytest.mark.parametrize(
        "repositories",
        [
            "gradlePluginPortal()",
            "google()",
            "mavenLocal()",
            'maven { url "https://example.test/plugins" }',
            "maven { url = uri('https://example.test/plugins') }",
            "mavenCentral()\n        gradlePluginPortal()",
        ],
    )
    def test_a_plugin_repository_other_than_central_is_refused(
        self, tmp_path: Path, repositories: str
    ) -> None:
        project = self.project(
            tmp_path,
            f"pluginManagement {{\n    repositories {{\n        {repositories}\n    }}\n}}\n",
        )
        with pytest.raises(InstallRefused, match="plugin repository"):
            GradlePlanner.plan(project)

    def test_central_alone_is_accepted(self, tmp_path: Path) -> None:
        project = self.project(
            tmp_path, "pluginManagement {\n    repositories {\n        mavenCentral()\n    }\n}\n"
        )
        assert GradlePlanner.plan(project).ecosystem == "gradle"

    def test_a_buildscript_repository_other_than_central_is_refused_too(
        self, tmp_path: Path
    ) -> None:
        project = self.project(tmp_path, "")
        (tmp_path / "build.gradle").write_text(
            "buildscript {\n  repositories {\n    maven { url 'https://example.test/x' }\n  }\n}\n",
            encoding="utf-8",
        )
        with pytest.raises(InstallRefused, match="plugin repository"):
            GradlePlanner.plan(project)
