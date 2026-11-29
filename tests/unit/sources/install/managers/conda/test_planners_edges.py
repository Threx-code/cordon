"""The package-manager planners at their edges: what each refuses and says (a resolve that failed, a lock that is missing, unreadable
or names a source Cordon does not check), the files each restores, and the places each reads."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any, ClassVar

import pytest

from cordon_scanner.sources.install.managers.composer import ComposerPlanner
from cordon_scanner.sources.install.managers.conda import CondaPlanner
from cordon_scanner.sources.install.managers.hex import HexPlanner
from cordon_scanner.sources.install.managers.pub import PubPlanner
from cordon_scanner.sources.install.plan import InstallRefused

SHA = "ab" * 32


class Run:
    """A runner that answers with one process result and writes what the tool would write."""

    def __init__(
        self, code: int = 0, out: str = "", err: str = "", writes: dict[str, str] | None = None
    ) -> None:
        self.code, self.out, self.err, self.writes = code, out, err, writes or {}
        self.asked: list[list[str]] = []

    def __call__(self, argv: list[str], cwd: Path, env: dict[str, str]) -> Any:
        self.asked.append(argv)
        for name, text in self.writes.items():
            (cwd / name).write_text(text, encoding="utf-8")
        return subprocess.CompletedProcess(argv, self.code, self.out, self.err)


class TestCondaPlans:
    def test_an_environment_command_is_refused_in_words(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"does not check `conda env create/update`"):
            CondaPlanner.plan(["env", "create"], Run(), "conda", tmp_path)

    def test_a_dry_run_that_is_not_json_is_refused_with_what_conda_said(
        self, tmp_path: Path
    ) -> None:
        with pytest.raises(InstallRefused, match=r"dry run could not be read:\nboom"):
            CondaPlanner.plan(["install", "x"], Run(out="not json", err="boom"), "conda", tmp_path)

    @pytest.mark.parametrize(
        ("answer", "said"),
        [
            ({"message": "no such package"}, "no such package"),
            ({"error": "solver failed"}, "solver failed"),
        ],
    )
    def test_a_resolve_that_failed_says_why(
        self, tmp_path: Path, answer: dict[str, str], said: str
    ) -> None:
        with pytest.raises(InstallRefused, match=said):
            CondaPlanner.plan(
                ["install", "x"], Run(code=1, out=json.dumps(answer)), "conda", tmp_path
            )

    def test_a_nonzero_exit_with_only_stderr_says_that(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"could not resolve the install:\nlow disk"):
            CondaPlanner.plan(
                ["install", "x"], Run(code=1, out="{}", err="low disk"), "conda", tmp_path
            )

    def test_a_package_with_no_sha256_is_refused(self) -> None:
        entry = {"name": "p", "url": "https://conda.anaconda.org/c/p-1-0.conda", "sha256": "x"}
        with pytest.raises(InstallRefused, match=r"p has no sha256 in its channel's index"):
            CondaPlanner.package_file(entry)

    def test_a_url_that_is_no_conda_package_file_is_refused(self) -> None:
        entry = {"name": "p", "url": "https://conda.anaconda.org/c/readme.txt", "sha256": SHA}
        with pytest.raises(InstallRefused, match=r"is not a conda package file"):
            CondaPlanner.package_file(entry)


class TestCondasPackageCache:
    @staticmethod
    def info(*directories: str) -> Run:
        return Run(out=json.dumps({"pkgs_dirs": list(directories)}))

    def test_the_first_directory_conda_can_write_is_the_cache(self, tmp_path: Path) -> None:
        found = CondaPlanner.package_cache(self.info(str(tmp_path / "pkgs")), "conda")
        assert found == tmp_path / "pkgs" and found.is_dir()

    def test_an_answer_that_is_not_json_names_no_directory(self) -> None:
        with pytest.raises(InstallRefused, match=r"no package cache Cordon can write"):
            CondaPlanner.package_cache(Run(out="not json"), "conda")

    def test_a_directory_nobody_can_write_is_passed_over(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(os, "access", lambda path, mode: False)
        with pytest.raises(InstallRefused, match=r"no package cache Cordon can write"):
            CondaPlanner.package_cache(self.info(str(tmp_path / "pkgs")), "conda")


class TestPubPlans:
    LOCK = (
        "packages:\n"
        "  http:\n"
        "    dependency: direct\n"
        "    description:\n"
        f'      sha256: "{SHA}"\n'
        '      url: "https://pub.dev"\n'
        "    source: hosted\n"
        '    version: "1.2.0"\n'
        "sdks:\n  dart: any\n"
    )

    @staticmethod
    def project(tmp_path: Path, **files: str) -> Path:
        for name, text in files.items():
            (tmp_path / name.replace("_", ".")).write_text(text, encoding="utf-8")
        return tmp_path

    def test_a_project_with_no_pubspec_has_nothing_to_resolve(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"no pubspec.yaml here"):
            PubPlanner.project(["pub", "get"], Run(), "dart", tmp_path, tmp_path / "c")

    def test_a_resolve_that_failed_restores_the_files_and_says_why(self, tmp_path: Path) -> None:
        project = self.project(tmp_path, pubspec_yaml="name: a\n")
        runner = Run(code=1, err="version solving failed", writes={"pubspec.lock": "junk"})
        with pytest.raises(InstallRefused, match=r"pub could not resolve:\nversion solving failed"):
            PubPlanner.project(["pub", "get"], runner, "dart", project, tmp_path / "c")
        assert not (project / "pubspec.lock").exists()

    def test_a_resolve_that_wrote_no_lock_is_said_so(self, tmp_path: Path) -> None:
        project = self.project(tmp_path, pubspec_yaml="name: a\n")
        with pytest.raises(InstallRefused, match=r"pub wrote no pubspec.lock"):
            PubPlanner.project(["pub", "get"], Run(), "dart", project, tmp_path / "c")

    def test_the_saved_files_travel_with_the_plan(self, tmp_path: Path) -> None:
        project = self.project(tmp_path, pubspec_yaml="name: a\n")
        runner = Run(writes={"pubspec.lock": self.LOCK})
        plan = PubPlanner.project(["pub", "get"], runner, "dart", project, tmp_path / "c")
        assert plan.manifests == {"saved:pubspec.yaml": b"name: a\n"}
        assert [f.name for f in plan.files] == ["http"]

    @pytest.mark.parametrize(
        ("change", "said"),
        [
            ("source: hosted", "comes from a git source: not checked"),
            ('url: "https://pub.dev"', "not pub.dev"),
            (f'sha256: "{SHA}"', "has no sha256 in pubspec.lock"),
            ('version: "1.2.0"', "has no version pub.dev serves"),
        ],
    )
    def test_an_entry_that_cannot_be_checked_is_refused(self, change: str, said: str) -> None:
        if said.startswith("comes from a git"):
            text = self.LOCK.replace(change, "source: git")
        elif said == "not pub.dev":
            text = self.LOCK.replace(change, 'url: "https://other.example"')
        else:
            text = self.LOCK.replace(change, change.split(":")[0] + ': "a b"')
        with pytest.raises(InstallRefused, match=said):
            PubPlanner.files(text)

    def test_sdk_and_path_packages_and_lines_with_no_colon_are_skipped(self) -> None:
        text = (
            "packages:\n  flutter:\n    source: sdk\n  mine:\n    source: path\n    no colon here\n"
        )
        assert PubPlanner.files(text) == []


class TestComposerPlans:
    LOCK: ClassVar[dict[str, Any]] = {
        "packages": [
            {
                "name": "a/b",
                "version": "1.0.0",
                "dist": {"url": "https://x.example/b.zip", "shasum": "c" * 40},
            }
        ]
    }

    def test_a_project_with_no_composer_json_has_nothing_to_install(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"no composer.json here"):
            ComposerPlanner.project(["install"], Run(), "composer", tmp_path, tmp_path / "c")

    def test_a_resolve_that_failed_restores_and_says_why(self, tmp_path: Path) -> None:
        (tmp_path / "composer.json").write_text("{}", encoding="utf-8")
        runner = Run(code=2, err="conflict", writes={"composer.lock": "{}"})
        with pytest.raises(InstallRefused, match=r"Composer could not resolve:\nconflict"):
            ComposerPlanner.project(["update"], runner, "composer", tmp_path, tmp_path / "c")
        assert not (tmp_path / "composer.lock").exists()

    def test_a_lock_that_cannot_be_read_is_said_so(self, tmp_path: Path) -> None:
        (tmp_path / "composer.json").write_text("{}", encoding="utf-8")
        (tmp_path / "composer.lock").write_text("not json", encoding="utf-8")
        with pytest.raises(InstallRefused, match=r"wrote no composer.lock Cordon can read"):
            ComposerPlanner.project(["install"], Run(), "composer", tmp_path, tmp_path / "c")

    def test_an_install_with_a_lock_resolves_nothing_and_carries_the_saved_files(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "composer.json").write_text("{}", encoding="utf-8")
        (tmp_path / "composer.lock").write_text(json.dumps(self.LOCK), encoding="utf-8")
        runner = Run()
        plan = ComposerPlanner.project(["install"], runner, "composer", tmp_path, tmp_path / "c")
        assert runner.asked == [] and [f.name for f in plan.files] == ["a/b"]
        assert set(plan.manifests) == {"saved:composer.json", "saved:composer.lock"}

    def test_a_name_that_is_not_a_package_name_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"is not a Composer package name"):
            ComposerPlanner.package_file({"name": "NOPE", "version": "1"})

    def test_a_package_with_no_dist_installs_from_source_only(self) -> None:
        with pytest.raises(InstallRefused, match=r"installs from source only"):
            ComposerPlanner.package_file({"name": "a/b", "version": "1"})

    def test_a_dist_with_no_hash_and_no_github_commit_is_refused(self) -> None:
        entry = {"name": "a/b", "version": "1", "dist": {"url": "https://x.example/b.zip"}}
        with pytest.raises(InstallRefused, match=r"no hash to hold it to"):
            ComposerPlanner.package_file(entry)

    def test_a_github_archive_is_held_to_its_commit(self) -> None:
        commit = "d" * 40
        url = f"https://api.github.com/repos/o/r/zipball/{commit}"
        entry = {"name": "a/b", "version": "1", "dist": {"url": url, "reference": commit}}
        found = ComposerPlanner.package_file(entry)
        assert (found.algorithm, found.url) == (
            "commit",
            f"https://codeload.github.com/o/r/legacy.zip/{commit}",
        )


class TestHexPlans:
    HEX = '  "plug": {:hex, :plug, "1.15.0", "inner", [:mix], [], "hexpm", "' + SHA + '"},\n'

    def test_updating_the_lock_is_refused_in_words(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"resolves new versions"):
            HexPlanner.plan(["deps.update"], tmp_path)

    def test_no_lock_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(InstallRefused, match=r"no mix.lock here"):
            HexPlanner.plan(["deps.get"], tmp_path)

    def test_a_lock_is_read_by_its_outer_checksums(self, tmp_path: Path) -> None:
        (tmp_path / "mix.lock").write_text("%{\n" + self.HEX + "}\n", encoding="utf-8")
        assert [f.name for f in HexPlanner.plan(["deps.get"], tmp_path).files] == ["plug"]

    @pytest.mark.parametrize(
        ("line", "said"),
        [
            ('  "g": {:git, "https://x.example/g.git", "abc", []},', "comes from git"),
            ('  "p": {:path, "../p"},', "comes from a path"),
            ('  "x": {:hex, :x},', "a mix.lock entry Cordon cannot read"),
            ('  "x": {:hex, :X!, "1", "i", [:mix], [], "hexpm", "' + SHA + '"},', "cannot read"),
            ('  "x": {:hex, :x, "1", "i", [:mix], [], "other", "' + SHA + '"},', "not hex.pm"),
            ('  "x": {:hex, :x, "1", "i", [:mix], [], "hexpm", "bad"},', "no outer checksum"),
        ],
    )
    def test_an_entry_that_cannot_be_checked_is_refused(self, line: str, said: str) -> None:
        with pytest.raises(InstallRefused, match=said):
            HexPlanner.files(line + "\n")

    def test_lines_that_are_not_entries_and_other_kinds_are_skipped(self) -> None:
        assert HexPlanner.files('%{\n  "k": "string",\n  "z": {:other, 1},\n}\n') == []

    def test_the_cache_follows_hex_home(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setenv("HEX_HOME", str(tmp_path))
        assert HexPlanner.cache() == tmp_path / "packages" / "hexpm"

    def test_a_dependency_by_path_or_git_is_judged_by_where_it_comes_from(self) -> None:
        assert HexPlanner._local("(../mine)") is True
        assert HexPlanner._local("(Hex package)") is False
        assert HexPlanner._local("(https://x.example/g.git)") is False


class TestMoreOfThePlanners:
    def test_files_conda_already_knows_are_not_listed_twice(self, tmp_path: Path) -> None:
        scanned, cache = tmp_path / "scanned", tmp_path / "cache"
        scanned.mkdir()
        cache.mkdir()
        entry = {
            "name": "p",
            "version": "1",
            "build": "0",
            "url": "https://conda.anaconda.org/c/p-1-0.conda",
            "sha256": SHA,
        }
        file = CondaPlanner.package_file(entry)
        (scanned / file.filename).write_bytes(b"package")
        (cache / "urls.txt").write_text(file.url + "\n", encoding="utf-8")
        CondaPlanner.place([file], scanned, cache)
        assert (cache / "urls.txt").read_text(encoding="utf-8") == file.url + "\n"
        assert (cache / "p-1-0.conda").read_bytes() == b"package"

    def test_a_lock_naming_a_package_it_cannot_check_is_refused_as_it_is(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "composer.json").write_text("{}", encoding="utf-8")
        lock = {"packages": [{"name": "NOPE", "version": "1"}]}
        (tmp_path / "composer.lock").write_text(json.dumps(lock), encoding="utf-8")
        with pytest.raises(InstallRefused, match=r"is not a Composer package name"):
            ComposerPlanner.project(["install"], Run(), "composer", tmp_path, tmp_path / "c")

    def test_a_resolve_that_failed_with_no_lock_written_leaves_none(self, tmp_path: Path) -> None:
        (tmp_path / "composer.json").write_text("{}", encoding="utf-8")
        with pytest.raises(InstallRefused, match=r"could not resolve"):
            ComposerPlanner.project(["update"], Run(code=1), "composer", tmp_path, tmp_path / "c")
        assert not (tmp_path / "composer.lock").exists()

    def test_an_update_that_resolved_is_read_from_the_lock_it_wrote(self, tmp_path: Path) -> None:
        (tmp_path / "composer.json").write_text("{}", encoding="utf-8")
        runner = Run(writes={"composer.lock": json.dumps(TestComposerPlans.LOCK)})
        plan = ComposerPlanner.project(["update"], runner, "composer", tmp_path, tmp_path / "c")
        assert [f.name for f in plan.files] == ["a/b"]
        assert runner.asked[0][1:2] == ["update"]
