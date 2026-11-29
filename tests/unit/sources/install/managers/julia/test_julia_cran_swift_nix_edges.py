"""The Julia, R, Swift and Nix planners at their edges: project directories named in an option, manifests and locks that are not
parseable or name nothing, entries that cannot be read, and the sources whose bytes nothing pins."""

from __future__ import annotations

import json
import types
from pathlib import Path

import pytest

from cordon_scanner.sources.install.managers.cran import CranPlanner
from cordon_scanner.sources.install.managers.julia import JuliaPlanner
from cordon_scanner.sources.install.managers.nix import NixPlanner
from cordon_scanner.sources.install.managers.swift import SwiftPlanner
from cordon_scanner.sources.install.plan import InstallRefused

TREE = "ab" * 20
UUID = "12345678-1234-1234-1234-123456789abc"


class TestJulia:
    def test_a_named_project_directory_is_read_and_a_named_environment_is_not(
        self, tmp_path: Path
    ) -> None:
        assert JuliaPlanner.project(["--project=sub"], tmp_path) == (tmp_path / "sub").resolve()
        assert JuliaPlanner.project(["--project=@v1.10"], tmp_path) == tmp_path
        assert JuliaPlanner.project(["--project="], tmp_path) == tmp_path

    def test_a_manifest_that_is_not_toml_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"Manifest.toml is not TOML Cordon can read"):
            JuliaPlanner.entries("= bad")

    def test_a_manifest_table_that_is_not_a_package_list_is_passed_over(self) -> None:
        text = f'julia_version = "1.10"\n[[deps.A]]\nuuid = "{UUID}"\n'
        assert [name for name, _ in JuliaPlanner.entries(text)] == ["A"]

    def test_a_project_file_that_is_missing_declares_nothing(self, tmp_path: Path) -> None:
        assert JuliaPlanner.declared(tmp_path / "Project.toml") == set()

    def test_a_project_file_that_is_not_toml_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "Project.toml").write_text("= bad", encoding="utf-8")
        with pytest.raises(InstallRefused, match=r"Project.toml is not TOML Cordon can read"):
            JuliaPlanner.declared(tmp_path / "Project.toml")

    def test_an_entry_with_a_tree_hash_and_no_usable_identity_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"a Manifest.toml entry Cordon cannot read"):
            JuliaPlanner.files([("A", {"git-tree-sha1": TREE})])


class TestCran:
    LOCATED = types.SimpleNamespace(digests=[("md5", "aa" * 16)], url="https://cran.example/a.tgz")

    def test_a_lock_that_pins_cran_packages_is_planned(self, tmp_path: Path) -> None:
        lock = {
            "Packages": {
                "a": {
                    "Package": "a",
                    "Version": "1.0",
                    "Source": "Repository",
                    "Repository": "CRAN",
                }
            }
        }
        (tmp_path / "renv.lock").write_text(json.dumps(lock), encoding="utf-8")
        plan = CranPlanner.plan(["renv::restore()"], tmp_path, lambda n, v: self.LOCATED)  # type: ignore[arg-type,return-value]
        assert [f.name for f in plan.files] == ["a"]

    def test_a_lock_that_is_not_json_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"renv.lock is not JSON Cordon can read"):
            CranPlanner.files("{nope", lambda n, v: self.LOCATED)  # type: ignore[arg-type,return-value]

    def test_a_lock_that_pins_no_packages_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"renv.lock pins no packages Cordon can read"):
            CranPlanner.files("{}", lambda n, v: self.LOCATED)  # type: ignore[arg-type,return-value]

    def test_an_entry_with_no_name_is_refused(self) -> None:
        with pytest.raises(
            InstallRefused, match=r"a package: an renv.lock entry Cordon cannot read"
        ):
            CranPlanner.entry({"Version": "1.0"}, lambda n, v: self.LOCATED)  # type: ignore[arg-type,return-value]

    def test_a_cran_package_with_no_md5_has_nothing_to_verify_it(self) -> None:
        located = types.SimpleNamespace(digests=[("sha256", "aa" * 32)], url="u")
        with pytest.raises(InstallRefused, match=r"CRAN states no MD5 for it"):
            CranPlanner.cran("a", "1.0", lambda n, v: located)  # type: ignore[arg-type,return-value]

    def test_a_github_entry_with_no_commit_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"a GitHub entry in renv.lock Cordon cannot read"):
            CranPlanner.github("a", "1.0", {"RemoteUsername": "u", "RemoteRepo": "r"})


class TestSwift:
    def test_options_alone_leave_the_command_as_typed(self) -> None:
        assert SwiftPlanner.arguments(["--verbose"]) == ["--verbose"]

    def test_a_project_with_a_resolved_file_is_planned_from_it(self, tmp_path: Path) -> None:
        (tmp_path / "Package.resolved").write_text(json.dumps({"pins": []}), encoding="utf-8")
        assert SwiftPlanner.plan(["build"], tmp_path).files == []

    def test_a_resolved_file_that_is_not_json_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"Package.resolved is not JSON Cordon can read"):
            SwiftPlanner.files("{nope")

    def test_the_first_format_keeps_its_pins_under_object(self) -> None:
        assert SwiftPlanner.files(json.dumps({"object": {"pins": []}})) == []

    def test_a_file_with_no_pins_names_no_dependencies(self) -> None:
        with pytest.raises(InstallRefused, match=r"names no dependencies Cordon can read"):
            SwiftPlanner.files("{}")


class TestNix:
    def test_a_word_after_the_double_dash_is_no_command(self) -> None:
        assert NixPlanner.verb(["--", "build"]) is None

    def test_a_lock_that_is_not_json_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"flake.lock is not JSON Cordon can read"):
            NixPlanner.files("{nope")

    def test_a_lock_with_no_inputs_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"names no inputs Cordon can read"):
            NixPlanner.files("{}")

    def test_an_entry_that_is_not_a_table_is_refused(self) -> None:
        with pytest.raises(InstallRefused, match=r"a flake.lock entry Cordon cannot read"):
            NixPlanner.input("x", "junk")


class TestJuliaFirstFormat:
    def test_a_top_level_value_that_is_no_package_list_is_passed_over(self) -> None:
        text = f'julia_version = "1.10"\n[[A]]\nuuid = "{UUID}"\n'
        assert [name for name, _ in JuliaPlanner.entries(text)] == ["A"]
