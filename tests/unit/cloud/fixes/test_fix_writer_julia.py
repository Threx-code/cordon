"""Julia's fix writer on a real project: SciML/LinearSolve.jl's Project.toml and Manifest.toml (one commit, 248 locked
packages). A registered package's version and tree hash move; a package whose dependencies change, one outside the project's
[compat] range, an exact [compat] pin and an unregistered entry are refused. The new tree hashes are test values: the platform
proves the tree hash and the dependency list against this manifest."""

from __future__ import annotations

import shutil
import tomllib
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fix_writers.julia import JuliaCompat
from cordon_scanner.cloud.fix_writers.julia_hash import CompatSpec, ProjectHash
from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

CAPTURED = ROOT / "tests" / "unit" / "cloud" / "fixes" / "fix_captures"
TREE = "c" * 40
JSON_DEPS = ["Dates", "Mmap", "Parsers", "Unicode"]
BENCH_DEPS = [
    "Compat",
    "JSON",
    "Logging",
    "PrecompileTools",
    "Printf",
    "Profile",
    "Statistics",
    "UUIDs",
]


class Kit:
    @staticmethod
    def options(name: str, old: str, new: str, deps: list[str], **over: Any) -> dict[str, Any]:
        return {
            "ecosystem": "julia",
            "name": name,
            "from_version": old,
            "to_version": new,
            "branch": f"cordon/fix-{name}-{new}",
            "commit_message": f"Bump {name} from {old} to {new}",
            "payload": {
                "git_tree_sha1": TREE,
                "dependencies_from": deps,
                "dependencies_to": deps,
                **over,
            },
        }

    @staticmethod
    def entry(folder: Path, name: str) -> dict[str, Any]:
        return tomllib.loads((folder / "Manifest.toml").read_text(encoding="utf-8"))["deps"][name][
            0
        ]


class Fixtures:
    @pytest.fixture
    def project(self, tmp_path: Path) -> Path:
        shutil.copy(CAPTURED / "Manifest.toml", tmp_path / "Manifest.toml")
        shutil.copy(CAPTURED / "Project.toml", tmp_path / "Project.toml")
        return tmp_path


class TestTheRealProject(Fixtures):
    def test_a_transitive_package_moves_its_version_and_tree_hash_and_nothing_else_changes(
        self, project: Path
    ) -> None:
        assert DependencyFixer.apply(
            project, FixSpec.from_options(Kit.options("JSON", "0.21.4", "0.21.5", JSON_DEPS))
        ) == ["Manifest.toml"]
        moved = Kit.entry(project, "JSON")
        assert (moved["version"], moved["git-tree-sha1"]) == ("0.21.5", TREE)
        before = (CAPTURED / "Manifest.toml").read_text(encoding="utf-8").splitlines()
        after = (project / "Manifest.toml").read_text(encoding="utf-8").splitlines()
        assert (
            len(before) == len(after)
            and sum(a != b for a, b in zip(before, after, strict=True)) == 2
        )
        assert (project / "Project.toml").read_text(encoding="utf-8") == (
            CAPTURED / "Project.toml"
        ).read_text(encoding="utf-8")

    def test_a_direct_package_moves_when_the_projects_compat_admits_the_new_version(
        self, project: Path
    ) -> None:
        DependencyFixer.apply(
            project,
            FixSpec.from_options(Kit.options("BenchmarkTools", "1.8.0", "1.9.0", BENCH_DEPS)),
        )
        assert Kit.entry(project, "BenchmarkTools")["version"] == "1.9.0"

    def test_a_new_version_outside_the_projects_compat_is_refused_and_nothing_is_written(
        self, project: Path
    ) -> None:
        with pytest.raises(FixRefused, match=r"outside Project.toml's \[compat\] \(1\)"):
            DependencyFixer.apply(
                project,
                FixSpec.from_options(Kit.options("BenchmarkTools", "1.8.0", "2.0.0", BENCH_DEPS)),
            )
        assert (project / "Manifest.toml").read_text(encoding="utf-8") == (
            CAPTURED / "Manifest.toml"
        ).read_text(encoding="utf-8")

    def test_an_exact_compat_pin_moves_and_the_manifests_project_hash_is_recomputed_as_pkg_computes_it(
        self, project: Path
    ) -> None:
        text = (
            (project / "Project.toml")
            .read_text(encoding="utf-8")
            .replace('BenchmarkTools = "1"', 'BenchmarkTools = "=1.8.0"')
        )
        (project / "Project.toml").write_text(text, encoding="utf-8")
        spec = FixSpec.from_options(Kit.options("BenchmarkTools", "1.8.0", "1.8.1", BENCH_DEPS))
        assert DependencyFixer.apply(project, spec) == ["Manifest.toml", "Project.toml"]
        moved = (project / "Project.toml").read_text(encoding="utf-8")
        assert 'BenchmarkTools = "=1.8.1"' in moved and moved.replace("=1.8.1", "=1.8.0") == text
        wanted = ProjectHash.of(tomllib.loads(moved))
        assert f'project_hash = "{wanted}"' in (project / "Manifest.toml").read_text(
            encoding="utf-8"
        )
        assert wanted != "ae03568a85b60791264ccc649bf5572ed1b16f5f"

    def test_a_version_whose_dependencies_differ_from_the_locked_ones_is_refused(
        self, project: Path
    ) -> None:
        with pytest.raises(FixRefused, match="depends on other packages"):
            DependencyFixer.apply(
                project,
                FixSpec.from_options(
                    Kit.options(
                        "JSON", "0.21.4", "0.21.5", [*JSON_DEPS, "New"], dependencies_from=None
                    )
                ),
            )

    def test_a_platform_report_of_changed_dependencies_is_refused_before_anything_is_cloned(
        self,
    ) -> None:
        with pytest.raises(FixRefused, match=r"Pkg\.update"):
            FixSpec.from_options(
                Kit.options(
                    "JSON", "0.21.4", "0.21.5", JSON_DEPS, dependencies_to=[*JSON_DEPS, "New"]
                )
            )

    def test_a_package_not_locked_at_that_version_is_refused(self, project: Path) -> None:
        with pytest.raises(FixRefused, match=r"holds JSON 0\.0\.1"):
            DependencyFixer.apply(
                project, FixSpec.from_options(Kit.options("JSON", "0.0.1", "0.0.2", JSON_DEPS))
            )

    def test_an_entry_with_no_tree_hash_is_not_a_registered_package(self, project: Path) -> None:
        text = (
            (project / "Manifest.toml")
            .read_text(encoding="utf-8")
            .replace('git-tree-sha1 = "31e996f0a15c7b280ba9f76636b3ff9e2ae58c9a"\n', "", 1)
        )
        (project / "Manifest.toml").write_text(text, encoding="utf-8")
        with pytest.raises(FixRefused, match="not a registered package"):
            DependencyFixer.apply(
                project, FixSpec.from_options(Kit.options("JSON", "0.21.4", "0.21.5", JSON_DEPS))
            )

    @pytest.mark.parametrize("tree", ["", "abc", "C" * 40, None])
    def test_a_tree_hash_that_is_not_a_sha1_is_refused(self, tree: Any) -> None:
        with pytest.raises(FixRefused, match="SHA-1"):
            FixSpec.from_options(
                Kit.options("JSON", "0.21.4", "0.21.5", JSON_DEPS, git_tree_sha1=tree)
            )


class TestCompat(Fixtures):
    @pytest.mark.parametrize(
        ("compat", "version", "admitted"),
        [
            ("1", "1.9.0", True),
            ("1", "2.0.0", False),
            ("0.21", "0.21.9", True),
            ("0.21", "0.22.0", False),
            ("0.0.3", "0.0.3", True),
            ("0.0.3", "0.0.4", False),
            ("~1.2", "1.2.9", True),
            ("~1.2", "1.3.0", False),
            ("=1.2.3", "1.2.3", True),
            ("=1.2.3", "1.2.4", False),
            ("0.5.4, 1", "1.3.0", True),
            ("0.5.4, 1", "0.6.0", False),
            ("1.2 - 1.4", "1.4.9", True),
            ("1.2 - 1.4", "1.5.0", False),
            ("junk", "1.0.0", False),
        ],
    )
    def test_each_form_reads_as_pkg_reads_it(
        self, compat: str, version: str, admitted: bool
    ) -> None:
        assert JuliaCompat.admits(compat, version) is admitted


class TestProjectHash(Fixtures):
    def test_pkgs_own_hash_of_the_real_project_is_the_real_manifests_project_hash(self) -> None:
        project = tomllib.loads((CAPTURED / "Project.toml").read_text(encoding="utf-8"))
        manifest = tomllib.loads((CAPTURED / "Manifest.toml").read_text(encoding="utf-8"))
        assert (
            ProjectHash.of(project)
            == manifest["project_hash"]
            == "ae03568a85b60791264ccc649bf5572ed1b16f5f"
        )

    def test_a_compat_entry_changes_the_hash_and_removing_it_changes_it_again(self) -> None:
        project = tomllib.loads((CAPTURED / "Project.toml").read_text(encoding="utf-8"))
        base = ProjectHash.of(project)
        project["compat"]["BenchmarkTools"] = "1.8"
        changed = ProjectHash.of(project)
        del project["compat"]["BenchmarkTools"]
        assert len({base, changed, ProjectHash.of(project)}) == 3

    @pytest.mark.parametrize(
        ("compat", "printed"),
        [
            ("1", "1"),
            ("0.2", "0.2"),
            ("5.3", "5.3.0 - 5"),
            ("0.5.4, 1", "[0.5.4 - 0.5, 1]"),
            ("0.1, 1", "[0.1, 1]"),
            ("~1.2.3", "1.2.3 - 1.2"),
            ("=1.2.3", "1.2.3"),
            ("1.2 - 1.4", "1.2 - 1.4"),
            ("1, 1.5", "1"),
            (None, "*"),
        ],
    )
    def test_each_compat_string_prints_as_pkg_prints_its_parsed_spec(
        self, compat: str | None, printed: str
    ) -> None:
        assert CompatSpec.text(compat) == printed

    def test_a_specifier_pkg_would_refuse_is_refused(self) -> None:
        with pytest.raises(ValueError, match="invalid version specifier"):
            CompatSpec.text("junk")


class TestWhatJuliaCallsTheFiles:
    """Julia reads `Manifest-v1.12.toml` before `Manifest.toml` on 1.12, and `JuliaManifest.toml` and `JuliaProject.toml` as the
    same files: a project that names them so is a Julia project all the same."""

    @pytest.mark.parametrize(
        ("manifest", "project_name"),
        [
            ("Manifest-v1.12.toml", "Project.toml"),
            ("JuliaManifest.toml", "JuliaProject.toml"),
            ("JuliaManifest-v1.11.toml", "JuliaProject.toml"),
        ],
    )
    def test_the_package_moves_in_each(
        self, tmp_path: Path, manifest: str, project_name: str
    ) -> None:
        shutil.copy(CAPTURED / "Manifest.toml", tmp_path / manifest)
        shutil.copy(CAPTURED / "Project.toml", tmp_path / project_name)
        changed = DependencyFixer.apply(
            tmp_path, FixSpec.from_options(Kit.options("JSON", "0.21.4", "0.21.5", JSON_DEPS))
        )
        assert changed == [manifest]
        text = (tmp_path / manifest).read_text(encoding="utf-8")
        assert 'version = "0.21.5"' in text and f'git-tree-sha1 = "{TREE}"' in text

    def test_a_file_that_only_looks_like_a_manifest_is_not_one(self, tmp_path: Path) -> None:
        shutil.copy(CAPTURED / "Manifest.toml", tmp_path / "Manifest.toml.bak")
        shutil.copy(CAPTURED / "Manifest.toml", tmp_path / "MyManifest.toml")
        with pytest.raises(FixRefused, match="no Julia manifest"):
            DependencyFixer.apply(
                tmp_path, FixSpec.from_options(Kit.options("JSON", "0.21.4", "0.21.5", JSON_DEPS))
            )
