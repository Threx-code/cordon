"""Fix writers on files that do not hold what the fix moves: a manifest or lock that is not the format it is named for is
passed over, a lock without the package moves nothing, and a payload field of the wrong shape is refused before a file is read."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, ClassVar

import pytest

from cordon_scanner.cloud.fix_writers.julia import JuliaCompat
from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from kits.cloudfixkit import H1, H1_MOD
from kits.cloudfixkit import FixWriterKit as Kit
from support import ROOT

SHA = "a" * 64


class TestComposer:
    PAYLOAD: ClassVar[dict[str, Any]] = {
        "reference": "c" * 40,
        "dist_url": f"https://api.github.com/repos/a/b/zipball/{'c' * 40}",
    }
    LOCK: ClassVar[dict[str, Any]] = {
        "packages": [{"name": "a/b", "version": "1.0.0", "dist": {"url": "x"}}]
    }

    def options(self) -> dict[str, Any]:
        return Kit.options("composer", "a/b", "1.0.0", "1.0.1", self.PAYLOAD)

    def test_a_manifest_that_is_not_json_is_passed_over(self, tmp_path: Path) -> None:
        Kit.put(tmp_path, {"composer.json": "{ not json", "composer.lock": json.dumps(self.LOCK)})
        changed = DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options()))
        assert changed == ["composer.lock"]
        assert json.loads(Kit.get(tmp_path, "composer.lock"))["packages"][0]["version"] == "1.0.1"


class TestGo:
    MOD = "module example.test/app\n\ngo 1.21\n\nrequire github.com/pkg/errors v0.9.0\n"

    def test_a_sum_without_the_old_lines_is_left_as_it_is(self, tmp_path: Path) -> None:
        total = "github.com/other/mod v1.0.0 h1:x=\n"
        Kit.put(tmp_path, {"go.mod": self.MOD, "go.sum": total})
        options = Kit.options(
            "gomod", "github.com/pkg/errors", "v0.9.0", "v0.9.1", {"h1": H1, "go_mod_h1": H1_MOD}
        )
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(options)) == ["go.mod"]
        assert Kit.get(tmp_path, "go.sum") == total


class TestGradle:
    CATALOG = (
        '[versions]\nlib = "2.0"\n\n[libraries]\n'
        'thing = { module = "org.example:thing", version.ref = "lib" }\n'
    )

    def test_a_catalog_whose_version_entry_holds_another_version_moves_nothing(
        self, tmp_path: Path
    ) -> None:
        Kit.put(tmp_path, {"gradle/libs.versions.toml": self.CATALOG})
        options = {
            **Kit.options("gradle", "org.example:thing", "1.0", "1.1", {}),
            "branch": "cordon/fix-thing-1.1",
        }
        with pytest.raises(FixRefused, match=r"nothing here declares"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(options))
        assert Kit.get(tmp_path, "gradle/libs.versions.toml") == self.CATALOG


class TestNuget:
    HASH = "A" * 86 + "=="

    def test_a_lock_framework_that_is_not_a_table_is_passed_over(self, tmp_path: Path) -> None:
        lock = {"version": 1, "dependencies": {"net8.0": "unreadable"}}
        Kit.put(tmp_path, {"packages.lock.json": json.dumps(lock)})
        options = Kit.options("nuget", "Pkg", "1.0.0", "1.0.1", {"content_hash": self.HASH})
        with pytest.raises(FixRefused, match=r"no packages.lock.json"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(options))


class TestOpam:
    def test_a_dependency_list_that_is_not_text_is_refused(self) -> None:
        payload = {
            "src": "https://example.test/result-1.6.tbz",
            "checksums": ["sha256=" + SHA],
            "dependencies_from": [1, 2],
            "dependencies_to": ["ocaml"],
        }
        with pytest.raises(FixRefused, match=r"malformed"):
            FixSpec.from_options(Kit.options("opam", "result", "1.5", "1.6", payload))


class TestPub:
    def test_a_lock_without_the_package_moves_nothing(self, tmp_path: Path) -> None:
        lock = (
            "packages:\n  other:\n    dependency: transitive\n    description:\n"
            '      name: other\n      sha256: "' + SHA + '"\n      url: "https://pub.dev"\n'
            '    source: hosted\n    version: "1.0.0"\n'
        )
        Kit.put(tmp_path, {"pubspec.lock": lock})
        payload = {"sha256": "b" * 64}
        options = Kit.options("pub", "http", "1.0.0", "1.0.1", payload)
        with pytest.raises(FixRefused, match=r"no pubspec.lock"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(options))


class TestVcpkg:
    PAYLOAD: ClassVar[dict[str, Any]] = {"scheme": "version", "version": "1.1.0", "port_version": 0}

    def test_a_manifest_that_is_not_json_is_passed_over(self, tmp_path: Path) -> None:
        Kit.put(tmp_path, {"vcpkg.json": "{ not json"})
        options = Kit.options("vcpkg", "zlib", "1.0.0", "1.1.0", self.PAYLOAD)
        with pytest.raises(FixRefused, match=r"no vcpkg.json"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(options))
        assert Kit.get(tmp_path, "vcpkg.json") == "{ not json"


class TestConan:
    PAYLOAD: ClassVar[dict[str, Any]] = {"revision": "d" * 32, "timestamp": "1700000000.123456"}
    RECIPE = "[requires]\nzlib/1.2.13\n"

    @pytest.mark.parametrize("lock", ["{ not json", "[1, 2]"])
    def test_a_lock_that_is_not_a_table_is_passed_over(self, tmp_path: Path, lock: str) -> None:
        Kit.put(tmp_path, {"conan.lock": lock, "conanfile.txt": self.RECIPE})
        options = Kit.options("conan", "zlib", "1.2.13", "1.3.1", self.PAYLOAD)
        changed = DependencyFixer.apply(tmp_path, FixSpec.from_options(options))
        assert changed == ["conanfile.txt"]
        assert Kit.get(tmp_path, "conan.lock") == lock


class TestJulia:
    MANIFEST = (
        'julia_version = "1.10.0"\nmanifest_format = "2.0"\n\n[[deps.JSON]]\ndeps = ["Dates"]\n'
        f'git-tree-sha1 = "{"c" * 40}"\nuuid = "682c06a0-de6a-54ab-a142-c8b1cf79cde6"\nversion = "0.21.0"\n'
    )

    def options(self, **payload: Any) -> dict[str, Any]:
        return Kit.options(
            "julia",
            "JSON",
            "0.21.0",
            "0.21.1",
            {
                "git_tree_sha1": "d" * 40,
                "dependencies_from": ["Dates"],
                "dependencies_to": ["Dates"],
                **payload,
            },
        )

    @pytest.mark.parametrize("version", ["1.2", "1", "latest"])
    def test_a_version_that_is_not_three_numbers_is_admitted_by_nothing(self, version: str) -> None:
        assert JuliaCompat.admits("1", version) is False

    def test_a_dependency_list_that_is_not_text_is_refused(self) -> None:
        with pytest.raises(FixRefused, match=r"malformed"):
            FixSpec.from_options(self.options(dependencies_from="Dates"))

    def test_a_fix_that_names_no_dependencies_for_the_new_version_is_refused(self) -> None:
        with pytest.raises(FixRefused, match=r"names no dependencies"):
            FixSpec.from_options(self.options(dependencies_to=None))

    def test_a_manifest_with_no_project_beside_it_moves_alone(self, tmp_path: Path) -> None:
        Kit.put(tmp_path, {"Manifest.toml": self.MANIFEST})
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options())) == [
            "Manifest.toml"
        ]
        assert 'version = "0.21.1"' in Kit.get(tmp_path, "Manifest.toml")

    def test_a_project_with_no_compat_section_is_left_as_it_is(self, tmp_path: Path) -> None:
        project = 'name = "App"\n\n[deps]\nJSON = "682c06a0-de6a-54ab-a142-c8b1cf79cde6"\n'
        Kit.put(tmp_path, {"Manifest.toml": self.MANIFEST, "Project.toml": project})
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options())) == [
            "Manifest.toml"
        ]
        assert Kit.get(tmp_path, "Project.toml") == project


class TestOneFilePinsAndTheOthersDoNot:
    """A fix that moves in one file and finds nothing to move in the others it also reads."""

    def test_conda_moves_an_environment_and_passes_an_explicit_lock_without_the_package(
        self, tmp_path: Path
    ) -> None:
        explicit = (
            "@EXPLICIT\nhttps://conda.anaconda.org/conda-forge/noarch/other-1.0-0.conda#"
            + "f" * 32
            + "\n"
        )
        Kit.put(
            tmp_path,
            {"environment.yml": "dependencies:\n  - tzdata=2026c\n", "explicit-lock.txt": explicit},
        )
        shared = json.loads(
            (ROOT / "tests/unit/cloud/fixes/payloads/conda.json").read_text(encoding="utf-8")
        )
        options = Kit.options("conda", "tzdata", "2026c", "2026e", shared["payload"])
        changed = DependencyFixer.apply(tmp_path, FixSpec.from_options(options))
        assert changed == ["environment.yml"]
        assert Kit.get(tmp_path, "explicit-lock.txt") == explicit

    def test_conda_takes_the_only_file_for_a_platform_whose_old_build_has_no_family_match(
        self, tmp_path: Path
    ) -> None:
        shared = json.loads(
            (ROOT / "tests/unit/cloud/fixes/payloads/conda.json").read_text(encoding="utf-8")
        )
        old = "https://conda.anaconda.org/conda-forge/noarch/tzdata-2026c-0.conda"
        lock = (
            "version: 1\npackage:\n- name: tzdata\n  version: 2026c\n  manager: conda\n  platform: noarch\n"
            f"  dependencies: {{}}\n  url: {old}\n  hash:\n    md5: {'0' * 32}\n    sha256: {'1' * 64}\n"
        )
        Kit.put(tmp_path, {"conda-lock.yml": lock})
        options = Kit.options("conda", "tzdata", "2026c", "2026e", shared["payload"])
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(options)) == ["conda-lock.yml"]
        assert "tzdata-2026e" in Kit.get(tmp_path, "conda-lock.yml")

    def test_gradle_moves_a_script_and_passes_a_lockfile_without_the_dependency(
        self, tmp_path: Path
    ) -> None:
        lockfile = "other:thing:1.0=compileClasspath\nempty=\n"
        Kit.put(
            tmp_path,
            {
                "build.gradle": 'dependencies {\n  implementation "org.example:thing:1.0"\n}\n',
                "gradle.lockfile": lockfile,
            },
        )
        options = {
            **Kit.options("gradle", "org.example:thing", "1.0", "1.1", {}),
            "branch": "cordon/fix-thing-1.1",
        }
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(options)) == ["build.gradle"]
        assert Kit.get(tmp_path, "gradle.lockfile") == lockfile

    def test_opam_moves_a_pin_that_has_no_duniverse_entry(self, tmp_path: Path) -> None:
        old = "https://github.com/janestreet/result/releases/download/1.5/result-1.5.tbz"
        text = f'depends: [\n  "result" {{= "1.5"}}\n]\npin-depends: [\n  [\n    "result.1.5"\n    "{old}"\n  ]\n]\n'
        Kit.put(tmp_path, {"app.opam.locked": text})
        payload = {
            "src": old.replace("1.5", "1.6"),
            "checksums": ["sha256=" + SHA],
            "dependencies_from": None,
            "dependencies_to": ["ocaml"],
        }
        options = Kit.options("opam", "result", "1.5", "1.6", payload)
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(options)) == ["app.opam.locked"]
        moved = Kit.get(tmp_path, "app.opam.locked")
        assert '"result.1.6"' in moved and "result-1.6.tbz" in moved

    def test_pub_moves_a_lock_and_passes_a_manifest_that_does_not_pin_the_package(
        self, tmp_path: Path
    ) -> None:
        lock = (
            "packages:\n  http:\n    dependency: direct main\n    description:\n      name: http\n"
            f'      sha256: "{SHA}"\n      url: "https://pub.dev"\n    source: hosted\n    version: "1.0.0"\n'
        )
        manifest = "name: app\ndependencies:\n  http: ^1.0.0\n"
        Kit.put(tmp_path, {"pubspec.lock": lock, "pubspec.yaml": manifest})
        options = Kit.options("pub", "http", "1.0.0", "1.0.1", {"sha256": "b" * 64})
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(options)) == ["pubspec.lock"]
        assert Kit.get(tmp_path, "pubspec.yaml") == manifest
