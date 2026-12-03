"""Bazel's fix writer on a real project: bazelbuild/bazel's MODULE.bazel and MODULE.bazel.lock (one commit). A module's
`bazel_dep` moves, the lock gains the new version's MODULE.bazel hash and swaps its source.json hash (the old MODULE.bazel
entry stays), a module with an extension the lock digests is refused, and so is a move that changes the module's own
dependencies. The new version's hashes are test values; the platform proves the algorithm against this lock."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

CAPTURED = ROOT / "tests" / "unit" / "cloud" / "fixes" / "fix_captures"
MODULE_SUM, SOURCE_SUM = "a" * 64, "b" * 64
BCR = "https://bcr.bazel.build/modules"


class Kit:
    @staticmethod
    def options(
        name: str = "bazel_skylib", old: str = "1.9.0", new: str = "1.9.1", **payload: Any
    ) -> dict[str, Any]:
        return {
            "ecosystem": "bazel",
            "name": name,
            "from_version": old,
            "to_version": new,
            "branch": f"cordon/fix-{name}-{new}",
            "commit_message": f"Bump {name} from {old} to {new}",
            "payload": {
                "module_sha256": MODULE_SUM,
                "source_sha256": SOURCE_SUM,
                "dependencies_from": None,
                "dependencies_to": {},
                **payload,
            },
        }


class Fixtures:
    @pytest.fixture
    def project(self, tmp_path: Path) -> Path:
        shutil.copy(CAPTURED / "MODULE.bazel.bazel", tmp_path / "MODULE.bazel")
        shutil.copy(CAPTURED / "MODULE.bazel.lock", tmp_path / "MODULE.bazel.lock")
        return tmp_path


class TestTheRealProject(Fixtures):
    def test_the_dependency_moves_and_the_lock_gets_the_new_files_in_sorted_order(
        self, project: Path
    ) -> None:
        assert DependencyFixer.apply(project, FixSpec.from_options(Kit.options())) == [
            "MODULE.bazel",
            "MODULE.bazel.lock",
        ]
        assert 'bazel_dep(name = "bazel_skylib", version = "1.9.1")' in (
            project / "MODULE.bazel"
        ).read_text(encoding="utf-8")
        hashes = json.loads((project / "MODULE.bazel.lock").read_text(encoding="utf-8"))[
            "registryFileHashes"
        ]
        assert hashes[f"{BCR}/bazel_skylib/1.9.1/MODULE.bazel"] == MODULE_SUM
        assert hashes[f"{BCR}/bazel_skylib/1.9.1/source.json"] == SOURCE_SUM
        assert (
            f"{BCR}/bazel_skylib/1.9.0/source.json" not in hashes
            and f"{BCR}/bazel_skylib/1.9.0/MODULE.bazel" in hashes
        )
        assert list(hashes) == sorted(hashes)

    def test_everything_else_in_the_lock_and_the_module_file_is_as_it_was(
        self, project: Path
    ) -> None:
        DependencyFixer.apply(project, FixSpec.from_options(Kit.options()))
        before = json.loads((CAPTURED / "MODULE.bazel.lock").read_text(encoding="utf-8"))
        after = json.loads((project / "MODULE.bazel.lock").read_text(encoding="utf-8"))
        for key in before:
            if key != "registryFileHashes":
                assert before[key] == after[key]
        added = set(after["registryFileHashes"]) - set(before["registryFileHashes"])
        removed = set(before["registryFileHashes"]) - set(after["registryFileHashes"])
        assert len(added) == 2 and len(removed) == 1
        original = (CAPTURED / "MODULE.bazel.bazel").read_text(encoding="utf-8")
        assert (project / "MODULE.bazel").read_text(encoding="utf-8").replace(
            '"1.9.1")', '"1.9.0")', 1
        ) == original

    def test_a_module_with_an_extension_the_lock_digests_is_refused_and_nothing_is_written(
        self, project: Path
    ) -> None:
        with pytest.raises(
            FixRefused,
            match=r"bazel_ci_rules brings the extension rbe_config_extension.*lockfile_mode=update",
        ):
            DependencyFixer.apply(
                project, FixSpec.from_options(Kit.options("bazel_ci_rules", "2.1.2", "2.1.3"))
            )
        assert (project / "MODULE.bazel").read_text(encoding="utf-8") == (
            CAPTURED / "MODULE.bazel.bazel"
        ).read_text(encoding="utf-8")

    def test_a_dependency_with_no_version_in_the_module_file_is_not_a_pin(
        self, project: Path
    ) -> None:
        with pytest.raises(FixRefused, match=r"depends on googleapis 1\.0\.0"):
            DependencyFixer.apply(
                project, FixSpec.from_options(Kit.options("googleapis", "1.0.0", "1.0.1"))
            )

    def test_a_module_the_file_does_not_pin_at_that_version_is_refused(self, project: Path) -> None:
        with pytest.raises(FixRefused, match=r"depends on bazel_skylib 0\.0\.1"):
            DependencyFixer.apply(project, FixSpec.from_options(Kit.options(old="0.0.1")))

    def test_a_move_whose_module_file_depends_on_other_modules_is_refused_with_the_command(
        self,
    ) -> None:
        with pytest.raises(FixRefused, match="bazel mod deps"):
            FixSpec.from_options(
                Kit.options(dependencies_from={"a": "1"}, dependencies_to={"a": "1", "b": "2"})
            )

    @pytest.mark.parametrize("key", ["module_sha256", "source_sha256"])
    @pytest.mark.parametrize("bad", ["", "abc", "A" * 64, None])
    def test_a_hash_that_is_not_a_sha256_is_refused(self, key: str, bad: Any) -> None:
        with pytest.raises(FixRefused, match="SHA-256"):
            FixSpec.from_options(Kit.options(**{key: bad}))


class TestTogetherOrNeither(Fixtures):
    def test_a_second_module_file_whose_lock_refuses_leaves_the_first_untouched(
        self, project: Path
    ) -> None:
        second = project / "tools"
        second.mkdir()
        shutil.copy(CAPTURED / "MODULE.bazel.bazel", second / "MODULE.bazel")
        shutil.copy(CAPTURED / "MODULE.bazel.lock", second / "MODULE.bazel.lock")
        lock = json.loads((second / "MODULE.bazel.lock").read_text(encoding="utf-8"))
        lock["moduleExtensions"]["@@bazel_skylib+//ext:x.bzl%ext"] = {}
        (second / "MODULE.bazel.lock").write_text(json.dumps(lock, indent=2), encoding="utf-8")
        before = (
            (project / "MODULE.bazel").read_bytes(),
            (project / "MODULE.bazel.lock").read_bytes(),
        )
        with pytest.raises(FixRefused, match="extension"):
            DependencyFixer.apply(project, FixSpec.from_options(Kit.options()))
        assert (
            (project / "MODULE.bazel").read_bytes(),
            (project / "MODULE.bazel.lock").read_bytes(),
        ) == before

    def test_a_lock_that_holds_no_record_of_the_old_version_is_a_refusal_not_a_module_moved_alone(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "MODULE.bazel").write_text(
            'bazel_dep(name = "rules_x", version = "1.0.0")\n', encoding="utf-8"
        )
        (tmp_path / "MODULE.bazel.lock").write_text(
            json.dumps({"lockFileVersion": 28, "registryFileHashes": {}}, indent=2),
            encoding="utf-8",
        )
        with pytest.raises(FixRefused, match="bazel mod deps"):
            DependencyFixer.apply(
                tmp_path, FixSpec.from_options(Kit.options("rules_x", "1.0.0", "1.0.1"))
            )
        assert 'version = "1.0.0"' in (tmp_path / "MODULE.bazel").read_text(encoding="utf-8")


class TestOverrides(Fixtures):
    @staticmethod
    def module(text: str) -> str:
        return 'bazel_dep(name = "rules_x", version = "1.0.0")\n' + text

    def apply(self, tmp_path: Path, text: str) -> str:
        (tmp_path / "MODULE.bazel").write_text(self.module(text), encoding="utf-8")
        DependencyFixer.apply(
            tmp_path, FixSpec.from_options(Kit.options("rules_x", "1.0.0", "1.0.1"))
        )
        return (tmp_path / "MODULE.bazel").read_text(encoding="utf-8")

    def test_a_single_version_override_that_names_the_old_version_moves_with_it(
        self, tmp_path: Path
    ) -> None:
        text = self.apply(
            tmp_path,
            'single_version_override(\n    module_name = "rules_x",\n    version = "1.0.0",\n)\n',
        )
        assert text.count('"1.0.1"') == 2 and '"1.0.0"' not in text

    def test_an_override_for_another_module_is_left_alone(self, tmp_path: Path) -> None:
        text = self.apply(
            tmp_path, 'single_version_override(module_name = "other", version = "1.0.0")\n'
        )
        assert 'module_name = "other", version = "1.0.0"' in text

    @pytest.mark.parametrize(
        "override",
        [
            'single_version_override(module_name = "rules_x", version = "0.9.0")\n',
            'single_version_override(module_name = "rules_x", patches = ["//p:x.patch"], patch_strip = 1)\n',
            'git_override(module_name = "rules_x", remote = "https://example.test/x.git", commit = "abc")\n',
            'archive_override(module_name = "rules_x", urls = ["https://example.test/x.tgz"])\n',
            'local_path_override(module_name = "rules_x", path = "../x")\n',
        ],
    )
    def test_an_override_that_decides_what_the_module_is_refuses_the_move(
        self, tmp_path: Path, override: str
    ) -> None:
        (tmp_path / "MODULE.bazel").write_text(self.module(override), encoding="utf-8")
        before = (tmp_path / "MODULE.bazel").read_text(encoding="utf-8")
        with pytest.raises(FixRefused, match="override"):
            DependencyFixer.apply(
                tmp_path, FixSpec.from_options(Kit.options("rules_x", "1.0.0", "1.0.1"))
            )
        assert (tmp_path / "MODULE.bazel").read_text(encoding="utf-8") == before

    def test_the_real_project_patches_abseil_cpp_so_that_module_is_refused(
        self, project: Path
    ) -> None:
        with pytest.raises(FixRefused, match="override"):
            DependencyFixer.apply(
                project, FixSpec.from_options(Kit.options("abseil-cpp", "20250814.1", "20250814.2"))
            )
