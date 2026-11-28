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
        shutil.copy(CAPTURED / "MODULE.bazel", tmp_path / "MODULE.bazel")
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
        original = (CAPTURED / "MODULE.bazel").read_text(encoding="utf-8")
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
            CAPTURED / "MODULE.bazel"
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
