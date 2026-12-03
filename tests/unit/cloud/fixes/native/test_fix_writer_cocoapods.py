"""CocoaPods' fix writer on a real project: artsy/eigen's Podfile and Podfile.lock (one commit). Its `PODFILE CHECKSUM` is
proved first (the SHA-1 of the real Podfile is the real lock's value). Then SDWebImage, pinned exactly in the Podfile, moves
in the lock and the Podfile, the checksums follow, and a range, another spec repository and a podspec with other
dependencies are refused or left. The new podspec's checksum is the SHA-1 of the real 5.19.2 podspec, and the real 5.19.1 podspec's is the lock's own."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT


class Kit:
    @staticmethod
    def sha1_of(data: bytes) -> str:
        return hashlib.sha1(data).hexdigest()  # noqa: S324 - CocoaPods' own checksum

    @staticmethod
    def options(
        name: str = "SDWebImage", old: str = "5.19.1", new: str = "5.19.2", **payload: Any
    ) -> dict[str, Any]:
        return {
            "ecosystem": "cocoapods",
            "name": name,
            "from_version": old,
            "to_version": new,
            "branch": f"cordon/fix-{name}-{new}",
            "commit_message": f"Bump {name} from {old} to {new}",
            "payload": {
                "checksum": NEW_SUM,
                "dependencies_from": None,
                "dependencies_to": {},
                **payload,
            },
        }


class Fixtures:
    @pytest.fixture
    def project(self, tmp_path: Path) -> Path:
        shutil.copy(CAPTURED / "Podfile", tmp_path / "Podfile")
        shutil.copy(CAPTURED / "Podfile.lock.artsy-eigen", tmp_path / "Podfile.lock")
        return tmp_path


CAPTURED = ROOT / "tests" / "unit" / "cloud" / "fixes" / "fix_captures"
NEW_SUM = Kit.sha1_of((CAPTURED / "cocoapods-SDWebImage-5.19.2.podspec.json").read_bytes())


class TestTheRealProject(Fixtures):
    def test_a_real_podspecs_sha1_is_the_spec_checksum_the_real_lock_records(
        self, project: Path
    ) -> None:
        old = Kit.sha1_of((CAPTURED / "cocoapods-SDWebImage-5.19.1.podspec.json").read_bytes())
        assert f"  SDWebImage: {old}\n" in (project / "Podfile.lock").read_text(encoding="utf-8")

    def test_the_new_checksum_in_the_lock_is_the_real_new_podspecs(self, project: Path) -> None:
        DependencyFixer.apply(project, FixSpec.from_options(Kit.options()))
        assert f"  SDWebImage: {NEW_SUM}\n" in (project / "Podfile.lock").read_text(
            encoding="utf-8"
        )

    def test_the_podfile_checksum_is_the_sha1_of_the_podfile(self, project: Path) -> None:
        lock = (project / "Podfile.lock").read_text(encoding="utf-8")
        assert f"PODFILE CHECKSUM: {Kit.sha1_of((project / 'Podfile').read_bytes())}\n" in lock

    def test_an_exact_pin_moves_in_the_lock_and_the_podfile_and_both_checksums_follow(
        self, project: Path
    ) -> None:
        assert DependencyFixer.apply(project, FixSpec.from_options(Kit.options())) == [
            "Podfile",
            "Podfile.lock",
        ]
        lock, podfile = (
            (project / "Podfile.lock").read_text(encoding="utf-8"),
            (project / "Podfile").read_text(encoding="utf-8"),
        )
        assert "  - SDWebImage (5.19.2):" in lock and "  - SDWebImage (= 5.19.2)" in lock
        assert "5.19.1" not in "".join(
            line for line in lock.splitlines(True) if "SDWebImage" in line and ">=" not in line
        )
        assert f"  SDWebImage: {NEW_SUM}\n" in lock
        assert "pod 'SDWebImage', '5.19.2'" in podfile
        assert f"PODFILE CHECKSUM: {Kit.sha1_of(podfile.encode())}\n" in lock

    def test_everything_else_in_the_lock_and_the_podfile_is_as_it_was(self, project: Path) -> None:
        DependencyFixer.apply(project, FixSpec.from_options(Kit.options()))
        before = (CAPTURED / "Podfile.lock.artsy-eigen").read_text(encoding="utf-8").splitlines()
        after = (project / "Podfile.lock").read_text(encoding="utf-8").splitlines()
        changed = [i for i, (a, b) in enumerate(zip(before, after, strict=True)) if a != b]
        assert len(before) == len(after) and 3 <= len(changed) <= 8
        assert all(
            "SDWebImage" in before[i] or before[i].startswith("PODFILE CHECKSUM") for i in changed
        )

    def test_a_subspec_pod_moves_with_every_subspec_entry_and_exact_requirement(
        self, project: Path
    ) -> None:
        DependencyFixer.apply(
            project, FixSpec.from_options(Kit.options("AFNetworking", "2.7.0", "2.7.1"))
        )
        lock = (project / "Podfile.lock").read_text(encoding="utf-8")
        assert (
            "  - AFNetworking/NSURLConnection (2.7.1):" in lock
            and "  - AFNetworking/NSURLSession (= 2.7.1)" in lock
        )
        assert "AFNetworking" not in "".join(
            line for line in lock.splitlines(True) if "2.7.0" in line
        )
        assert "pod 'AFNetworking', '2.7.1'," in (project / "Podfile").read_text(encoding="utf-8")

    def test_a_podspec_that_depends_on_other_pods_is_refused_with_the_command(
        self, project: Path
    ) -> None:
        with pytest.raises(FixRefused, match="pod update SDWebImage"):
            FixSpec.from_options(
                Kit.options(dependencies_from={}, dependencies_to={"New": ["~> 1"]})
            )

    def test_a_pod_not_locked_at_that_version_is_refused(self, project: Path) -> None:
        with pytest.raises(FixRefused, match=r"locks SDWebImage 1\.0\.0"):
            DependencyFixer.apply(project, FixSpec.from_options(Kit.options(old="1.0.0")))

    def test_a_pod_from_another_spec_repository_is_refused(self, project: Path) -> None:
        text = (
            (project / "Podfile.lock")
            .read_text(encoding="utf-8")
            .replace("  trunk:\n", "  private-specs:\n", 1)
        )
        (project / "Podfile.lock").write_text(text, encoding="utf-8")
        with pytest.raises(FixRefused, match="public spec repository"):
            DependencyFixer.apply(project, FixSpec.from_options(Kit.options()))

    @pytest.mark.parametrize("checksum", ["", "abc", "A" * 40, None])
    def test_a_checksum_that_is_not_a_sha1_is_refused(self, checksum: Any) -> None:
        document = Kit.options()
        document["payload"]["checksum"] = checksum
        with pytest.raises(FixRefused, match="SHA-1"):
            FixSpec.from_options(document)
