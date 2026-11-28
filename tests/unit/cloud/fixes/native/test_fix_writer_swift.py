"""Swift's fix writer on a real project: SwiftLint's Package.resolved (nine pins). A package's `state.version` and
`state.revision` move in the file's own layout; a package named alike, a range and another version stay. The new revision is a
test value: the platform proves a tag's commit is the revision a real pin records."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

CAPTURED = ROOT / "tests" / "unit" / "cloud" / "fixes" / "fix_captures"
REVISION = "d" * 40
OLD_REVISION = "b4f23e24b5a1bff301efc5e70871083ca029ff95"


class Kit:
    @staticmethod
    def options(
        name: str = "JohnSundell/CollectionConcurrencyKit", old: str = "0.2.0", new: str = "0.3.0"
    ) -> dict[str, Any]:
        return {
            "ecosystem": "swift",
            "name": name,
            "from_version": old,
            "to_version": new,
            "branch": f"cordon/fix-{name.replace('/', '-')}-{new}",
            "commit_message": f"Bump {name} from {old} to {new}",
            "payload": {"revision": REVISION, "tag": new},
        }


class Fixtures:
    @pytest.fixture
    def project(self, tmp_path: Path) -> Path:
        shutil.copy(CAPTURED / "swiftlint-Package.resolved.txt", tmp_path / "Package.resolved")
        return tmp_path


class TestTheRealPins(Fixtures):
    def test_the_version_and_revision_move_and_every_other_line_is_as_it_was(
        self, project: Path
    ) -> None:
        assert DependencyFixer.apply(project, FixSpec.from_options(Kit.options())) == [
            "Package.resolved"
        ]
        before = (
            (CAPTURED / "swiftlint-Package.resolved.txt").read_text(encoding="utf-8").splitlines()
        )
        after = (project / "Package.resolved").read_text(encoding="utf-8").splitlines()
        changed = [(a, b) for a, b in zip(before, after, strict=True) if a != b]
        assert len(before) == len(after) and len(changed) == 2
        assert (
            changed[0][1].strip() == f'"revision" : "{REVISION}",'
            and changed[1][1].strip() == '"version" : "0.3.0"'
        )
        assert OLD_REVISION in changed[0][0]

    def test_a_package_whose_name_only_starts_the_same_is_left_alone(self, project: Path) -> None:
        with pytest.raises(FixRefused, match="pins Sundell/Collection"):
            DependencyFixer.apply(project, FixSpec.from_options(Kit.options("Sundell/Collection")))

    def test_a_pin_at_another_version_is_left_and_refused(self, project: Path) -> None:
        with pytest.raises(FixRefused, match=r"pins JohnSundell/CollectionConcurrencyKit 9\.9\.9"):
            DependencyFixer.apply(project, FixSpec.from_options(Kit.options(old="9.9.9")))

    def test_the_name_is_matched_without_regard_to_case_as_the_package_manager_does(
        self, project: Path
    ) -> None:
        DependencyFixer.apply(
            project, FixSpec.from_options(Kit.options("johnsundell/collectionconcurrencykit"))
        )
        assert f'"revision" : "{REVISION}"' in (project / "Package.resolved").read_text(
            encoding="utf-8"
        )


class TestTheManifest(Fixtures):
    MANIFEST = (
        "dependencies: [\n"
        '    .package(url: "https://github.com/JohnSundell/CollectionConcurrencyKit.git", exact: "0.2.0"),\n'
        '    .package(url: "https://github.com/apple/swift-log.git", exact: "0.2.0"),\n'
        '    .package(url: "https://github.com/JohnSundell/CollectionConcurrencyKit", .exact("0.2.0")),\n'
        '    .package(url: "https://github.com/JohnSundell/CollectionConcurrencyKit.git", from: "0.2.0"),\n'
        "]\n"
    )

    def test_an_exact_requirement_moves_in_both_spellings_and_a_range_and_another_package_do_not(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "Package.swift").write_text(self.MANIFEST, encoding="utf-8")
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options())) == [
            "Package.swift"
        ]
        lines = (tmp_path / "Package.swift").read_text(encoding="utf-8").splitlines()
        assert lines[1].endswith('exact: "0.3.0"),') and lines[3].endswith('.exact("0.3.0")),')
        assert lines[2].endswith('exact: "0.2.0"),') and lines[4].endswith('from: "0.2.0"),')

    @pytest.mark.parametrize("revision", ["", "abc", "D" * 40, None])
    def test_a_revision_that_is_not_a_commit_is_refused(self, revision: Any) -> None:
        document = Kit.options()
        document["payload"]["revision"] = revision
        with pytest.raises(FixRefused, match="40-character"):
            FixSpec.from_options(document)

    def test_a_tag_that_is_not_the_version_moved_to_is_refused(self) -> None:
        document = Kit.options()
        document["payload"]["tag"] = "v9.9.9"
        with pytest.raises(FixRefused, match="not the version"):
            FixSpec.from_options(document)


V1 = """{
  "object": {
    "pins": [
      {
        "package": "CollectionConcurrencyKit",
        "repositoryURL": "https://github.com/JohnSundell/CollectionConcurrencyKit.git",
        "state": {
          "branch": null,
          "revision": "b4f23e24b5a1bff301efc5e70871083ca029ff95",
          "version": "0.2.0"
        }
      },
      {
        "package": "swift-log",
        "repositoryURL": "https://github.com/apple/swift-log.git",
        "state": {
          "branch": null,
          "revision": "%s",
          "version": "0.2.0"
        }
      }
    ]
  },
  "version": 1
}
""" % ("c" * 40)


class TestAVersionOneFile:
    def test_its_pin_moves_in_its_own_layout_and_the_other_pin_does_not(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "Package.resolved").write_text(V1, encoding="utf-8")
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options())) == [
            "Package.resolved"
        ]
        text = (tmp_path / "Package.resolved").read_text(encoding="utf-8")
        assert text == V1.replace('"version": "0.2.0"', '"version": "0.3.0"', 1).replace(
            OLD_REVISION, REVISION
        )
        assert '"revision": "' + "c" * 40 in text and text.count('"version": "0.2.0"') == 1


class TestAVersionThreeFile:
    @staticmethod
    def resolved(tmp_path: Path) -> str:
        text = (CAPTURED / "swiftlint-Package.resolved.txt").read_text(encoding="utf-8")
        assert '"version" : 3' not in text
        text = text.replace('"version" : 2', '"version" : 3').replace(
            '"pins" : [', '"originHash" : "' + "e" * 64 + '",\n  "pins" : [', 1
        )
        (tmp_path / "Package.resolved").write_text(text, encoding="utf-8")
        return text

    def test_a_range_requirement_leaves_its_origin_hash_as_it_is(self, tmp_path: Path) -> None:
        self.resolved(tmp_path)
        (tmp_path / "Package.swift").write_text(
            '.package(url: "https://github.com/JohnSundell/CollectionConcurrencyKit.git", from: "0.2.0"),\n',
            encoding="utf-8",
        )
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options())) == [
            "Package.resolved"
        ]
        assert '"originHash" : "' + "e" * 64 + '"' in (tmp_path / "Package.resolved").read_text(
            encoding="utf-8"
        )

    def test_an_exact_requirement_that_moves_makes_the_origin_hash_stale_and_is_refused_whole(
        self, tmp_path: Path
    ) -> None:
        before = self.resolved(tmp_path)
        manifest = '.package(url: "https://github.com/JohnSundell/CollectionConcurrencyKit.git", exact: "0.2.0"),\n'
        (tmp_path / "Package.swift").write_text(manifest, encoding="utf-8")
        with pytest.raises(FixRefused, match="swift package resolve"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert (tmp_path / "Package.resolved").read_text(encoding="utf-8") == before
        assert (tmp_path / "Package.swift").read_text(encoding="utf-8") == manifest
