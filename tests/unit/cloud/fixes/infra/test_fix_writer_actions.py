"""The Actions fix writer on a real workflow (actions/checkout's own test.yml, 30 `uses:`): a reference to the old tag becomes the
new tag's commit with the tag in a comment; a pin by commit with the old tag in its comment moves the same way; another action,
a local action and another version stay. The new tag and its commit are real (actions/checkout v7.0.1, from the platform's
captured tags list)."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

CAPTURED = ROOT / "tests" / "unit" / "cloud" / "fixes" / "fix_captures"
COMMIT = "3d3c42e5aac5ba805825da76410c181273ba90b1"
OLD_COMMIT = "11bd71901bbe5b1630ceea73d27597364c9af683"


class Kit:
    @staticmethod
    def options(
        name: str = "actions/checkout", old: str = "v7", new: str = "v7.0.1", commit: str = COMMIT
    ) -> dict[str, Any]:
        return {
            "ecosystem": "actions",
            "name": name,
            "from_version": old,
            "to_version": new,
            "branch": f"cordon/fix-{name.replace('/', '-')}-{new}",
            "commit_message": f"Bump {name} from {old} to {new}",
            "payload": {"tag": new, "commit": commit},
        }


class Fixtures:
    @pytest.fixture
    def repo(self, tmp_path: Path) -> Path:
        (tmp_path / ".github" / "workflows").mkdir(parents=True)
        shutil.copy(
            CAPTURED / "actions-checkout-test.yml", tmp_path / ".github" / "workflows" / "test.yml"
        )
        return tmp_path


class TestTheRealWorkflow(Fixtures):
    def test_the_reference_to_the_old_tag_becomes_the_commit_with_the_tag_in_a_comment(
        self, repo: Path
    ) -> None:
        assert DependencyFixer.apply(repo, FixSpec.from_options(Kit.options())) == [
            ".github/workflows/test.yml"
        ]
        text = (repo / ".github" / "workflows" / "test.yml").read_text(encoding="utf-8")
        assert f"      - uses: actions/checkout@{COMMIT} # v7.0.1\n" in text
        assert f"        uses: actions/checkout@{COMMIT} # v7.0.1\n" in text
        assert "actions/checkout@v7" not in text

    def test_every_other_line_is_as_it_was(self, repo: Path) -> None:
        DependencyFixer.apply(repo, FixSpec.from_options(Kit.options()))
        before = (CAPTURED / "actions-checkout-test.yml").read_text(encoding="utf-8").splitlines()
        before_count = sum("actions/checkout@v7" in line for line in before)
        after = (
            (repo / ".github" / "workflows" / "test.yml").read_text(encoding="utf-8").splitlines()
        )
        changed = [i for i, (a, b) in enumerate(zip(before, after, strict=True)) if a != b]
        assert len(before) == len(after) and len(changed) == before_count
        assert all("actions/checkout@v7" in before[i] for i in changed)
        assert "actions/setup-node@v6" in "\n".join(after) and "uses: ./" in "\n".join(after)

    def test_a_commit_pin_with_the_old_tag_in_its_comment_moves_and_a_pin_with_another_tag_does_not(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / ".github").mkdir()
        (tmp_path / ".github" / "ci.yml").write_text(
            f"steps:\n  - uses: actions/checkout@{OLD_COMMIT} # v4.2.2\n  - uses: actions/checkout@{OLD_COMMIT} # v4.2.1\n"
            f"  - uses: 'actions/checkout@v4.2.2'\n  - uses: actions/checkout/sub@v4.2.2 # keep\n",
            encoding="utf-8",
        )
        DependencyFixer.apply(
            tmp_path, FixSpec.from_options(Kit.options(old="v4.2.2", new="v4.3.0"))
        )
        lines = (tmp_path / ".github" / "ci.yml").read_text(encoding="utf-8").splitlines()
        assert lines[1] == f"  - uses: actions/checkout@{COMMIT} # v4.3.0"
        assert lines[2] == f"  - uses: actions/checkout@{OLD_COMMIT} # v4.2.1"
        assert lines[3] == f"  - uses: 'actions/checkout@{COMMIT}' # v4.3.0"
        assert lines[4] == f"  - uses: actions/checkout/sub@{COMMIT} # v4.3.0 keep", (
            "the comment the line had stays"
        )

    def test_another_action_with_a_longer_name_is_not_taken_for_this_one(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / ".github").mkdir()
        (tmp_path / ".github" / "ci.yml").write_text(
            "steps:\n  - uses: actions/checkout-extra@v7\n", encoding="utf-8"
        )
        with pytest.raises(FixRefused, match="uses actions/checkout at v7"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))

    def test_a_composite_actions_uses_move_too(self, tmp_path: Path) -> None:
        (tmp_path / "action.yml").write_text(
            "runs:\n  steps:\n    - uses: actions/checkout@v7\n", encoding="utf-8"
        )
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options())) == [
            "action.yml"
        ]

    def test_a_workflow_that_does_not_use_it_at_that_version_is_refused(self, repo: Path) -> None:
        with pytest.raises(FixRefused, match=r"uses actions/checkout at v1\.0\.0"):
            DependencyFixer.apply(repo, FixSpec.from_options(Kit.options(old="v1.0.0")))

    @pytest.mark.parametrize("commit", ["", "abc", "A" * 40, None, "g" * 40])
    def test_a_commit_that_is_not_a_sha1_is_refused(self, commit: Any) -> None:
        with pytest.raises(FixRefused, match="40-character"):
            FixSpec.from_options(Kit.options(commit=commit))

    def test_a_tag_that_is_not_the_version_moved_to_is_refused(self) -> None:
        document = Kit.options()
        document["payload"]["tag"] = "v9.9.9"
        with pytest.raises(FixRefused, match="not the version"):
            FixSpec.from_options(document)


class TestCommentsAndCase:
    @staticmethod
    def apply(tmp_path: Path, line: str) -> str:
        folder = tmp_path / ".github" / "workflows"
        folder.mkdir(parents=True)
        (folder / "ci.yml").write_text(line + "\n", encoding="utf-8")
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        return (folder / "ci.yml").read_text(encoding="utf-8")

    def test_the_rest_of_a_comment_after_the_old_tag_is_kept(self, tmp_path: Path) -> None:
        text = self.apply(
            tmp_path, f"      - uses: actions/checkout@{OLD_COMMIT} # v7 (pinned for the audit)"
        )
        assert text == f"      - uses: actions/checkout@{COMMIT} # v7.0.1 (pinned for the audit)\n"

    def test_a_comment_on_a_tag_reference_is_kept_after_the_new_tag(self, tmp_path: Path) -> None:
        text = self.apply(tmp_path, "      - uses: actions/checkout@v7 # needed for submodules")
        assert text == f"      - uses: actions/checkout@{COMMIT} # v7.0.1 needed for submodules\n"

    @pytest.mark.parametrize(
        "spelling", ["Actions/Checkout", "ACTIONS/checkout", "actions/CheckOut"]
    )
    def test_the_action_is_found_whatever_the_case_it_is_written_in_and_keeps_it(
        self, tmp_path: Path, spelling: str
    ) -> None:
        text = self.apply(tmp_path, f"      - uses: {spelling}@v7")
        assert text == f"      - uses: {spelling}@{COMMIT} # v7.0.1\n"

    def test_a_path_inside_the_action_repository_moves_too(self, tmp_path: Path) -> None:
        text = self.apply(tmp_path, "      - uses: actions/checkout/sub/dir@v7")
        assert text == f"      - uses: actions/checkout/sub/dir@{COMMIT} # v7.0.1\n"
