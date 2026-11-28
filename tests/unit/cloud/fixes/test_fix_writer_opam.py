"""opam's fix writer on a real lock: opam-monorepo's own `opam-monorepo.opam.locked`. A package's exact constraint, its
pin-depends entry and its duniverse-dirs entry (address and checksums) move together; a range, another package and a move that
changes the package's own dependencies do not. The new version's address and checksums are test values: the platform proves
the source and checksums of a package against this lock."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

CAPTURED = ROOT / "tests" / "unit" / "cloud" / "fixes" / "fix_captures"
NEW_SRC = "https://github.com/janestreet/result/releases/download/1.6/result-1.6.tbz"
NEW_SUMS = ["sha256=" + "a" * 64, "md5=" + "b" * 32]
OLD_SRC = "https://github.com/janestreet/result/releases/download/1.5/result-1.5.tbz"


class Kit:
    @staticmethod
    def options(
        name: str = "result", old: str = "1.5", new: str = "1.6", **payload: Any
    ) -> dict[str, Any]:
        return {
            "ecosystem": "opam",
            "name": name,
            "from_version": old,
            "to_version": new,
            "branch": f"cordon/fix-{name}-{new}",
            "commit_message": f"Bump {name} from {old} to {new}",
            "payload": {
                "src": NEW_SRC,
                "checksums": NEW_SUMS,
                "dependencies_from": None,
                "dependencies_to": ["ocaml"],
                **payload,
            },
        }


class Fixtures:
    @pytest.fixture
    def project(self, tmp_path: Path) -> Path:
        shutil.copy(CAPTURED / "opam-monorepo-lock.txt", tmp_path / "opam-monorepo.opam.locked")
        return tmp_path


class TestTheRealLock(Fixtures):
    def test_the_constraint_the_pin_and_the_duniverse_entry_move_together(
        self, project: Path
    ) -> None:
        assert DependencyFixer.apply(project, FixSpec.from_options(Kit.options())) == [
            "opam-monorepo.opam.locked"
        ]
        text = (project / "opam-monorepo.opam.locked").read_text(encoding="utf-8")
        assert '  "result" {= "1.6" & ?vendor}\n' in text
        assert f'    "result.1.6"\n    "{NEW_SRC}"\n' in text
        assert (
            f'    "{NEW_SRC}"\n    "result"\n    [\n      "{NEW_SUMS[0]}"\n      "{NEW_SUMS[1]}"\n    ]\n'
            in text
        )
        assert OLD_SRC not in text and '"result.1.5"' not in text

    def test_only_that_packages_lines_change(self, project: Path) -> None:
        DependencyFixer.apply(project, FixSpec.from_options(Kit.options()))
        before = (CAPTURED / "opam-monorepo-lock.txt").read_text(encoding="utf-8").splitlines()
        after = (project / "opam-monorepo.opam.locked").read_text(encoding="utf-8").splitlines()
        changed = [(a, b) for a, b in zip(before, after, strict=True) if a != b]
        assert len(before) == len(after) and len(changed) == 6
        assert all(
            "result" in a or (a.strip().startswith('"') and len(a) < 140) for a, _ in changed
        )

    def test_a_package_whose_name_only_starts_the_same_is_left_alone(self, project: Path) -> None:
        DependencyFixer.apply(project, FixSpec.from_options(Kit.options()))
        text = (project / "opam-monorepo.opam.locked").read_text(encoding="utf-8")
        assert '"rresult" {= "0.7.0+dune" & ?vendor}' in text

    def test_a_package_the_files_do_not_pin_at_that_version_is_refused(self, project: Path) -> None:
        with pytest.raises(FixRefused, match=r"pins result 9\.9"):
            DependencyFixer.apply(project, FixSpec.from_options(Kit.options(old="9.9")))

    def test_an_opam_file_with_a_range_is_left_as_it_is(self, tmp_path: Path) -> None:
        (tmp_path / "pkg.opam").write_text(
            'depends: [\n  "result" {>= "1.5"}\n  "other" {= "1.5"}\n]\n', encoding="utf-8"
        )
        with pytest.raises(FixRefused, match=r"pins result 1\.5"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert '"result" {>= "1.5"}' in (tmp_path / "pkg.opam").read_text(encoding="utf-8")

    def test_an_exact_constraint_in_an_opam_file_moves_where_there_is_no_lock(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "pkg.opam").write_text(
            'depends: [\n  "result" {= "1.5"}\n  "other" {= "1.5"}\n]\n', encoding="utf-8"
        )
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert (tmp_path / "pkg.opam").read_text(
            encoding="utf-8"
        ) == 'depends: [\n  "result" {= "1.6"}\n  "other" {= "1.5"}\n]\n'

    def test_a_move_whose_opam_file_mentions_other_packages_is_refused_with_the_command(
        self,
    ) -> None:
        with pytest.raises(FixRefused, match=r"opam install result\.1\.6"):
            FixSpec.from_options(
                Kit.options(dependencies_from=["ocaml"], dependencies_to=["ocaml", "new"])
            )

    @pytest.mark.parametrize(
        "bad",
        [
            {"src": "http://x.example/r.tbz"},
            {"checksums": []},
            {"checksums": ["sha1=abc"]},
            {"checksums": ["sha256=XYZ"]},
        ],
    )
    def test_a_source_or_checksum_that_is_not_one_is_refused(self, bad: dict) -> None:
        with pytest.raises(FixRefused):
            FixSpec.from_options(Kit.options(**bad))


class TestAnArchiveSeveralPackagesShare(Fixtures):
    """dune-build-info and dune-configurator are built from the one dune archive: moving one of them would change the
    source and checksums the other is pinned to."""

    def options(self) -> dict[str, Any]:
        return Kit.options(
            "dune-configurator",
            "3.24.2",
            "3.24.3",
            src="https://github.com/ocaml/dune/releases/download/3.24.3/dune-3.24.3.tbz",
        )

    def test_the_move_is_refused_whole_naming_the_other_package(self, project: Path) -> None:
        before = (project / "opam-monorepo.opam.locked").read_bytes()
        with pytest.raises(FixRefused, match=r"dune-build-info\.3\.24\.2"):
            DependencyFixer.apply(project, FixSpec.from_options(self.options()))
        assert (project / "opam-monorepo.opam.locked").read_bytes() == before

    def test_a_package_with_an_archive_of_its_own_still_moves(self, project: Path) -> None:
        assert DependencyFixer.apply(project, FixSpec.from_options(Kit.options())) == [
            "opam-monorepo.opam.locked"
        ]
