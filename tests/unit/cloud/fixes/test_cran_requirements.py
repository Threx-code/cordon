"""A move changes what a CRAN package asks for, so its `renv.lock` record's `Requirements` (the packages it depends on) are set
to what the new release's DESCRIPTION declares in Depends, Imports and LinkingTo, without R and the packages that ship with it."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, ClassVar

import pytest

from cordon_scanner.cloud.fix_builders.renv_hash import RenvHash
from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

CAPTURED = ROOT / "tests" / "unit" / "cloud" / "fixes" / "fix_captures"
DPLYR = (CAPTURED / "cran-dplyr-DESCRIPTION.txt").read_text(encoding="utf-8")


class TestWhatADescriptionRequires:
    def test_the_real_dplyr_names_its_imports_across_lines_without_versions_r_or_base_packages(
        self,
    ) -> None:
        assert RenvHash.requirements(DPLYR) == [
            "R6",
            "cli",
            "generics",
            "glue",
            "lifecycle",
            "magrittr",
            "pillar",
            "rlang",
            "tibble",
            "tidyselect",
            "vctrs",
        ]

    def test_depends_and_linkingto_count_too_and_a_package_named_twice_is_named_once(self) -> None:
        text = "Package: x\nVersion: 1\nDepends: R (>= 4.0), Matrix (>= 1.2)\nImports: Matrix, utils\nLinkingTo: Rcpp, cpp11\n"
        assert RenvHash.requirements(text) == ["Matrix", "Rcpp", "cpp11"]

    def test_suggests_and_enhances_are_not_requirements(self) -> None:
        text = "Package: x\nVersion: 1\nSuggests: testthat\nEnhances: other\nImports: a\n"
        assert RenvHash.requirements(text) == ["a"]

    def test_a_description_that_requires_nothing_gives_an_empty_list(self) -> None:
        assert RenvHash.requirements("Package: x\nVersion: 1\nDepends: R (>= 3.6)\n") == []

    def test_a_dependency_that_is_not_a_package_name_is_refused(self) -> None:
        with pytest.raises(ValueError, match="package name"):
            RenvHash.requirements("Package: x\nImports: ok, ../evil\n")


class TestTheWriterSetsThem:
    @staticmethod
    def options(requirements: Any) -> dict[str, Any]:
        return {
            "ecosystem": "cran",
            "name": "dplyr",
            "from_version": "1.1.0",
            "to_version": "1.2.1",
            "branch": "cordon/fix-dplyr-1.2.1",
            "commit_message": "Bump dplyr from 1.1.0 to 1.2.1",
            "payload": {"hash": "a" * 32, "requirements": requirements},
        }

    LOCK: ClassVar[dict[str, Any]] = {
        "R": {"Version": "4.4.0"},
        "Packages": {
            "dplyr": {
                "Package": "dplyr",
                "Version": "1.1.0",
                "Source": "Repository",
                "Repository": "CRAN",
                "Requirements": ["R6", "cli", "magrittr"],
                "Hash": "b" * 32,
            }
        },
    }

    def apply(self, tmp_path: Path, requirements: Any) -> dict[str, Any]:
        (tmp_path / "renv.lock").write_text(
            json.dumps(self.LOCK, indent=2) + "\n", encoding="utf-8"
        )
        DependencyFixer.apply(tmp_path, FixSpec.from_options(self.options(requirements)))
        return json.loads((tmp_path / "renv.lock").read_text(encoding="utf-8"))["Packages"]["dplyr"]

    def test_the_record_takes_the_new_releases_requirements_and_hash(self, tmp_path: Path) -> None:
        entry = self.apply(tmp_path, RenvHash.requirements(DPLYR))
        assert entry["Requirements"] == RenvHash.requirements(DPLYR)
        assert (entry["Version"], entry["Hash"]) == ("1.2.1", "a" * 32)

    def test_a_release_that_requires_nothing_leaves_the_record_without_the_field(
        self, tmp_path: Path
    ) -> None:
        assert "Requirements" not in self.apply(tmp_path, [])

    @pytest.mark.parametrize("bad", [None, "cli", ["cli", 1], ["../x"], ["a"] * 300])
    def test_requirements_that_are_not_package_names_are_refused(self, bad: Any) -> None:
        with pytest.raises(FixRefused, match="requirements"):
            FixSpec.from_options(self.options(bad))
