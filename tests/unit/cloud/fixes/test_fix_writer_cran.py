"""CRAN's fix writer: a CRAN entry of renv.lock gets the new version and renv's hash, an exact dependency in a DESCRIPTION
moves; an entry from another source, a range and another package do not."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

HASH_OLD, HASH_NEW = "a" * 32, "b" * 32


def options(**over: Any) -> dict[str, Any]:
    payload = {"hash": HASH_NEW}
    payload.update(over)
    return {
        "ecosystem": "cran",
        "name": "R6",
        "from_version": "2.5.0",
        "to_version": "2.5.1",
        "branch": "cordon/fix-R6-2.5.1",
        "commit_message": "Bump R6 from 2.5.0 to 2.5.1",
        "payload": payload,
    }


def lock(**over: Any) -> str:
    entry = {
        "Package": "R6",
        "Version": "2.5.0",
        "Source": "Repository",
        "Repository": "CRAN",
        "Hash": HASH_OLD,
    }
    entry.update(over)
    other = {
        "Package": "R6extra",
        "Version": "2.5.0",
        "Source": "Repository",
        "Repository": "CRAN",
        "Hash": HASH_OLD,
    }
    document = {"R": {"Version": "4.3.0"}, "Packages": {"R6": entry, "R6extra": other}}
    return json.dumps(document, indent=2) + "\n"


class TestCran:
    def test_the_cran_entry_gets_the_new_version_and_hash_and_another_package_does_not(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "renv.lock").write_text(lock())
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(options())) == ["renv.lock"]
        packages = json.loads((tmp_path / "renv.lock").read_text())["Packages"]
        assert (packages["R6"]["Version"], packages["R6"]["Hash"]) == ("2.5.1", HASH_NEW)
        assert (packages["R6extra"]["Version"], packages["R6extra"]["Hash"]) == ("2.5.0", HASH_OLD)

    @pytest.mark.parametrize("over", [{"Source": "GitHub"}, {"Repository": "BioCsoft"}])
    def test_an_entry_that_is_not_from_cran_is_not_touched(
        self, tmp_path: Path, over: dict
    ) -> None:
        (tmp_path / "renv.lock").write_text(lock(**over))
        with pytest.raises(FixRefused, match=r"pins R6 2\.5\.0"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(options()))

    def test_an_exact_dependency_in_a_description_moves_and_a_range_does_not(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "renv.lock").write_text(lock())
        (tmp_path / "DESCRIPTION").write_text(
            "Package: app\nImports: R6 (== 2.5.0),\n    R6extra (== 2.5.0), cli (>= 2.5.0)\nSuggests: R6 (>= 2.5.0)\n"
        )
        DependencyFixer.apply(tmp_path, FixSpec.from_options(options()))
        text = (tmp_path / "DESCRIPTION").read_text()
        assert "R6 (== 2.5.1)," in text and "R6extra (== 2.5.0)" in text and "R6 (>= 2.5.0)" in text

    def test_nothing_that_pins_the_old_version_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "renv.lock").write_text(lock(Version="2.4.0"))
        with pytest.raises(FixRefused, match=r"pins R6 2\.5\.0"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(options()))

    @pytest.mark.parametrize("over", [{"hash": "short"}, {"hash": "B" * 32}, {"hash": None}])
    def test_a_hash_that_is_not_an_md5_is_refused(self, over) -> None:
        with pytest.raises(FixRefused, match=r"MD5"):
            FixSpec.from_options(options(**over))

    def test_the_hash_the_platform_derives_from_the_description_cran_serves_is_written(
        self, tmp_path: Path
    ) -> None:
        shared = json.loads((ROOT / "tests/unit/cloud/fixes/payloads/cran.json").read_text())
        (tmp_path / "renv.lock").write_text(lock())
        document = options()
        document["payload"] = shared["payload"]
        DependencyFixer.apply(tmp_path, FixSpec.from_options(document))
        assert (
            json.loads((tmp_path / "renv.lock").read_text())["Packages"]["R6"]["Hash"]
            == shared["payload"]["hash"]
        )
