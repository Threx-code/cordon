"""Hackage's fix writer: an exact `==` constraint moves in every file cabal reads, a range and another package do not."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT


class Kit:
    @staticmethod
    def options(payload: dict[str, Any] | None = None, name: str = "random") -> dict[str, Any]:
        return {
            "ecosystem": "hackage",
            "name": name,
            "from_version": "1.2.0",
            "to_version": "1.2.1",
            "branch": "cordon/fix-random-1.2.1",
            "commit_message": "Bump random from 1.2.0 to 1.2.1",
            "payload": payload or {},
        }


CABAL = (
    "library\n  build-depends:\n    base >=4 && <5,\n    random ==1.2.0,\n    random-shuffle == 1.2.0,\n"
    "    mtl ==1.2.0, text ^>=1.2.0\n"
)
FREEZE = "constraints: any.random ==1.2.0,\n             any.base ==4.18.0.0,\n             any.random-shuffle ==1.2.0\n"


class TestHackage:
    def test_the_exact_constraint_moves_in_the_freeze_file_and_the_cabal_file(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "app.cabal").write_text(CABAL, encoding="utf-8")
        (tmp_path / "cabal.project.freeze").write_text(FREEZE, encoding="utf-8")
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options())) == [
            "app.cabal",
            "cabal.project.freeze",
        ]
        cabal, freeze = (
            (tmp_path / "app.cabal").read_text(encoding="utf-8"),
            (tmp_path / "cabal.project.freeze").read_text(encoding="utf-8"),
        )
        assert "random ==1.2.1," in cabal and "any.random ==1.2.1," in freeze
        assert "random-shuffle == 1.2.0" in cabal and "mtl ==1.2.0" in cabal, (
            "another package at the same number is not touched"
        )
        assert "any.random-shuffle ==1.2.0" in freeze and "any.base ==4.18.0.0" in freeze

    def test_a_range_is_left_as_it_is(self, tmp_path: Path) -> None:
        (tmp_path / "app.cabal").write_text(
            "  build-depends: random ^>=1.2.0, random >=1.2.0, random ==1.2.*\n", encoding="utf-8"
        )
        with pytest.raises(FixRefused, match=r"pins random ==1\.2\.0"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert "^>=1.2.0" in (tmp_path / "app.cabal").read_text(encoding="utf-8")

    def test_an_hpack_file_and_a_version_that_only_starts_with_the_old_one(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "package.yaml").write_text(
            "dependencies:\n  - random == 1.2.0\n  - text == 1.2.0.1\n", encoding="utf-8"
        )
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert "random == 1.2.1" in (tmp_path / "package.yaml").read_text(encoding="utf-8")

    def test_a_longer_version_with_the_old_one_as_its_start_is_not_the_old_version(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "app.cabal").write_text("  build-depends: random ==1.2.0.1\n", encoding="utf-8")
        with pytest.raises(FixRefused):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))

    def test_a_payload_with_values_and_a_name_that_climbs_are_refused(self) -> None:
        with pytest.raises(FixRefused, match=r"no place"):
            FixSpec.from_options(Kit.options({"sha256": "x"}))
        with pytest.raises(FixRefused, match=r"will not write"):
            FixSpec.from_options(Kit.options(name="../x"))

    def test_the_platforms_empty_payload_is_applied(self, tmp_path: Path) -> None:
        shared = json.loads(
            (ROOT / "tests/unit/cloud/fixes/payloads/hackage.json").read_text(encoding="utf-8")
        )
        (tmp_path / "app.cabal").write_text(CABAL, encoding="utf-8")
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options(shared["payload"])))
        assert "random ==1.2.1" in (tmp_path / "app.cabal").read_text(encoding="utf-8")
