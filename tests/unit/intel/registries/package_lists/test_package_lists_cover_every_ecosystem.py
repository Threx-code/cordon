"""Every ecosystem has a name list, and a list from a registry with no ranking is never an allowlist.

A registry that publishes a popularity signal of its own is ranked by it into `<ecosystem>.txt`, which
`RealPackages` reads as an allowlist. A registry that publishes none gets `<ecosystem>.index.txt`: every Nth name
of its whole index, which nothing loads as an allowlist, because a squat inside an unranked index would be made
safe by being listed.
"""

from __future__ import annotations

import math
import re
from pathlib import Path

import pytest
from refresh_script import RefreshScript

from cordon_scanner.ecosystems.registry import EcosystemRegistry
from cordon_scanner.intel.registries import real
from cordon_scanner.intel.registries.real import DATA_DIR, RealPackages
from support import ROOT

TARGET = 1_000


class InsideTheRepository:
    @pytest.fixture(autouse=True)
    def _inside_the_repository(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.chdir(ROOT)


class TestEveryEcosystemHasAList(InsideTheRepository):
    def test_the_script_covers_all_of_them(self) -> None:
        script = RefreshScript.module()
        covered = {*script.SOURCES, *script.INDEXES, *script.INDEX_SHARED}
        assert covered == set(EcosystemRegistry.BY_ID)

    def test_no_ecosystem_is_both_ranked_and_indexed(self) -> None:
        script = RefreshScript.module()
        assert not set(script.SOURCES) & set(script.INDEXES)
        assert not set(script.INDEX_SHARED) & {*script.SOURCES, *script.INDEXES}

    def test_a_shared_index_points_at_a_real_one(self) -> None:
        script = RefreshScript.module()
        assert set(script.INDEX_SHARED.values()) <= set(script.INDEXES)

    @pytest.mark.parametrize("ecosystem", sorted(EcosystemRegistry.BY_ID))
    def test_every_ecosystem_has_a_committed_list(self, ecosystem: str) -> None:
        script = RefreshScript.module()
        owner = script.INDEX_SHARED.get(ecosystem, ecosystem)
        file = f"{owner}.txt" if owner in script.SOURCES else f"{owner}.index.txt"
        assert (DATA_DIR / file).is_file(), f"{ecosystem}: {file} is not committed"


class TestAnIndexIsNotAnAllowlist(InsideTheRepository):
    @staticmethod
    def header_number(text: str, pattern: str) -> int:
        found = re.search(pattern, text, re.M)
        assert found is not None, pattern
        return int(found.group(1).replace(",", ""))

    def test_real_packages_never_reads_an_index_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "acme.index.txt").write_text("# header\nsquatted-name\n", encoding="utf-8")
        (tmp_path / "acme.txt").write_text("# header\nestablished-name\n", encoding="utf-8")
        monkeypatch.setattr(real, "DATA_DIR", tmp_path)
        names = RealPackages._shipped("acme")
        assert "established-name" in names
        assert "squatted-name" not in names

    def test_an_ecosystem_with_only_an_index_has_no_shipped_allowlist(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "lonely.index.txt").write_text("# header\nsome-name\n", encoding="utf-8")
        monkeypatch.setattr(real, "DATA_DIR", tmp_path)
        assert RealPackages._shipped("lonely") == frozenset()

    @pytest.mark.parametrize("path", sorted(DATA_DIR.glob("*.index.txt")), ids=lambda p: p.name)
    def test_an_index_file_is_a_stride_of_its_index(self, path: Path) -> None:
        text = path.read_text(encoding="utf-8")
        size = self.header_number(text, r"^# Index size:\s*([\d,]+) names")
        step = self.header_number(text, r"^# Stride:\s*every ([\d,]+)th")
        names = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
        assert step == max(1, math.ceil(size / TARGET))
        assert len(names) <= TARGET
        assert len(names) == math.ceil(size / step)
        assert "NOT an allowlist" in text

    @pytest.mark.parametrize("path", sorted(DATA_DIR.glob("*.index.txt")), ids=lambda p: p.name)
    def test_an_indexed_ecosystem_has_no_allowlist_beside_it(self, path: Path) -> None:
        ecosystem = path.name.removesuffix(".index.txt")
        assert not (DATA_DIR / f"{ecosystem}.txt").exists()
