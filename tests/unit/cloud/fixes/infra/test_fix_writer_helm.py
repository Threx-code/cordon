"""Helm's fix writer on a real chart: bitnami's wordpress Chart.yaml and Chart.lock (one commit). The lock's digest is proved
first: Helm's own digest of the real pair is reproduced exactly. Then a locked dependency moves, the lock's digest follows,
and a version outside the chart's constraint, a vendored chart and an unknown dependency are refused."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from cordon_scanner.cloud.fix_writers.infra.helm import ChartDigest, SemverConstraints
from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from cordon_scanner.foundation.formats.datayaml import DataYaml
from support import ROOT

CAPTURED = ROOT / "tests" / "unit" / "cloud" / "fixes" / "fix_captures"
REAL_DIGEST = "sha256:90bb914faa525f3b5b11f8a5eaa39a47ee3f3117f9330d0babc78a03001a1663"


class Kit:
    @staticmethod
    def options(name: str = "memcached", old: str = "7.9.7", new: str = "7.9.8") -> dict:
        return {
            "ecosystem": "helm",
            "name": name,
            "from_version": old,
            "to_version": new,
            "branch": f"cordon/fix-{name}-{new}",
            "commit_message": f"Bump {name} from {old} to {new}",
            "payload": {},
        }

    @staticmethod
    def digest_of(folder: Path) -> str:
        chart = DataYaml.load((folder / "Chart.yaml").read_text(encoding="utf-8"))
        lock = DataYaml.load((folder / "Chart.lock").read_text(encoding="utf-8"))
        return ChartDigest.of(chart["dependencies"], lock["dependencies"])


class Fixtures:
    @pytest.fixture
    def chart(self, tmp_path: Path) -> Path:
        shutil.copy(CAPTURED / "bitnami-wordpress-Chart.yaml", tmp_path / "Chart.yaml")
        shutil.copy(CAPTURED / "bitnami-wordpress-Chart.lock", tmp_path / "Chart.lock")
        return tmp_path


class TestTheDigest(Fixtures):
    def test_helms_own_digest_of_the_real_chart_and_lock_is_reproduced_exactly(
        self, chart: Path
    ) -> None:
        assert Kit.digest_of(chart) == REAL_DIGEST


class TestMovingADependency(Fixtures):
    def test_the_locked_version_and_the_digest_move_and_the_rest_of_the_lock_is_as_it_was(
        self, chart: Path
    ) -> None:
        assert DependencyFixer.apply(chart, FixSpec.from_options(Kit.options())) == ["Chart.lock"]
        text = (chart / "Chart.lock").read_text(encoding="utf-8")
        original = (CAPTURED / "bitnami-wordpress-Chart.lock").read_text(encoding="utf-8")
        assert (
            "  version: 7.9.8\n- name: mariadb" in text
            and 'generated: "2025-08-18T16:50:21.811944+02:00"' in text
        )
        assert Kit.digest_of(chart) != REAL_DIGEST and f"digest: {Kit.digest_of(chart)}\n" in text
        assert text.replace("7.9.8", "7.9.7").replace(Kit.digest_of(chart), REAL_DIGEST) == original
        assert (chart / "Chart.yaml").read_text(encoding="utf-8") == (
            CAPTURED / "bitnami-wordpress-Chart.yaml"
        ).read_text(encoding="utf-8")

    def test_an_exact_pin_in_chart_yaml_moves_with_the_lock(self, chart: Path) -> None:
        pinned = (
            (chart / "Chart.yaml")
            .read_text(encoding="utf-8")
            .replace("version: 7.x.x", "version: 7.9.7")
        )
        (chart / "Chart.yaml").write_text(pinned, encoding="utf-8")
        assert DependencyFixer.apply(chart, FixSpec.from_options(Kit.options())) == [
            "Chart.lock",
            "Chart.yaml",
        ]
        assert "  version: 7.9.8\n" in (chart / "Chart.yaml").read_text(encoding="utf-8")

    def test_a_version_outside_the_charts_constraint_is_refused_with_the_command_and_nothing_is_written(
        self, chart: Path
    ) -> None:
        with pytest.raises(
            FixRefused, match=r"outside Chart.yaml's constraint \(7\.x\.x\).*helm dependency update"
        ):
            DependencyFixer.apply(chart, FixSpec.from_options(Kit.options(new="8.0.0")))
        assert (chart / "Chart.lock").read_text(encoding="utf-8") == (
            CAPTURED / "bitnami-wordpress-Chart.lock"
        ).read_text(encoding="utf-8")

    def test_a_chart_committed_beside_the_lock_is_refused_not_left_behind(
        self, chart: Path
    ) -> None:
        (chart / "charts").mkdir()
        (chart / "charts" / "memcached-7.9.7.tgz").write_bytes(b"x")
        with pytest.raises(FixRefused, match=r"memcached-7\.9\.7\.tgz is committed"):
            DependencyFixer.apply(chart, FixSpec.from_options(Kit.options()))

    def test_a_dependency_the_lock_does_not_hold_at_that_version_is_refused(
        self, chart: Path
    ) -> None:
        with pytest.raises(FixRefused, match=r"locks memcached 7\.0\.0"):
            DependencyFixer.apply(chart, FixSpec.from_options(Kit.options(old="7.0.0")))
        with pytest.raises(FixRefused, match=r"locks nothing 1\.0\.0"):
            DependencyFixer.apply(
                chart, FixSpec.from_options(Kit.options("nothing", "1.0.0", "1.0.1"))
            )

    def test_a_fix_with_values_is_refused(self) -> None:
        with pytest.raises(FixRefused, match="carries none"):
            FixSpec.from_options({**Kit.options(), "payload": {"digest": "x"}})


class TestConstraints(Fixtures):
    @pytest.mark.parametrize(
        ("constraint", "version", "admitted"),
        [
            ("7.x.x", "7.9.8", True),
            ("7.x.x", "8.0.0", False),
            ("*", "3.0.0", True),
            ("1.2.x", "1.2.9", True),
            ("1.2.x", "1.3.0", False),
            ("^1.2.3", "1.9.0", True),
            ("^1.2.3", "2.0.0", False),
            ("^0.2.3", "0.2.9", True),
            ("^0.2.3", "0.3.0", False),
            ("~1.2.3", "1.2.9", True),
            ("~1.2.3", "1.3.0", False),
            ("~1", "1.9.0", True),
            (">=1.0.0 <2.0.0", "1.5.0", True),
            (">=1.0.0 <2.0.0", "2.0.0", False),
            (">= 1.0, < 2.0", "1.5.0", True),
            ("1.2.3 - 1.4.5", "1.4.0", True),
            ("1.2.3 - 1.4.5", "1.5.0", False),
            ("<1.0.0 || >=2.0.0", "2.1.0", True),
            ("<1.0.0 || >=2.0.0", "1.5.0", False),
            ("1.2.3", "1.2.3", True),
            ("1.2.3", "1.2.4", False),
            ("!=1.2.3", "1.2.3", False),
            (">=1.0.0", "1.2.0-rc1", False),
            (">=1.0.0-0", "1.2.0-rc1", True),
        ],
    )
    def test_each_form_reads_as_helm_reads_it(
        self, constraint: str, version: str, admitted: bool
    ) -> None:
        assert SemverConstraints.admits(constraint, version) is admitted
