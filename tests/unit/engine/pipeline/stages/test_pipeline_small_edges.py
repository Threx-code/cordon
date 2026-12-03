"""Small edges of the scan stages: a target named as a link, a container image whose files were past the size limit, a zip rebuilt from
its local headers, and a directory two projects both name."""

from __future__ import annotations

import types
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.engine.engine import Engine
from cordon_scanner.engine.pipeline.accumulator import Accumulator
from cordon_scanner.engine.pipeline.archive_stages import ArchiveStages
from cordon_scanner.engine.pipeline.archives import ArchiveMembers
from cordon_scanner.engine.pipeline.images import Images
from cordon_scanner.engine.pipeline.stages import ScanStages
from cordon_scanner.engine.pipeline.units import Units
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.content import FileContent, Skipped
from cordon_scanner.foundation.files.walk import WalkStats
from cordon_scanner.foundation.limits import DEFAULT_LIMITS
from cordon_scanner.foundation.results import Repository
from cordon_scanner.images.oci import OVERSIZE
from cordon_scanner.sources.base import Rejection


class TestATargetThatIsALink:
    def test_the_link_is_reported_and_the_target_it_names_is_the_one_scanned(
        self, tmp_path: Path
    ) -> None:
        real = tmp_path / "real"
        real.mkdir()
        link = tmp_path / "link"
        link.symlink_to(real)
        acc = Accumulator()
        assert ScanStages.resolve_target(link, acc) == real.resolve()
        assert len(acc.findings) == 1


class TestAnImagePastTheSizeLimit:
    def test_the_oversize_files_make_the_scan_incomplete_and_are_counted(self) -> None:
        inventory = types.SimpleNamespace(
            added_files=1,
            binaries_as_strings=0,
            removed_files=0,
            language_packages=[],
            skipped={OVERSIZE: 3},
        )
        acc = Accumulator()
        Images.report_image_contents(inventory, acc)
        assert acc.complete is False
        assert any("3 file(s)" in finding.message for finding in acc.findings)


class TestARebuiltZip:
    def test_it_is_a_note_with_the_reason_given(self) -> None:
        finding = ArchiveMembers.rejected(
            "a.zip", Rejection.DIRECTORY_REBUILT, "its directory was cut"
        )
        assert finding.rule_id == "OPERATIONAL.ARCHIVE.DIRECTORY_REBUILT"
        assert "its directory was cut" in finding.message


class TestWhatTheReadingOfFilesSays:
    @staticmethod
    def units() -> Units:
        engine = Engine(Config.default().with_overrides(use_cache=False, offline=True))
        return Units(engine)

    def test_a_file_that_could_not_be_read_is_counted_and_makes_the_scan_incomplete(self) -> None:
        acc = Accumulator()
        entry = types.SimpleNamespace(rel_path="a.txt")
        Units.unreadable(acc, entry, Skipped("a.txt", "permission denied"))  # type: ignore[arg-type]
        assert acc.files_skipped == 1 and acc.complete is False
        assert "permission denied" in acc.findings[0].message

    def test_content_that_reached_the_memory_budget_ends_the_scan_incomplete(self) -> None:
        acc = Accumulator()
        self.units().over_memory(acc)
        assert acc.complete is False
        assert acc.findings[0].rule_id == "OPERATIONAL.SCAN.MEMORY_LIMIT"

    def test_an_archive_that_reached_the_memory_budget_is_named(self) -> None:
        acc = Accumulator()
        entry = types.SimpleNamespace(rel_path="big.zip")
        self.units().archive_over_memory(acc, entry)  # type: ignore[arg-type]
        assert acc.findings[0].location.path == "big.zip"


class TestReadingTheFilesOfATree:
    @staticmethod
    def read(tmp_path: Path, loaded: Any, **limits: int) -> tuple[Accumulator, list[Any]]:
        config = Config.default().with_overrides(
            use_cache=False, offline=True, limits=DEFAULT_LIMITS.merged(**limits)
        )
        engine = Engine(config)
        engine.source.load = lambda entry, limits: loaded  # type: ignore[method-assign]
        entry = types.SimpleNamespace(
            rel_path="a.txt", is_symlink=False, real_path=tmp_path / "a.txt"
        )
        acc = Accumulator()
        units = list(
            Units(engine).read(
                tmp_path,
                Repository(root=str(tmp_path)),
                acc,
                float("inf"),
                walked=[entry],  # type: ignore[list-item]
                walker=types.SimpleNamespace(stats=WalkStats(), pruned=[]),  # type: ignore[arg-type]
            )
        )
        return acc, units

    def test_a_file_that_cannot_be_read_is_skipped_and_the_scan_goes_on(
        self, tmp_path: Path
    ) -> None:
        acc, units = self.read(tmp_path, Skipped("a.txt", "denied"))
        assert units == [] and acc.files_skipped == 1

    def test_content_past_the_memory_budget_ends_the_read(self, tmp_path: Path) -> None:
        loaded = FileContent.from_bytes("a.txt", b"hello world")
        acc, units = self.read(tmp_path, loaded, max_memory_bytes=4)
        assert units == [] and acc.complete is False

    def test_members_that_carry_the_content_past_the_budget_end_the_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        member = types.SimpleNamespace(
            path="m.txt", content=FileContent.from_bytes("m.txt", b"0123456789")
        )
        monkeypatch.setattr(Units, "sort_loaded", lambda self, *args: [member])
        loaded = FileContent.from_bytes("a.zip", b"x")
        acc, units = self.read(tmp_path, loaded, max_memory_bytes=5)
        assert len(units) == 1 and acc.complete is False


class TestReadingTheMembersOfAnArchive:
    @staticmethod
    def stages(**limits: int) -> ArchiveStages:
        config = Config.default().with_overrides(
            use_cache=False, offline=True, limits=DEFAULT_LIMITS.merged(**limits)
        )
        return ArchiveStages(Engine(config))

    @staticmethod
    def members() -> Any:
        yield "a.txt", b"hello"
        yield "b.txt", b"world"

    def test_a_scan_out_of_time_stops_reading_members_and_says_so(self) -> None:
        acc = Accumulator()
        units: list[Any] = []
        self.stages().read_members(self.members(), 0.0, acc, Path("a.zip"), 0, units, [], None)
        assert units == [] and acc.complete is False

    def test_members_past_the_memory_budget_stop_the_read_and_say_so(self) -> None:
        acc = Accumulator()
        units: list[Any] = []
        self.stages(max_memory_bytes=3).read_members(
            self.members(), float("inf"), acc, Path("a.zip"), 0, units, [], None
        )
        assert units == [] and acc.complete is False


class TestAPluginThatTriedToShadowABuiltIn:
    def test_it_is_a_high_policy_finding_naming_the_package(self) -> None:
        config = Config.default().with_overrides(use_cache=False, offline=True)
        engine = Engine(config)
        engine.shadowed = [("detectors", "capability", "evil-plugin")]
        acc = Accumulator()
        walker = types.SimpleNamespace(stats=WalkStats(), pruned=[])
        Units(engine).exclusions(acc, walker)  # type: ignore[arg-type]
        assert any(
            f.rule_id == "POLICY.PLUGIN.SHADOWED" and "evil-plugin" in f.message
            for f in acc.findings
        )


class TestObfuscationOnlyPartlyReversed:
    def test_a_file_with_more_left_hidden_than_the_tolerance_is_not_lifted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.analysis.shared.deobfuscator import Deobfuscator
        from cordon_scanner.detect.base import FileUnit

        monkeypatch.setattr(
            Deobfuscator,
            "recover",
            staticmethod(
                lambda text, language: types.SimpleNamespace(resolved=1, remaining=10, text="x")
            ),
        )
        unit = FileUnit(
            content=FileContent.from_bytes("a.js", b"String.fromCharCode(1, 2)"),
            language="javascript",
        )
        units = Units(Engine(Config.default().with_overrides(use_cache=False, offline=True)))
        assert units.deobfuscated([unit]) == []


class TestProgramsInInstallHooks:
    MANIFEST = (
        b'{"name": "acme", "version": "1.0.0", "scripts": '
        b'{"postinstall": "node -e \\"console.log(1)\\""}}'
    )

    def test_a_program_a_hook_carries_is_read_as_a_unit_of_its_own_once(self) -> None:
        from cordon_scanner.detect.base import FileUnit

        engine = Engine(Config.default().with_overrides(use_cache=False, offline=True))
        manifest = FileUnit(
            content=FileContent.from_bytes("package.json", self.MANIFEST), language="json"
        )
        lifted = Units(engine).inline_hooks([manifest])
        assert len(lifted) == 1
        again = Units(engine).inline_hooks([manifest, *lifted])
        assert again == []


class TestARuleFileOnAnArchive:
    def test_a_scan_that_runs_out_of_time_after_the_flows_does_not_gather_the_facts(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.engine.pipeline import facts

        answers = iter([False, True])
        monkeypatch.setattr(Accumulator, "out_of_time", lambda self, *args: next(answers))
        monkeypatch.setattr(facts.CrossFileFlows, "regrade", staticmethod(lambda *a, **k: None))

        def gathered(*args: Any, **kwargs: Any) -> None:
            raise AssertionError("the facts were gathered after the time ran out")

        monkeypatch.setattr(facts.ScanFactsGathering, "deferred", staticmethod(gathered))
        stages = ArchiveStages(Engine(Config.default().with_overrides(use_cache=False)))
        stages.deferred([], Accumulator(), Path("a.zip"), [], types.SimpleNamespace())  # type: ignore[arg-type]
