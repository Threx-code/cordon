"""The engine at its edges: a host root that is not a directory, the network seal an offline scan holds, an intel age of zero, an
archive that cannot be read, and manifests of ecosystems or files the engine cannot load."""

from __future__ import annotations

import socket
import types
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.engine.engine import Engine
from cordon_scanner.engine.pipeline.accumulator import Accumulator
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.content import FileContent
from cordon_scanner.foundation.errors import SourceError


class Built:
    @staticmethod
    def engine(**overrides: object) -> Engine:
        return Engine(Config.default().with_overrides(use_cache=False, offline=True, **overrides))


class TestScanningAHost:
    def test_a_root_that_is_not_a_directory_is_refused(self, tmp_path: Path) -> None:
        a_file = tmp_path / "f"
        a_file.write_text("x", encoding="utf-8")
        with pytest.raises(SourceError, match=r"needs a directory to read as a filesystem root"):
            Built.engine().scan_host(a_file)


class TestTheNetworkSeal:
    def test_an_offline_scan_holds_the_seal_while_it_scans(self) -> None:
        config = Config.default().with_overrides(use_cache=False, offline=True)
        sealed = replace(config, constraints=replace(config.constraints, allow_network=False))
        with Engine(sealed)._sealed_scan(), pytest.raises(OSError, match=r"sealed"):
            socket.getaddrinfo("example.invalid", 80)


class TestTheReuseIndex:
    def test_an_age_of_zero_checks_nothing(self) -> None:
        engine = Built.engine(max_intel_age=0)
        acc = Accumulator.for_config(engine.config)
        engine._reuse_status(acc)
        assert acc.complete is True


class TestAnArchiveThatCannotBeRead:
    def test_it_is_refused_with_the_reason(self, tmp_path: Path) -> None:
        engine = Built.engine()
        acc = Accumulator.for_config(engine.config)
        with pytest.raises(SourceError, match=r"cannot read"):
            engine._scan_archive(tmp_path / "missing.tgz", acc, 0.0)


class TestManifestsTheEngineCannotLoad:
    def test_an_ecosystem_nobody_registered_has_no_hooks(self, tmp_path: Path) -> None:
        assert Built.engine()._manifest_hooks(tmp_path / "x", "x", "no-such-ecosystem") == []

    def test_a_manifest_that_cannot_be_read_has_no_hooks(self, tmp_path: Path) -> None:
        engine = Built.engine()
        assert engine._manifest_hooks(tmp_path / "package.json", "package.json", "npm") == []


class TestHooksOfManifestsReadInTheTree:
    def test_manifests_are_read_in_place_when_nothing_defers_them(self, tmp_path: Path) -> None:
        engine = Built.engine()
        engine._deferring_hooks = False
        deferred = [(tmp_path / "package.json", "package.json", "npm")]
        assert engine._tree_hooks([], deferred, frozenset(), set()) == []


class TestWhatTheWorkersLabelledAndRaised:
    @staticmethod
    def unit(path: str) -> types.SimpleNamespace:
        return types.SimpleNamespace(path=path, content=types.SimpleNamespace(size=1))

    def test_a_file_whose_labelling_raised_adds_nothing_to_the_profile(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.detect.registry import ReachedFlows

        monkeypatch.setattr(ReachedFlows, "of", staticmethod(lambda units, ctx, facts: {}))
        ctx = types.SimpleNamespace(
            install_hook_paths=frozenset({"a.py"}),
            install_entry_paths=frozenset(),
            import_entry_paths=frozenset(),
            agent_run_paths=frozenset(),
        )
        profile = Built.engine()._capability_profile(
            [self.unit("a.py")], ctx, {"a.py": {"cap.error": ["boom"]}}
        )
        assert profile["install_files"] == 1.0 and profile["install_capabilities"] == 0.0

    def test_a_file_whose_labelling_raised_is_refused_for_the_intent_layer(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.decide.intent import IntentObserver
        from cordon_scanner.detect.base import FileUnit

        unit = FileUnit(
            content=FileContent.from_bytes("a.py", b"x"), language="python", project="", opens=False
        )
        monkeypatch.setattr(IntentObserver, "applies", staticmethod(lambda ctx: True))
        monkeypatch.setattr(
            IntentObserver,
            "observe",
            staticmethod(lambda files, ctx, file_facts, closure: file_facts(files[0])),
        )
        with pytest.raises(ValueError, match=r"labelling raised in its worker"):
            Built.engine()._intent_observation(
                [unit], types.SimpleNamespace(), {"a.py": {"cap.error": ["x"]}}
            )


class TestAHostWhosePartsCouldNotBeRead:
    def test_each_part_not_read_is_a_gap_in_the_scan(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        from cordon_scanner.engine.pipeline.images import Images
        from cordon_scanner.images import host as host_module

        recorded: list[str] = []

        class Stop(Exception):
            pass

        def stop(inventory: object) -> Any:
            raise Stop

        monkeypatch.setattr(
            host_module.HostFilesystem,
            "inventory",
            lambda self: types.SimpleNamespace(problems=["the dpkg database"]),
        )
        monkeypatch.setattr(
            Accumulator, "incomplete", lambda self, finding: recorded.append(finding.message)
        )
        monkeypatch.setattr(Images, "image_dependencies", staticmethod(stop))
        with pytest.raises(Stop):
            Built.engine().scan_host(tmp_path)
        assert recorded == ["Part of the host was not read: the dpkg database."]
