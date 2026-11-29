"""The engine at its edges: a host root that is not a directory, the network seal an offline scan holds, an intel age of zero, an
archive that cannot be read, and manifests of ecosystems or files the engine cannot load."""

from __future__ import annotations

import socket
from dataclasses import replace
from pathlib import Path

import pytest

from cordon_scanner.engine.engine import Engine
from cordon_scanner.engine.pipeline.accumulator import Accumulator
from cordon_scanner.foundation.config.settings import Config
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
