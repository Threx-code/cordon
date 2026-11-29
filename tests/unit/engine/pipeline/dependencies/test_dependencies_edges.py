"""The dependency graph's builders at their edges: a dependency count past the limit, a lockfile parser that raised, workspace members
a parser got wrong, a manifest that cannot be parsed, and an image whose layers or platforms cannot be read."""

from __future__ import annotations

import io
import tarfile
import types
from typing import Any

import pytest

from cordon_scanner.engine.engine import Engine
from cordon_scanner.engine.pipeline.accumulator import Accumulator
from cordon_scanner.engine.pipeline.dependencies import Dependencies
from cordon_scanner.engine.pipeline.graph import Graph
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.images import oci


class Built:
    @staticmethod
    def tar() -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            info = tarfile.TarInfo("manifest.json")
            archive.addfile(info, io.BytesIO(b""))
        return buffer.getvalue()

    @staticmethod
    def dependencies() -> Dependencies:
        return Dependencies(Engine(Config.default().with_overrides(use_cache=False, offline=True)))


class TestTheDependencyLimit:
    def test_a_graph_past_the_limit_is_reported_and_the_scan_incomplete(self) -> None:
        acc = Accumulator()
        unit = types.SimpleNamespace(path="package-lock.json")
        assert Dependencies.past_limit([1, 2, 3], 2, unit, acc) is True  # type: ignore[arg-type,list-item]
        assert acc.complete is False

    def test_a_graph_within_it_is_not(self) -> None:
        assert Dependencies.past_limit([1], 2, types.SimpleNamespace(), Accumulator()) is False  # type: ignore[arg-type,list-item]


class TestAParserThatRaised:
    def test_the_file_and_the_kind_of_failure_are_said(self) -> None:
        acc = Accumulator()
        unit = types.SimpleNamespace(path="yarn.lock")
        Dependencies.parser_failed(acc, unit, "npm", ValueError("x"))  # type: ignore[arg-type]
        assert acc.complete is False
        assert "ValueError" in acc.findings[0].message


class TestLockfileWorkspaces:
    def test_members_that_are_not_names_are_passed_over_and_the_rest_recorded(self) -> None:
        graph = types.SimpleNamespace(workspaces=[1, "", "pkgs/a", "../out"])
        ecosystem = types.SimpleNamespace(to_dependencies=lambda graph, project=None: [])
        members: dict[tuple[str, str], str | None] = {}
        unit = types.SimpleNamespace(path="package-lock.json")
        Dependencies.lockfile_members(graph, "", members, "npm", [], ecosystem, unit)  # type: ignore[arg-type]
        assert members == {("pkgs/a", "npm"): None}


class TestAnIncludingManifest:
    def test_one_that_cannot_be_parsed_includes_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(ecosystem: Any, unit: Any, contents: Any) -> Any:
            raise ValueError("bad")

        monkeypatch.setattr(Graph, "manifest_of", staticmethod(refuse))
        assert Dependencies.included_only(object(), object(), {}) is None  # type: ignore[arg-type]


class TestAnImage:
    def test_layers_that_cannot_be_read_are_said_and_nothing_is_inventoried(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(data: bytes, index: int = 0) -> Any:
            raise KeyError("manifest")

        monkeypatch.setattr(oci.ImageLayers, "is_image", staticmethod(lambda archive: True))
        monkeypatch.setattr(oci.ImageLayers, "read_image", staticmethod(refuse))
        acc = Accumulator()
        assert Built.dependencies().image_inventory(Built.tar(), acc) is None
        assert acc.complete is False

    def test_a_platform_that_cannot_be_read_is_a_problem_of_the_inventory(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        inventory = types.SimpleNamespace(
            platform=None, problems=[], other_platforms=[], packages=[], release=None
        )

        def read(data: bytes, index: int = 0) -> Any:
            if index:
                raise ValueError("cut")
            return inventory

        monkeypatch.setattr(oci.ImageLayers, "is_image", staticmethod(lambda archive: True))
        monkeypatch.setattr(oci.ImageLayers, "read_image", staticmethod(read))
        monkeypatch.setattr(
            oci.ImageLayers,
            "platforms",
            staticmethod(lambda data: [(0, "linux/amd64"), (1, "linux/arm64")]),
        )
        dependencies = Built.dependencies()
        monkeypatch.setattr(dependencies, "offline_image", lambda inv, synced, acc: None)
        acc = Accumulator()
        found = dependencies.image_inventory(Built.tar(), acc)
        assert found is inventory
        assert any("linux/arm64" in problem for problem in inventory.problems)


class TestManifestsPastTheDependencyLimit:
    def test_the_graph_stops_at_the_manifest_that_took_it_past(self) -> None:
        from cordon_scanner.detect.base import FileUnit
        from cordon_scanner.foundation.content import FileContent
        from cordon_scanner.foundation.limits import DEFAULT_LIMITS

        config = Config.default().with_overrides(
            use_cache=False, offline=True, limits=DEFAULT_LIMITS.merged(max_dependencies=1)
        )
        manifest = b'{"name": "a", "dependencies": {"left-pad": "1.0.0", "lodash": "4.0.0"}}'
        units = [
            FileUnit(
                content=FileContent.from_bytes(f"{name}/package.json", manifest),
                language="json",
                project="",
                opens="",
            )
            for name in ("a", "b")
        ]
        acc = Accumulator()
        found = Dependencies(Engine(config)).declared(units, acc, covered=set())
        assert len(found) == 2 and acc.complete is False
