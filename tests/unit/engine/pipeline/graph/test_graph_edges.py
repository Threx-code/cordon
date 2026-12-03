"""The dependency graph's joins at their edges: a dependency file in a format no parser reads, manifests that raise when read, the
record a context worker made of a manifest, and Maven ranges the registry has nothing inside."""

from __future__ import annotations

import types
from types import MappingProxyType
from typing import Any

import pytest

from cordon_scanner.engine.pipeline import graph as graph_module
from cordon_scanner.engine.pipeline.accumulator import Accumulator
from cordon_scanner.engine.pipeline.graph import Graph
from cordon_scanner.intel import registry as intel_registry
from cordon_scanner.intel.registries.registry_request import RegistryError


class Built:
    @staticmethod
    def unit(path: str, raw: bytes = b"{}") -> Any:
        return types.SimpleNamespace(
            path=path, content=types.SimpleNamespace(raw=raw, text=raw.decode())
        )

    @staticmethod
    def refuse(*args: Any, **keywords: Any) -> Any:
        raise ValueError("cannot be read")


class TestAFormatNoParserReads:
    def test_the_file_is_reported_unless_the_readable_one_is_beside_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setitem(Graph.UNREAD_DEPENDENCY_FILES, "odd.lock", ("good.lock", "no reader"))
        acc = Accumulator()
        Graph.unread_dependency_files([Built.unit("a/odd.lock")], acc)
        assert acc.complete is False
        beside = Accumulator()
        Graph.unread_dependency_files([Built.unit("a/odd.lock"), Built.unit("a/good.lock")], beside)
        assert beside.complete is True


class TestManifestsThatRaise:
    def test_a_manifest_naming_a_lockfile_that_cannot_be_read_names_no_member(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(Graph, "manifest_of", staticmethod(Built.refuse))
        found = Graph.members_by_lock_reference([Built.unit("a/package.json")], [], {})
        assert found == {}

    def test_a_manifest_that_cannot_be_read_is_no_member_by_name(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            graph_module.ParsedManifests, "manifest_alone", staticmethod(Built.refuse)
        )
        local = types.SimpleNamespace(local=True, project="", ecosystem="npm", name="Pkg")
        found = Graph.members_by_name([Built.unit("a/package.json")], [local], {})  # type: ignore[list-item]
        assert found == {}

    def test_a_manifest_that_cannot_be_read_declares_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(Graph, "manifest_of", staticmethod(Built.refuse))
        declared: dict[Any, Any] = {}
        Graph.manifest_declarations(
            [Built.unit("package.json")],
            {(None, "npm")},
            None,
            MappingProxyType({}),
            {},
            {},
            declared,
            {},
            {},
        )
        assert declared == {}


class TestTheContextWorkersRecord:
    def test_in_a_scans_parent_the_worker_s_record_is_what_is_returned(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(graph_module.Documents, "active", staticmethod(lambda: True))
        monkeypatch.setattr(
            graph_module.Documents,
            "manifest",
            staticmethod(lambda ecosystem, unit, files: ("record", files)),
        )
        ecosystem = types.SimpleNamespace(parse_in_tree=None)
        assert Graph.manifest_of(ecosystem, Built.unit("package.json"), {"a": 1}) == (
            "record",
            None,
        )


class TestMavenRanges:
    def test_a_range_the_registry_has_nothing_inside_stays_as_declared(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def versions(ecosystem: str, name: str) -> list[str]:
            raise RegistryError("down")

        monkeypatch.setattr(intel_registry.ArchiveSources, "versions", staticmethod(versions))
        dependency = types.SimpleNamespace(
            declared_spec="[1.0,2.0)", ecosystem="maven", version=None, name="g:a"
        )
        assert Graph.resolve_maven_ranges([dependency]) == [dependency]  # type: ignore[list-item]
