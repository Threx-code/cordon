"""Small engine edges: values fed into a digest by kind, an entry point that does not resolve inside this package, an archive that is
binary, and an empty delivery list."""

from __future__ import annotations

import hashlib
import types
from enum import Enum
from pathlib import Path, PurePosixPath

import pytest

from cordon_scanner.engine import registry as registry_module
from cordon_scanner.engine.audit import AuditLog
from cordon_scanner.engine.canonical import Canonical, Feeders
from cordon_scanner.engine.entries import PythonScripts
from cordon_scanner.engine.inventory import _LineIndex
from cordon_scanner.engine.registry import DISTRIBUTION, Registry
from cordon_scanner.engine.release_archives import ReleaseArchives


class Colour(Enum):
    RED = 1


class Digests:
    @staticmethod
    def of(value: object) -> str:
        sink = hashlib.sha256()
        Canonical.feed(sink, value)
        return sink.hexdigest()


digest_of = Digests.of


class TestFeedingADigest:
    def test_a_value_of_no_known_kind_is_fed_by_its_type_and_text(self) -> None:
        class Opaque:
            def __repr__(self) -> str:
                return "opaque"

        assert digest_of(Opaque()) == digest_of(Opaque())
        assert digest_of(Opaque()) != digest_of(object.__new__(type("Other", (), {})))

    def test_an_enum_member_is_fed_by_its_type_and_name(self) -> None:
        sink = hashlib.sha256()
        Feeders.enum(sink, Colour.RED, [])
        other = hashlib.sha256(b"enum:Colour.RED;")
        assert sink.hexdigest() == other.hexdigest()

    def test_a_path_is_fed_by_its_posix_form(self) -> None:
        sink = hashlib.sha256()
        Feeders.path(sink, PurePosixPath("a/b"), [])
        assert sink.hexdigest() == hashlib.sha256(b"path:a/b;").hexdigest()
        assert digest_of(Path("a/b")) != digest_of(Path("a/c"))


class TestEntryPointsThatAreOurs:
    @staticmethod
    def entry(module: str) -> object:
        return types.SimpleNamespace(module=module, value=f"{module}:run")

    def test_an_entry_with_no_module_is_not_ours(self) -> None:
        assert (
            Registry._is_ours(types.SimpleNamespace(module="", value=":run"), DISTRIBUTION) is False
        )

    def test_a_module_that_cannot_be_found_is_not_ours(self) -> None:
        assert Registry._is_ours(self.entry("cordon_scanner.nothing.here"), DISTRIBUTION) is False

    def test_a_module_with_no_file_is_not_ours(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            registry_module.importlib.util,
            "find_spec",
            lambda name: types.SimpleNamespace(origin=None),
        )
        assert Registry._is_ours(self.entry("cordon_scanner.x"), DISTRIBUTION) is False

    def test_a_file_that_cannot_be_resolved_is_not_ours(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            registry_module.importlib.util,
            "find_spec",
            lambda name: types.SimpleNamespace(origin="a\0b"),
        )
        assert Registry._is_ours(self.entry("cordon_scanner.x"), DISTRIBUTION) is False


class TestSmallRemainders:
    def test_a_binary_file_has_no_packed_shape(self) -> None:
        assert ReleaseArchives.packed("x.bin", b"\x00\x01\x02binary") is False

    def test_no_deliveries_write_nothing(self, tmp_path: Path) -> None:
        log = AuditLog.prepare(tmp_path / "audit.log")
        log.record_deliveries([])
        assert (
            not (tmp_path / "audit.log").exists()
            or (tmp_path / "audit.log").read_text(encoding="utf-8") == ""
        )


class TestPythonScripts:
    def test_an_ini_file_that_does_not_parse_declares_nothing(self) -> None:
        assert PythonScripts._ini("[bad", True) == []
        assert PythonScripts._declared("setup.cfg", "[bad") == []

    def test_scripts_given_as_a_literal_declare_no_modules(self) -> None:
        assert PythonScripts._setup_py('setup(scripts=["bin/run"])') == []

    def test_scripts_built_at_run_time_could_name_any_module(self) -> None:
        assert PythonScripts._setup_py("setup(scripts=compute())") == [PythonScripts.UNKNOWN]

    def test_entry_points_that_are_not_a_table_could_name_any_module(self) -> None:
        assert PythonScripts._setup_py("setup(entry_points=[1])") == [PythonScripts.UNKNOWN]


class TestFindingALine:
    def test_the_first_line_that_names_it_whole_is_found(self) -> None:
        assert _LineIndex.search(["foobar", "use foo here"], "foo") == 2

    def test_a_name_that_only_appears_inside_another_is_not_found(self) -> None:
        assert _LineIndex.search(["foobar"], "foo") is None
