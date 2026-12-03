"""The registration counts are stable and name what is registered; the old module names resolve to the modules that replaced them."""

from __future__ import annotations

import importlib
import sys

import pytest
from bench.proof.counts import Counts
from bench.proof.oldpaths import Moved, OldPaths


class TestCounts:
    def test_the_detectors_and_the_rules_are_counted_and_hashed(self) -> None:
        detectors, rules = Counts.lines()
        assert detectors.startswith("detectors ") and rules.startswith("rules ")
        assert int(detectors.split()[1]) > 10 and int(rules.split()[1]) > 100
        assert len(detectors.rsplit(" ", 1)[1]) == 16 and len(rules.rsplit(" ", 1)[1]) == 16

    def test_two_counts_of_the_same_tree_are_the_same(self) -> None:
        assert Counts.lines() == Counts.lines()

    def test_the_hash_is_of_the_sorted_names_so_one_name_more_changes_it(self) -> None:
        assert Counts.digest(["a", "b"]) == Counts.digest(["a", "b"])
        assert Counts.digest(["a", "b"]) != Counts.digest(["a", "b", "c"])

    def test_the_ids_are_sorted_and_the_rules_are_dotted_ids(self) -> None:
        ids = Counts.rule_ids()
        assert ids == sorted(ids) and all("." in item for item in ids[:50])
        assert Counts.detector_ids() == sorted(Counts.detector_ids())

    def test_the_command_prints_two_lines(self, capsys) -> None:
        assert Counts.main([]) == 0
        assert len(capsys.readouterr().out.strip().splitlines()) == 2


class TestOldPaths:
    @pytest.fixture
    def moved(self, monkeypatch: pytest.MonkeyPatch):
        """One old name for a module that exists, and the finder installed for the test."""
        old = "cordon_scanner.old_area.thing"
        monkeypatch.setattr(OldPaths, "MAP", {old: "cordon_scanner.foundation.errors"})
        monkeypatch.setattr(OldPaths, "PACKAGES", frozenset({"cordon_scanner.old_area"}))
        finder = Moved.install()
        yield old
        sys.meta_path.remove(finder)
        for name in [m for m in sys.modules if m.startswith("cordon_scanner.old_area")]:
            del sys.modules[name]

    def test_the_shipped_map_is_whole_dotted_names_and_its_old_packages_are_their_prefixes(
        self,
    ) -> None:
        assert len(OldPaths.MAP) > 100
        assert all(
            old.startswith("cordon_scanner.") and new.startswith("cordon_scanner.")
            for old, new in OldPaths.MAP.items()
        )
        assert "cordon_scanner.core" in OldPaths.PACKAGES
        assert all(name.startswith("cordon_scanner.") for name in OldPaths.PACKAGES)

    def test_an_old_name_imports_as_the_module_that_took_its_place(self, moved: str) -> None:
        module = importlib.import_module(moved)
        assert module is importlib.import_module("cordon_scanner.foundation.errors")

    def test_the_old_package_above_it_is_an_empty_namespace_the_moved_module_loads_beneath(
        self, moved: str
    ) -> None:
        namespace = importlib.import_module("cordon_scanner.old_area")
        assert (
            not hasattr(namespace, "ConfigError")
            and namespace.__name__ == "cordon_scanner.old_area"
        )

    def test_a_name_it_does_not_know_is_left_to_the_ordinary_import(self) -> None:
        assert Moved().find_spec("cordon_scanner.never.existed") is None
        with pytest.raises(ModuleNotFoundError):
            importlib.import_module("cordon_scanner.never.existed")
