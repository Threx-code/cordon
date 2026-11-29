"""Dependency statuses and line lookups at their edges: an advisory feed that failed, a package with a clean record but an invalid
provenance finding, a licence that declares categories that conflict, and a line looked up for a name no query asked about."""

from __future__ import annotations

import types
from typing import Any

from cordon_scanner.engine.entries import PythonScripts
from cordon_scanner.engine.inventory import DependencyRecords, _LineIndex
from cordon_scanner.foundation.models import Category


class Kit:
    @staticmethod
    def dependency(**fields: Any) -> Any:
        base: dict[str, Any] = {
            "local": False,
            "ecosystem": "npm",
            "version": "1.0.0",
            "purl": "pkg:npm/x@1.0.0",
            "license": "",
        }
        return types.SimpleNamespace(**{**base, **fields})

    @staticmethod
    def context(**fields: Any) -> Any:
        base: dict[str, Any] = {
            "advisory_database": object(),
            "advisory_failed": False,
            "checks": types.SimpleNamespace(get=lambda purl, kind: None),
        }
        return types.SimpleNamespace(**{**base, **fields})


dependency, context = Kit.dependency, Kit.context


class TestStatusesWhenTheFeedFailed:
    def test_an_advisory_check_that_failed_is_an_error(self) -> None:
        assert (
            DependencyRecords._advisory(dependency(), [], context(advisory_failed=True)) == "error"
        )

    def test_a_malware_check_that_failed_is_an_error(self) -> None:
        assert (
            DependencyRecords._malware(dependency(), [], context(advisory_failed=True)) == "error"
        )


class TestProvenance:
    def test_an_invalid_provenance_finding_makes_it_invalid(self) -> None:
        from cordon_scanner.engine.inventory import PROVENANCE_INVALID_RULES

        rule = sorted(PROVENANCE_INVALID_RULES)[0]
        finding = types.SimpleNamespace(
            rule_id=rule, category=Category.SUSPICIOUS, is_suppressed=False
        )
        assert DependencyRecords._provenance(dependency(), [finding], context()) == "invalid"


class TestLicences:
    def test_declared_licences_of_different_kinds_conflict(self) -> None:
        found = DependencyRecords._licence(dependency(license="MIT; GPL-3.0-only"), [])
        assert found == "conflicting"


class TestLooking:
    def test_a_name_no_query_asked_about_is_searched_for_line_by_line(self) -> None:
        index = _LineIndex({"a.txt": "one\ntwo name\nthree"})
        assert index.find("a.txt", "name") == 2


class TestCommandsDeclaredInAnArchive:
    def test_a_command_names_only_files_of_its_own_archive(self) -> None:
        def unit(path: str, text: str = "") -> Any:
            return types.SimpleNamespace(
                path=path, content=types.SimpleNamespace(text=text, is_binary=False)
            )

        units = [
            unit("a.tgz!pkg/entry_points.txt", "[console_scripts]\nrun = pkg.cli:main\n"),
            unit("a.tgz!pkg/cli.py"),
            unit("b.tgz!pkg/cli.py"),
        ]
        assert PythonScripts.targets(units) == frozenset({"a.tgz!pkg/cli.py"})
