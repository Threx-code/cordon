"""`report convert`: an unknown action is refused, a document nested too deeply or not JSON at all is malformed input
(exit 3, never an internal error), and a finding with no snippet is carried as it is."""

from __future__ import annotations

import argparse

import pytest

from cordon_scanner.cli.commands.report import ReportCommand
from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.foundation.results import OperationalFinding


class TestConvert:
    def test_an_unknown_action_is_refused(self) -> None:
        with pytest.raises(ConfigError, match="unknown report action"):
            ReportCommand.run(argparse.Namespace(report_command="merge"))

    def test_a_document_nested_too_deeply_is_malformed_input(self, tmp_path) -> None:
        deep = tmp_path / "deep.json"
        deep.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
        with pytest.raises(ConfigError, match="nested too deeply"):
            ReportCommand._load(deep)

    def test_a_document_that_is_not_json_is_malformed_input(self, tmp_path) -> None:
        broken = tmp_path / "broken.json"
        broken.write_text("{not json", encoding="utf-8")
        with pytest.raises(ConfigError, match="not a readable JSON result"):
            ReportCommand._load(broken)

    def test_a_finding_with_no_snippet_is_carried_as_it_is(self) -> None:
        finding = OperationalFinding.build(
            path=".", rule_id="X.Y.001", message="m", remediation="r"
        )
        assert not finding.evidence.snippet
        assert ReportCommand._reredact(finding) is finding
