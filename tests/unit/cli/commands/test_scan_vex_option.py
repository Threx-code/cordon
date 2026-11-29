"""`scan --vex`: a statement that cannot be read stops the scan; the count of what it ruled out is said on stderr (`cli/commands/scan/suppression.py`)."""

from __future__ import annotations

import argparse
from types import SimpleNamespace
from typing import Any

import pytest

from cordon_scanner.cli.commands.scan.suppression import ScanSuppression
from cordon_scanner.decide.vex import VexDocuments, VexError
from cordon_scanner.foundation.errors import ConfigError
from cordon_scanner.foundation.results import Repository, ScanResult


class _Base:
    @staticmethod
    def result() -> ScanResult:
        return ScanResult(findings=(), repository=Repository(root="."))

    @staticmethod
    def ruled(*approvers: str | None) -> tuple[Any, ...]:
        return tuple(
            SimpleNamespace(
                rule_id="VULNERABLE.DEPENDENCY.001",
                suppressed=None if who is None else SimpleNamespace(approved_by=who),
            )
            for who in approvers
        )


class TestVexOption(_Base):
    def test_without_the_option_the_result_is_returned_unchanged(self) -> None:
        result = self.result()
        assert ScanSuppression.apply_vex(argparse.Namespace(vex=None), result) is result

    def test_an_unreadable_statement_file_is_a_config_error_naming_the_option(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fail(paths: Any) -> Any:
            raise VexError("not an OpenVEX document")

        monkeypatch.setattr(VexDocuments, "load", staticmethod(fail))
        with pytest.raises(ConfigError, match="--vex: not an OpenVEX document"):
            ScanSuppression.apply_vex(argparse.Namespace(vex=["a.json"]), self.result())

    def test_what_the_statements_ruled_out_is_counted_on_stderr_and_kept_in_the_result(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        marked = self.ruled("vex", "vex", None, "baseline")
        monkeypatch.setattr(VexDocuments, "load", staticmethod(lambda paths: []))
        monkeypatch.setattr(VexDocuments, "apply", staticmethod(lambda findings, st: marked))
        out = ScanSuppression.apply_vex(argparse.Namespace(vex=["a.json"]), self.result())
        assert out.findings == marked
        assert "2 vulnerability finding(s) marked suppressed by VEX" in capsys.readouterr().err

    def test_statements_that_rule_nothing_out_print_nothing(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(VexDocuments, "load", staticmethod(lambda paths: []))
        monkeypatch.setattr(
            VexDocuments, "apply", staticmethod(lambda findings, st: self.ruled(None))
        )
        ScanSuppression.apply_vex(argparse.Namespace(vex=["a.json"]), self.result())
        assert capsys.readouterr().err == ""


class TestBaselineOption(_Base):
    @staticmethod
    def baseline(marked: tuple[Any, ...]) -> Any:
        return SimpleNamespace(apply=lambda findings: marked)

    def test_without_the_option_the_result_is_returned_unchanged(self) -> None:
        result = self.result()
        assert ScanSuppression.apply_baseline(argparse.Namespace(baseline=None), result) is result

    def test_what_the_baseline_hides_is_kept_and_announced_by_one_more_finding(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.decide.policy import Baseline

        marked = self.ruled("baseline", None, "vex")
        monkeypatch.setattr(
            Baseline, "from_file", classmethod(lambda cls, path: self.baseline(marked))
        )
        out = ScanSuppression.apply_baseline(
            argparse.Namespace(baseline="known.json"), self.result()
        )
        assert out.findings[:3] == marked
        notice = out.findings[3]
        assert notice.rule_id == "POLICY.BASELINE.APPLIED"
        assert (
            "1 finding(s) were suppressed by known.json: VULNERABLE.DEPENDENCY.001."
            in notice.message
        )

    def test_a_baseline_that_hides_nothing_adds_no_notice(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.decide.policy import Baseline

        marked = self.ruled(None, "vex")
        monkeypatch.setattr(
            Baseline, "from_file", classmethod(lambda cls, path: self.baseline(marked))
        )
        out = ScanSuppression.apply_baseline(
            argparse.Namespace(baseline="known.json"), self.result()
        )
        assert out.findings == marked

    def test_more_than_eight_rules_are_named_eight_and_others(self) -> None:
        from pathlib import Path

        silenced = [SimpleNamespace(rule_id=f"RULE.{i:02d}") for i in range(10)]
        notice = ScanSuppression.baseline_notice(silenced, Path("b.json"))  # type: ignore[arg-type]
        assert (
            "RULE.00, RULE.01, RULE.02, RULE.03, RULE.04, RULE.05, RULE.06, RULE.07 and others"
            in notice.message
        )
