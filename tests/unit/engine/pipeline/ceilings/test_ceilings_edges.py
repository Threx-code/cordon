"""Ceilings at their edges: a second review whose score passes its line, and a typosquat that downloads and runs code, graded up
where the file runs and left alone where it is a test."""

from __future__ import annotations

import types

from cordon_scanner.engine.engine import Engine
from cordon_scanner.engine.pipeline.ceilings import Ceilings
from cordon_scanner.foundation.config.settings import Config
from cordon_scanner.foundation.models import Category, Finding, Severity
from cordon_scanner.foundation.results import OperationalFinding, Repository


class Built:
    @staticmethod
    def finding(rule_id: str, path: str, message: str, severity: Severity) -> Finding:
        return OperationalFinding.build(
            path=path,
            rule_id=rule_id,
            message=message,
            remediation="r",
            category=Category.SUSPICIOUS,
            severity=severity,
        )


class TestASecondReview:
    def test_a_score_past_the_line_is_said_beside_the_first(self) -> None:
        graded: list[Finding] = []
        Ceilings.second_opinion(0.9, 0.5, graded, {"area": "npm"})
        assert len(graded) == 1
        assert "0.90" in graded[0].message and "npm" in graded[0].message

    def test_a_score_under_the_line_says_nothing(self) -> None:
        graded: list[Finding] = []
        Ceilings.second_opinion(0.4, 0.5, graded, {})
        assert graded == []


class TestATyposquatThatDownloadsAndRuns:
    SQUAT = Built.finding(
        "SUSPECT.PACKAGE.NAME_RISK.001",
        ".",
        "one slip from the popular `requests`",
        Severity.MEDIUM,
    )

    def test_the_dropper_is_raised_to_the_gate_where_the_code_runs(self) -> None:
        dropper = Built.finding(
            "SUSPECT.DROPPER.001", "pkg/run.py", "fetches and runs", Severity.MEDIUM
        )
        graded = Ceilings.impersonator_runs_downloads([self.SQUAT, dropper])
        raised = next(f for f in graded if f.rule_id == "SUSPECT.DROPPER.001")
        assert raised.severity is Severity.HIGH and "typosquat dropper" in raised.message

    def test_the_dropper_in_a_test_keeps_its_ceiling(self) -> None:
        dropper = Built.finding(
            "SUSPECT.DROPPER.001", "tests/test_run.py", "fetches", Severity.MEDIUM
        )
        graded = Ceilings.impersonator_runs_downloads([self.SQUAT, dropper])
        kept = next(f for f in graded if f.rule_id == "SUSPECT.DROPPER.001")
        assert kept.severity is Severity.MEDIUM


class TestWhatAPersonRuns:
    def test_a_short_named_script_nothing_names_is_reported_below_the_gate(self) -> None:
        unit = types.SimpleNamespace(
            path="bin/run",
            content=types.SimpleNamespace(
                is_binary=False, raw=b"#!/bin/sh\necho hi\n", text="#!/bin/sh\necho hi\n", size=18
            ),
        )
        finding = Built.finding("SUSPECT.TEST.001", "bin/run", "does a thing", Severity.HIGH)
        ctx = Engine(Config.default().with_overrides(use_cache=False))._context(
            Repository(root=".")
        )
        graded = Ceilings.person_run_ceiling([finding], [unit], ctx)  # type: ignore[list-item]
        assert graded[0].severity is Severity.MEDIUM


class TestAnImageStartedFromItsConfiguration:
    def test_the_files_the_command_names_and_the_application_folder_are_started(self) -> None:
        def member(path: str, text: str = "") -> types.SimpleNamespace:
            return types.SimpleNamespace(
                path=path,
                content=types.SimpleNamespace(
                    is_binary=False, text=text, raw=text.encode(), size=len(text)
                ),
            )

        units = [
            member("image-config/history.txt", "WORKDIR /app\nCMD python run.py\n"),
            member("app/run.py", "import helper\n"),
            member("app/helper.py"),
        ]
        finding = Built.finding("SUSPECT.TEST.001", "app/helper.py", "does a thing", Severity.HIGH)
        graded = Ceilings.image_start_ceiling([finding], units)  # type: ignore[list-item]
        assert [f.severity for f in graded] == [Severity.HIGH]
