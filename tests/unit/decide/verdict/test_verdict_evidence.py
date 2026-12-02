"""The package verdict's own block in an area named in `evidence_areas` (`Verdict.decide`, `Ceilings.score_verdict`): a
score over the line blocks there only beside a suspicious or malicious finding at HIGH or above. A score carried by the
kind of package alone (its manifest, how much of it is code) names nothing a person can check, so it does not fail a
build in that area; every other area keeps the score-only block.

    findings ──► Verdict.decide ──► summary["evidence"] (only in an evidence area)
                                      └─► Ceilings.score_verdict: score >= line AND evidence ──► SUSPECT.VERDICT.MODEL.001
"""

from __future__ import annotations

import json
import math
from typing import Any
from unittest import mock

from cordon_scanner.decide.verdict import Verdict, VerdictModel
from cordon_scanner.engine.pipeline.ceilings import Ceilings
from cordon_scanner.foundation.models import (
    Category,
    Confidence,
    Evidence,
    EvidenceKind,
    Explanation,
    Finding,
    Location,
    RedactionMode,
    RiskScore,
    Severity,
)


class EvidenceKit:
    LINE = 0.5

    @staticmethod
    def finding(rule_id: str, category: Category, severity: Severity) -> Finding:
        return Finding(
            rule_id=rule_id,
            category=category,
            severity=severity,
            confidence=Confidence.HIGH,
            message="m.",
            location=Location(path="index.js"),
            evidence=Evidence(
                kind=EvidenceKind.SNIPPET,
                match_hash=Evidence.hash_bytes(b"x"),
                redaction=RedactionMode.MASKED,
            ),
            remediation="",
            explanation=Explanation(summary="", matched_rule=rule_id),
            risk=RiskScore(value=50, base=50, confidence_multiplier=1.0),
            detector="t",
        )

    @staticmethod
    def model(evidence_areas: list[str]) -> dict[str, Any]:
        # No trees: every package scores the baseline, 0.9, over every line.
        return {
            "format": VerdictModel.FORMAT,
            "features": [],
            "baseline": math.log(0.9 / 0.1),
            "trees": [],
            "areas": {"npm": EvidenceKit.LINE, Verdict.FALLBACK: EvidenceKit.LINE},
            "lift_areas": [],
            "floor": [],
            "keep": [],
            "evidence_areas": evidence_areas,
        }

    @staticmethod
    def blocked_by_score(findings: list[Finding], evidence_areas: list[str]) -> bool:
        manifest = json.dumps({"name": "left-pad", "version": "1.0.0"}).encode()
        # The area is decided upstream (`Verdict.area`); the rule under test is what an area's name does.
        with (
            mock.patch.object(VerdictModel, "load", return_value=EvidenceKit.model(evidence_areas)),
            mock.patch.object(Verdict, "area", return_value="npm"),
        ):
            graded, summary = Verdict.decide(
                findings,
                [("package.json", len(manifest)), ("index.js", 200)],
                {"package.json": manifest},
            )
        assert summary["area"] == "npm"
        assert summary["score"] >= summary["block"]
        Ceilings.score_verdict(summary["score"], summary["block"], summary, graded)
        return Verdict.RULE in {f.rule_id for f in graded}


class TestAnEvidenceArea:
    def test_a_score_beside_a_high_suspicious_finding_blocks(self) -> None:
        found = [
            EvidenceKit.finding(
                "SUSPECT.OBFUSCATION.PACKED.001", Category.SUSPICIOUS, Severity.HIGH
            )
        ]
        assert EvidenceKit.blocked_by_score(found, ["npm"])

    def test_a_score_beside_only_medium_findings_does_not(self) -> None:
        found = [
            EvidenceKit.finding("SUSPECT.INSTALL.SCRIPT.001", Category.SUSPICIOUS, Severity.MEDIUM)
        ]
        assert not EvidenceKit.blocked_by_score(found, ["npm"])

    def test_a_known_vulnerable_dependency_is_not_evidence(self) -> None:
        found = [
            EvidenceKit.finding("SUSPECT.INSTALL.SCRIPT.001", Category.SUSPICIOUS, Severity.MEDIUM),
            EvidenceKit.finding(
                "VULNERABLE.DEPENDENCY.KNOWN.001", Category.VULNERABLE, Severity.HIGH
            ),
        ]
        assert not EvidenceKit.blocked_by_score(found, ["npm"])


class TestEveryOtherArea:
    def test_keeps_the_score_only_block(self) -> None:
        found = [
            EvidenceKit.finding("SUSPECT.INSTALL.SCRIPT.001", Category.SUSPICIOUS, Severity.MEDIUM)
        ]
        assert EvidenceKit.blocked_by_score(found, [])
