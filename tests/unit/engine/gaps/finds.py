"""A finding and a cache key the gap tests share."""

from __future__ import annotations

from cordon_scanner.foundation.models import (
    Category,
    Confidence,
    Evidence,
    EvidenceKind,
    Explanation,
    Finding,
    Location,
    RedactionMode,
    RiskFactor,
    RiskScore,
    Severity,
)

BASE_KEY = {
    "content_hash": "aaa",
    "rulepack_hash": "bbb",
    "config_hash": "ccc",
    "detector_signature": "ddd",
    "path": "src/app.py",
    "in_install_hook": False,
    "language": "python",
}


class CacheHelpers:
    """Findings for the cache tests."""

    @staticmethod
    def make_finding(rule_id: str = "TEST.RULE.001") -> Finding:
        return Finding(
            rule_id=rule_id,
            category=Category.SUSPICIOUS,
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            message="something",
            location=Location(
                path="src/app.py", line=4, column=2, byte_start=10, byte_end=20
            ),
            evidence=Evidence(
                kind=EvidenceKind.SNIPPET,
                match_hash=Evidence.hash_bytes(b"x"),
                redaction=RedactionMode.MASKED,
                snippet="payload",
                span=(10, 20),
                metadata=(("k", "v"),),
            ),
            remediation="fix it",
            explanation=Explanation(
                summary="because",
                matched_rule=rule_id,
                contributing=("A@1",),
                escalations=("runs at install time",),
            ),
            risk=RiskScore(
                value=72,
                base=70,
                confidence_multiplier=0.75,
                factors=(RiskFactor("install_time", 15, "runs during install"),),
            ),
            detector="test",
            references=("https://example.invalid/r",),
        )
