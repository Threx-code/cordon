"""Conformance vectors for the reason templates: what a second implementation must decide the same way.

`data/reason-vectors-v1.json` lists, for a reason (a code and its parameters) the places it breaks the contract and, when it
does not, the sentence it reads as; and, for a whole `decision/v2` predicate, the places it breaks the contract and the one
line (summary) it reads as. An implementation in another language (the console, the backend) reads the templates file and
this one, and checks that its own validator and renderer give the same locations and the same sentences for every vector.

A location is where the contract is broken, not a message: `R400.severity` (a parameter), `R400` (the code's shape or the
code itself), `reasons` (the list), `reasons[1].text` (a key a reason must not have), `reasons[0].R400.severity`, `reason_codes`.
"""

from __future__ import annotations

from typing import Any, Final

from cordon_scanner.contracts.digests import ArtifactDigests
from cordon_scanner.contracts.reason_templates import MAX_REASONS, Param, ReasonTemplates

#: One right value for each `id` parameter, by name.
EXAMPLE_IDS: Final = {
    "advisory_id": "MAL-2026-1234",
    "rule_id": "MALWARE.DROPPER.001",
    "policy_rule": "block-malware",
    "source": "osv",
    "evidence": "sbom",
    "ecosystem": "npm",
    "approval_id": "appr-1",
    "exception_id": "exc-1",
}
DIGEST: Final = ArtifactDigests.of_bytes(b"a path")


class ReasonVectors:
    @staticmethod
    def good(param: Param) -> Any:
        """A value that is right for the parameter."""
        if param.kind == "enum":
            return param.values[0]
        if param.kind == "int":
            return param.low
        if param.kind == "digest":
            return DIGEST
        if param.kind == "id":
            return EXAMPLE_IDS[param.name]
        return ["block-malware", "other-rule"][: param.max_items]

    @staticmethod
    def bad(param: Param) -> list[Any]:
        """Values that are wrong for the parameter, each in a different way."""
        if param.kind == "enum":
            return ["not-a-value", 3, None]
        if param.kind == "int":
            return [param.low - 1, param.high + 1, "3", True, 1.5]
        if param.kind == "digest":
            return ["sha256:abc", "path/to/file", 5]
        if param.kind == "id":
            return ["has space", "", "x" * (param.max_length + 1), "a/../b\n", 7]
        return [[], "one", ["has space"], ["ok"] * (param.max_items + 1)]

    @classmethod
    def reasons(cls) -> list[dict[str, Any]]:
        """One vector per accepted shape of every code, and one per wrong value of every parameter."""
        out: list[dict[str, Any]] = []
        for entry in ReasonTemplates.ALL:
            for variant in entry.variants:
                for names in (variant.requires, (*variant.requires, *variant.optional)):
                    params = {name: cls.good(entry.param(name)) for name in names}  # type: ignore[arg-type]
                    if any(item["code"] == entry.code and item["params"] == params for item in out):
                        continue
                    out.append(cls._reason(entry.code, params))
                for param in entry.params:
                    if param.name not in (*variant.requires, *variant.optional):
                        continue
                    base = {name: cls.good(entry.param(name)) for name in variant.requires}  # type: ignore[arg-type]
                    for value in cls.bad(param):
                        out.append(cls._reason(entry.code, {**base, param.name: value}))
            out.append(cls._reason(entry.code, {"note": "free text"}))
        out.append(cls._reason("R999", {}))
        out.append(cls._reason("R400", {}))
        out.append(cls._reason("R101", {f"p{n}": 1 for n in range(9)}))
        return out

    @staticmethod
    def _reason(code: str, params: dict[str, Any]) -> dict[str, Any]:
        locations = ReasonTemplates.locations(code, params)
        return {
            "code": code,
            "params": params,
            "locations": locations,
            "sentence": None if locations else ReasonTemplates.render(code, params),
        }

    @classmethod
    def records(cls) -> list[dict[str, Any]]:
        """Whole predicates: the rules between the reasons and the decision's codes, the bound, and the summary."""
        out = []
        for name, predicate in [*cls.record_cases_that_fit(), *cls.record_cases_that_break()]:
            locations = ReasonTemplates.record_errors(predicate)
            first = (
                predicate["explanation"]["reasons"][0]
                if predicate["explanation"]["reasons"]
                else None
            )
            summary = (
                ReasonTemplates.summary(predicate["state"], first["code"], first["params"])
                if not locations and first is not None
                else None
            )
            out.append(
                {"name": name, "predicate": predicate, "locations": locations, "summary": summary}
            )
        return out

    @staticmethod
    def finding_and_revoked() -> tuple[dict[str, Any], dict[str, Any]]:
        finding: dict[str, Any] = {
            "code": "R400",
            "params": {
                "policy_rule": "block-malware",
                "rule_id": "MALWARE.DROPPER.001",
                "severity": "critical",
                "confidence": "high",
            },
        }
        return finding, {"code": "R101", "params": {}}

    @classmethod
    def record_cases_that_fit(cls) -> list[tuple[str, dict[str, Any]]]:
        """Reason lists that are well formed or that disagree with `reason_codes`."""
        finding, revoked = cls.finding_and_revoked()
        return [
            (
                "one reason",
                {"state": "BLOCK", "reason_codes": ["R400"], "explanation": {"reasons": [finding]}},
            ),
            (
                "the same code twice with different parameters",
                {
                    "state": "BLOCK",
                    "reason_codes": ["R400"],
                    "explanation": {
                        "reasons": [
                            finding,
                            {
                                "code": "R400",
                                "params": {**finding["params"], "rule_id": "MALWARE.OTHER.001"},
                            },
                        ]
                    },
                },
            ),
            (
                "two codes, the first reason gives the summary",
                {
                    "state": "BLOCK",
                    "reason_codes": ["R101", "R400"],
                    "explanation": {"reasons": [revoked, finding]},
                },
            ),
            (
                "reason_codes lists a code no reason has",
                {
                    "state": "BLOCK",
                    "reason_codes": ["R101", "R400"],
                    "explanation": {"reasons": [finding]},
                },
            ),
            (
                "a reason's code is missing from reason_codes",
                {
                    "state": "BLOCK",
                    "reason_codes": ["R400"],
                    "explanation": {"reasons": [revoked, finding]},
                },
            ),
        ]

    @classmethod
    def record_cases_that_break(cls) -> list[tuple[str, dict[str, Any]]]:
        """Records that break the contract in one place each, and the bound."""
        _, revoked = cls.finding_and_revoked()
        return [
            (
                "a reason with a sentence",
                {
                    "state": "BLOCK",
                    "reason_codes": ["R101"],
                    "explanation": {"reasons": [{**revoked, "text": "revoked"}]},
                },
            ),
            (
                "a reason with no params",
                {
                    "state": "BLOCK",
                    "reason_codes": ["R101"],
                    "explanation": {"reasons": [{"code": "R101"}]},
                },
            ),
            (
                "no reasons",
                {"state": "BLOCK", "reason_codes": ["R101"], "explanation": {"reasons": []}},
            ),
            (
                "one reason too many",
                {
                    "state": "BLOCK",
                    "reason_codes": ["R101"],
                    "explanation": {"reasons": [revoked] * (MAX_REASONS + 1)},
                },
            ),
            (
                "the bound exactly",
                {
                    "state": "BLOCK",
                    "reason_codes": ["R101"],
                    "explanation": {"reasons": [revoked] * MAX_REASONS},
                },
            ),
            (
                "a wrong parameter in the second reason",
                {
                    "state": "BLOCK",
                    "reason_codes": ["R101", "R400"],
                    "explanation": {
                        "reasons": [
                            revoked,
                            {"code": "R400", "params": {"policy_rule": "has space"}},
                        ]
                    },
                },
            ),
            (
                "a v1 explanation",
                {
                    "state": "BLOCK",
                    "reason_codes": ["R101"],
                    "explanation": {
                        "summary": "blocked",
                        "reasons": [{"code": "R101", "text": "revoked"}],
                    },
                },
            ),
        ]

    @classmethod
    def as_json(cls) -> dict[str, Any]:
        return {"vectors_version": 1, "reasons": cls.reasons(), "records": cls.records()}


__all__ = ["ReasonVectors"]
