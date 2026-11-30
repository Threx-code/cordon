"""A decision as `decision/v2` writes it: reason codes and typed parameters, never a sentence.

`Decision.to_json()` is the `decision/v1` predicate, which carries a summary and a text for each reason. The v2 predicate keeps
everything else (state, obligations, inputs digest, policy, context, clock bucket, relaxations) and replaces the explanation
with `{"reasons": [{"code", "params"}]}`: what the code's template (`contracts/data/reason-templates-v1.json`) turns into the
same sentence in the CLI, the console and a customer's pipeline. A reason with no parameters recorded (one read back from a v1
record) cannot be written as v2: the record is refused, never given a free-text field.

The predicate is checked before it is returned, against the schema and against the templates, so a decision that does not fit
the contract is an error here and not a record somebody else has to refuse.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, ClassVar

from cordon_scanner.contracts.reason_templates import ReasonTemplates
from cordon_scanner.contracts.schema_check import SchemaChecker
from cordon_scanner.contracts.schemas import ContractSchemas
from cordon_scanner.decide.decision.bounds import Bounds
from cordon_scanner.decide.decision.outcome import Decision, Explanation, Reason
from cordon_scanner.decide.decision.reason_params import ReasonParams
from cordon_scanner.decide.decision.records import DecisionError


class DecisionV2:
    PREDICATE: ClassVar[str] = "https://cordonscan.com/decision/v2"
    #: The keys of the v1 predicate that v2 does not carry as they are.
    REPLACED: ClassVar[tuple[str, ...]] = ("explanation", "reason_codes")

    @classmethod
    def listed(cls, decision: Decision) -> tuple[Reason, ...]:
        """The reasons a v2 record lists: all of them, without the marker that counts the reasons cut past the limit."""
        return tuple(item for item in decision.explanation.reasons if not Bounds.is_marker(item))

    @classmethod
    def predicate(cls, decision: Decision) -> dict[str, Any]:
        reasons = []
        for item in cls.listed(decision):
            if item.params is None:
                raise DecisionError(
                    f"Reason {item.code}: it has no parameters, so it cannot be written as decision/v2 (no free text)"
                )
            reasons.append({"code": item.code, "params": ReasonParams.as_dict(item.params)})
        written = {item["code"] for item in reasons}
        out = {key: value for key, value in decision.to_json().items() if key not in cls.REPLACED}
        out["reason_codes"] = [code for code in decision.reason_codes if code in written]
        out["explanation"] = {"reasons": reasons}
        problems = ReasonTemplates.record_errors(out) + SchemaChecker.errors(
            ContractSchemas.load("decision-v2"), out
        )
        if problems:
            raise DecisionError("decision/v2: " + "; ".join(sorted(set(problems))))
        return out

    @classmethod
    def read(cls, predicate: Any) -> Decision:
        """The decision a v2 predicate records, its reasons carrying their parameters and the sentence the template gives them.

        The predicate is checked against the schema and the templates first: a record with a free-text field, a parameter the
        code does not have or a reason list that disagrees with `reason_codes` is refused, naming where."""
        problems = ReasonTemplates.record_errors(predicate)
        if isinstance(predicate, dict):
            problems += SchemaChecker.errors(ContractSchemas.load("decision-v2"), predicate)
        if problems:
            raise DecisionError("decision/v2: " + "; ".join(sorted(set(problems))))
        reasons = predicate["explanation"]["reasons"]
        first = reasons[0]
        shaped = dict(predicate)
        shaped["explanation"] = {
            "summary": ReasonTemplates.summary(predicate["state"], first["code"], first["params"]),
            "reasons": [
                {"code": item["code"], "text": ReasonTemplates.render(item["code"], item["params"])}
                for item in reasons
            ],
        }
        decision = Decision.from_json(shaped)
        carried = tuple(
            replace(item, params=ReasonParams.of(**given["params"]))
            for item, given in zip(decision.explanation.reasons, reasons, strict=True)
        )
        return replace(decision, explanation=Explanation(decision.explanation.summary, carried))

    @classmethod
    def sentences(cls, predicate: dict[str, Any]) -> list[str]:
        """The sentence of each reason of a v2 predicate, from the templates: the same text wherever it is rendered."""
        return [
            ReasonTemplates.render(item["code"], item["params"])
            for item in predicate["explanation"]["reasons"]
        ]
