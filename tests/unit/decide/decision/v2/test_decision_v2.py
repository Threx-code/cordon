"""`decision/v2`: a decision written as reason codes and typed parameters, never a sentence.

Every one of the 2,000 golden decisions is written as v2 and read back; a record with a free-text field anywhere in a reason, in
the explanation or at the top is refused, and so is a reason with a parameter the code does not have or a value outside its
type; a decision read back from a v1 record (no parameters) cannot be written as v2; `decision/v1` records already written are
still read; and the CLI's comment, the agent hook and the template give the same sentence."""

from __future__ import annotations

import copy
import json
import re
from dataclasses import replace
from functools import cache
from typing import Any

import pytest

from cordon_scanner.cloud.agent.cloud_decisions import CloudDecisions
from cordon_scanner.cloud.agent.device_runtime import DeviceRuntime
from cordon_scanner.cloud.agent.pr_comment import PrComment
from cordon_scanner.contracts.reason_templates import ReasonTemplates
from cordon_scanner.contracts.schemas import ContractSchemas
from cordon_scanner.decide.decision.bounds import Bounds
from cordon_scanner.decide.decision.decider import Decider
from cordon_scanner.decide.decision.evidence import ArtifactRef, Context, EvidenceSet
from cordon_scanner.decide.decision.legacy import LegacyBridge
from cordon_scanner.decide.decision.outcome import Decision, Explanation, Reason
from cordon_scanner.decide.decision.reason_params import ReasonParams
from cordon_scanner.decide.decision.records import DecisionError, Instants
from cordon_scanner.decide.decision.v2 import DecisionV2
from cordon_scanner.foundation.config.policy import Policy
from kits.decision_goldens import CASES_FILE, DecisionGoldens
from support import ROOT

GOLDEN = ROOT / "tests" / "unit" / "decide" / "decision" / "golden"


class Goldens:
    """The 2,000 decisions of the golden cases, decided once, as `Decision` records."""

    @staticmethod
    @cache
    def decisions() -> tuple[Decision, ...]:
        inputs = json.loads((GOLDEN / CASES_FILE).read_bytes())
        policies = [DecisionGoldens.compile(item["chain"]) for item in inputs["policies"]]
        found = []
        for policy_index, evidence_index, artifact_index, context_index, clock_index in inputs[
            "cases"
        ]:
            found.append(
                Decider.decide(
                    ArtifactRef.from_json(inputs["artifacts"][artifact_index]),
                    Context.from_json(inputs["contexts"][context_index]),
                    policies[policy_index],
                    EvidenceSet.from_json(inputs["evidence"][evidence_index]),
                    Instants.parse(inputs["clocks"][clock_index]),
                )
            )
        return tuple(found)

    @classmethod
    def one_with(cls, code: str) -> Decision:
        return next(
            item
            for item in cls.decisions()
            if code in item.reason_codes and len(item.explanation.reasons) < 20
        )


class TestEveryGoldenDecisionIsWrittenAsV2:
    def test_it_is_a_valid_v2_predicate_and_reads_back_to_the_same_decision(self) -> None:
        for decision in Goldens.decisions():
            predicate = DecisionV2.predicate(decision)
            read = DecisionV2.read(predicate)
            assert read.state == decision.state
            assert read.obligations == decision.obligations
            assert read.inputs_digest == decision.inputs_digest
            assert read.policy == decision.policy
            assert [item.code for item in read.explanation.reasons] == [
                item.code for item in DecisionV2.listed(decision)
            ]
            assert [item.params for item in read.explanation.reasons] == [
                item.params for item in DecisionV2.listed(decision)
            ]

    def test_it_carries_no_sentence_anywhere(self) -> None:
        for decision in Goldens.decisions():
            predicate = DecisionV2.predicate(decision)
            assert set(predicate["explanation"]) == {"reasons"}
            for reason in predicate["explanation"]["reasons"]:
                assert set(reason) == {"code", "params"}
                assert all(
                    not isinstance(value, str) or len(value) <= 128
                    for value in reason["params"].values()
                )

    def test_the_reasons_the_policy_gave_are_all_there_with_their_parameters(self) -> None:
        for decision in Goldens.decisions():
            assert all(item.params is not None for item in DecisionV2.listed(decision))

    def test_the_v1_bytes_of_the_decision_are_what_they_were(self) -> None:
        # the parameters are on the record, not in its v1 JSON: the golden digests of test_golden_decisions.py hold
        decision = Goldens.one_with("R400")
        assert "params" not in json.dumps(decision.to_json())


class TestARecordWithFreeTextIsRefused:
    @staticmethod
    def good() -> dict[str, Any]:
        return DecisionV2.predicate(Goldens.one_with("R400"))

    def test_the_good_one_is_read(self) -> None:
        assert DecisionV2.read(self.good()).state

    @pytest.mark.parametrize(
        "damage",
        [
            lambda p: p["explanation"]["reasons"][0].update(text="a sentence"),
            lambda p: p["explanation"]["reasons"][0].update(message="a sentence"),
            lambda p: p["explanation"]["reasons"][0].update(path="src/a.py"),
            lambda p: p["explanation"].update(summary="BLOCK: R400 something"),
            lambda p: p.update(note="free"),
            lambda p: p["explanation"]["reasons"][0]["params"].update(free="a sentence"),
            lambda p: p["explanation"]["reasons"][0]["params"].update(
                severity="a free sentence about it"
            ),
            lambda p: p["explanation"]["reasons"][0]["params"].update(
                policy_rule="has spaces and a sentence"
            ),
            lambda p: p["explanation"]["reasons"][0]["params"].update(rule_id="x" * 200),
            lambda p: p["explanation"]["reasons"][0].pop("params"),
            lambda p: p["explanation"]["reasons"].append(
                {"code": "R101", "params": {}, "text": "x"}
            ),
        ],
    )
    def test_any_free_text_field_or_value_is_refused(self, damage: Any) -> None:
        predicate = copy.deepcopy(self.good())
        damage(predicate)
        with pytest.raises(DecisionError, match="decision/v2"):
            DecisionV2.read(predicate)

    def test_a_reason_codes_list_that_disagrees_with_the_reasons_is_refused(self) -> None:
        predicate = copy.deepcopy(self.good())
        predicate["reason_codes"] = ["R101"]
        with pytest.raises(DecisionError, match="reason_codes"):
            DecisionV2.read(predicate)

    def test_a_decision_with_a_reason_that_has_no_parameters_cannot_be_written(self) -> None:
        read_back = Decision.from_json(
            Goldens.one_with("R400").to_json()
        )  # a v1 record: sentences, no parameters
        with pytest.raises(DecisionError, match="no free text"):
            DecisionV2.predicate(read_back)


class TestEveryShippedPolicyIdFitsTheGrammar:
    """The id of the policy a decision names is a scope in a closed alphabet (`decision-v2.json`): a policy whose id is outside it
    could not be signed as v2. The policies the scanner ships or builds itself are checked here; the ids of a tenant's own policies
    are the platform's to keep inside the same grammar."""

    @staticmethod
    def pattern() -> re.Pattern[str]:
        schema = ContractSchemas.load("decision-v2")
        return re.compile(schema["properties"]["policy"]["properties"]["id"]["pattern"])

    def test_the_strict_baseline_a_device_asks_before_it_holds_a_bundle(self) -> None:
        policy = DeviceRuntime.baseline("acme")
        assert self.pattern().fullmatch(policy.id) is not None

    def test_the_legacy_bridge_policy(self) -> None:
        policy = LegacyBridge.compiled(Policy())
        assert self.pattern().fullmatch(policy.id) is not None

    def test_every_golden_policy(self) -> None:
        for decision in Goldens.decisions():
            assert self.pattern().fullmatch(decision.policy.id) is not None

    @pytest.mark.parametrize(
        "name", ["default", "org:acme", "org:acme/team:pay", "cordon/strict-baseline", "a" * 100]
    )
    def test_ids_of_the_shapes_the_platform_uses_fit(self, name: str) -> None:
        assert self.pattern().fullmatch(name) is not None

    @pytest.mark.parametrize(
        "name", ["", "has space", "-lead", "a/", "/a", "a//b", "a" * 101, "a/" * 8 + "a", "é"]
    )
    def test_ids_outside_it_do_not(self, name: str) -> None:
        assert self.pattern().fullmatch(name) is None


class TestADecisionThatDoesNotFitTheContract:
    def test_a_policy_id_outside_the_grammar_cannot_be_written_as_v2(self) -> None:
        base = Goldens.one_with("R400")
        outside = replace(base, policy=replace(base.policy, id="has a space"))
        with pytest.raises(DecisionError, match="decision/v2"):
            DecisionV2.predicate(outside)


class TestTheSentencesOfAPredicate:
    def test_each_reason_reads_as_its_templates_sentence_in_order(self) -> None:
        decision = Goldens.one_with("R400")
        predicate = DecisionV2.predicate(decision)
        sentences = DecisionV2.sentences(predicate)
        assert sentences == [item.sentence for item in DecisionV2.listed(decision)]
        assert all(sentences)


class TestMoreThanAHundredReasons:
    def test_a_code_that_appears_only_past_the_hundredth_reason_is_still_signed(self) -> None:
        base = Goldens.one_with("R400")
        finding = next(item for item in base.explanation.reasons if item.code == "R400")
        revoked = Reason("R101", "the artifact was revoked", params=())
        reasons = (*(replace(finding, text=f"finding {n}") for n in range(150)), revoked)
        decision = replace(
            base,
            reason_codes=("R400", "R101"),
            explanation=Explanation(base.explanation.summary, Bounds.reasons(reasons)),
        )
        predicate = DecisionV2.predicate(decision)
        assert predicate["reason_codes"] == ["R400", "R101"]
        assert [item["code"] for item in predicate["explanation"]["reasons"]].count("R101") == 1
        assert len(predicate["explanation"]["reasons"]) == 100
        assert DecisionV2.read(predicate).reason_codes == ("R400", "R101")


class TestTheSameSentenceEverywhere:
    def test_a_reason_is_the_templates_sentence_before_and_after_it_is_signed_and_read(
        self,
    ) -> None:
        for decision in Goldens.decisions()[:400]:
            read = DecisionV2.read(DecisionV2.predicate(decision))
            for before, after in zip(
                DecisionV2.listed(decision), read.explanation.reasons, strict=True
            ):
                assert before.sentence == after.sentence == after.text
            assert decision.summary_line == read.summary_line == read.explanation.summary

    def test_the_comment_a_pull_request_gets_says_the_templates_words(self) -> None:
        decision = DecisionV2.read(DecisionV2.predicate(Goldens.one_with("R400")))
        comment = PrComment.render([("pkg:npm/x", decision)], "https://app.example.test")
        for item in decision.explanation.reasons[: PrComment.MAX_REASONS]:
            assert (
                PrComment.text(
                    ReasonTemplates.render(item.code, ReasonParams.as_dict(item.params or ()))
                )
                in comment
            )
        assert PrComment.text(decision.summary_line) in comment


class TestV1RecordsAreStillRead:
    def test_a_v1_predicate_is_read_as_before(self) -> None:
        decision = Goldens.one_with("R400")
        statement = {
            "predicateType": "https://cordonscan.com/decision/v1",
            "predicate": decision.to_json(),
            "subject": [{"name": "pkg:npm/x", "digest": {"sha256": "a" * 64}}],
        }
        read = CloudDecisions.decision(statement, _Artifact())
        assert read == decision
        assert all(item.params is None for item in read.explanation.reasons)
        assert read.summary_line == decision.explanation.summary

    def test_a_v2_predicate_is_read_through_the_same_door(self) -> None:
        decision = Goldens.one_with("R400")
        statement = {
            "predicateType": DecisionV2.PREDICATE,
            "predicate": DecisionV2.predicate(decision),
            "subject": [{"name": "pkg:npm/x", "digest": {"sha256": "a" * 64}}],
        }
        read = CloudDecisions.decision(statement, _Artifact())
        assert read.state == decision.state and all(
            item.params is not None for item in read.explanation.reasons
        )


class _Artifact:
    """What `CloudDecisions.decision` checks the statement's subject against."""

    subject_id = "pkg:npm/x"
    digest = "sha256:" + "a" * 64
