"""Every kind of candidate the factory knows is produced once, goes through the gate's decision, and a rejection is recorded with its reason."""

from __future__ import annotations

from typing import Any

import pytest
from bench.cdi.candidate import _KINDS, CandidateFactory, FactoryRejection
from bench.cdi.test_cdi_skeleton import Build

DIGEST = "sha256:aa"
EMITS = {"rule": "SUSPECT.CODE.ENVGATE.001", "severity": "MEDIUM"}


class Kinds:
    @staticmethod
    def one_of_each() -> dict[str, dict[str, Any]]:
        misses, manifests = [Build.miss()], Build.manifests("train")
        return {
            "rule": CandidateFactory.file_exfil_candidate(misses, DIGEST, manifests),
            "signal_combination": CandidateFactory.signal_combination_candidate(
                misses,
                ("code.env-gate.sensitive", "code.network.send"),
                EMITS,
                {"surface": "package"},
                DIGEST,
                manifests,
            ),
            "feature": CandidateFactory.feature_candidate(
                misses, "has_stub_dropper", "code", DIGEST, manifests
            ),
            "model_update": CandidateFactory.model_update_candidate(
                misses, "sha256:" + "b" * 64, ["dev-a", "dev-b"], DIGEST, manifests
            ),
            "ecosystem_logic": CandidateFactory.ecosystem_logic_candidate(
                misses, "npm", "code.lifecycle.fetch", EMITS, DIGEST, manifests
            ),
        }

    @staticmethod
    def decision(candidate: dict[str, Any], outcome: str) -> dict[str, Any]:
        gates = {"adversarial": {"result": "fail", "reason": "lost its catch under a rename"}}
        return {
            "candidate_id": candidate["candidate_id"],
            "outcome": outcome,
            "gates": gates if outcome == "reject" else {},
        }


class TestEveryKind:
    def test_each_kind_the_factory_knows_is_produced(self) -> None:
        made = Kinds.one_of_each()
        assert set(made) == set(_KINDS)
        assert {kind: c["kind"] for kind, c in made.items()} == {k: k for k in _KINDS}

    def test_a_kind_is_a_proposal_in_its_lane_and_never_code(self) -> None:
        for kind, candidate in Kinds.one_of_each().items():
            lane = "model" if kind in ("feature", "model_update") else "rule_pack"
            assert (candidate["lane"], candidate["status"]) == (lane, "proposed")

    def test_the_gate_passing_a_candidate_leaves_it_proposed(self) -> None:
        for candidate in Kinds.one_of_each().values():
            judged = CandidateFactory.judged(candidate, Kinds.decision(candidate, "pass"))
            assert judged["status"] == "proposed"

    def test_the_gate_rejecting_a_candidate_records_the_reason(self) -> None:
        for candidate in Kinds.one_of_each().values():
            judged = CandidateFactory.judged(candidate, Kinds.decision(candidate, "reject"))
            assert judged["status"] == "rejected"
            assert "lost its catch under a rename" in judged["rejection_reason"]


class TestWhatEachKindRefuses:
    def test_one_signal_is_not_a_combination(self) -> None:
        with pytest.raises(FactoryRejection, match="two distinct"):
            CandidateFactory.signal_combination_candidate(
                [Build.miss()], ("a", "a"), EMITS, {}, DIGEST, Build.manifests("train")
            )

    def test_an_ecosystem_the_registry_does_not_list_is_refused(self) -> None:
        with pytest.raises(FactoryRejection, match="registry"):
            CandidateFactory.ecosystem_logic_candidate(
                [Build.miss()], "nowhere", "sig", EMITS, DIGEST, Build.manifests("train")
            )

    @pytest.mark.parametrize(("name", "slot"), [("", "code"), ("has space", "code"), ("x", "")])
    def test_a_feature_needs_a_plain_name_and_a_slot(self, name: str, slot: str) -> None:
        with pytest.raises(FactoryRejection):
            CandidateFactory.feature_candidate(
                [Build.miss()], name, slot, DIGEST, Build.manifests("train")
            )

    @pytest.mark.parametrize(("base", "datasets"), [("", ["d"]), ("sha256:aa", [])])
    def test_a_model_update_names_its_model_and_its_datasets(
        self, base: str, datasets: list[str]
    ) -> None:
        with pytest.raises(FactoryRejection):
            CandidateFactory.model_update_candidate(
                [Build.miss()], base, datasets, DIGEST, Build.manifests("train")
            )

    def test_a_combination_from_held_out_misses_is_refused_like_any_candidate(self) -> None:
        with pytest.raises(FactoryRejection, match="split"):
            CandidateFactory.signal_combination_candidate(
                [Build.miss()], ("a", "b"), EMITS, {}, DIGEST, Build.manifests("held")
            )
