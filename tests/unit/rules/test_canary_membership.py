"""Who is in a pack's canary: the install's place for a pack, fixed vectors the backend checks too, and what keeps an install out."""

from __future__ import annotations

import json
from typing import Any

import pytest

from cordon_scanner.rules.canary import CanaryContext, CanaryMembership
from support import ROOT

VECTORS = json.loads(
    (ROOT / "tests" / "unit" / "rules" / "canary_vectors.json").read_text(encoding="utf-8")
)["vectors"]


class Entries:
    @staticmethod
    def of(share: Any = 0.05, salt: Any = "cdi-file-exfil") -> dict[str, Any]:
        return {
            "file": "rulepack-x.yaml",
            "enforcement": "shadow",
            "canary": {"share": share, "salt": salt},
        }


class TestTheFixedVectors:
    """The same file is read by the platform's tests: the two sides compute one number from the same two strings."""

    def test_there_are_members_and_non_members_for_each_pack(self) -> None:
        for salt in {v["salt"] for v in VECTORS}:
            own = [v["member_at_5_percent"] for v in VECTORS if v["salt"] == salt]
            assert any(own) and not all(own)

    @pytest.mark.parametrize("vector", VECTORS, ids=lambda v: f"{v['salt']}/{v['tenant']}")
    def test_the_place_is_the_recorded_one_and_the_membership_follows(
        self, vector: dict[str, Any]
    ) -> None:
        assert CanaryMembership.position(vector["salt"], vector["tenant"]) == float(
            vector["position"]
        )
        context = CanaryContext(vector["tenant"], opted_in=True, pins_rule_packs=False)
        assert (
            CanaryMembership.member(Entries.of(0.05, vector["salt"]), context)
            is vector["member_at_5_percent"]
        )


class TestWhatKeepsAnInstallOut:
    MEMBER = next(v for v in VECTORS if v["member_at_5_percent"])

    def context(self, **over: Any) -> CanaryContext:
        return CanaryContext(
            **{
                "tenant_id": self.MEMBER["tenant"],
                "opted_in": True,
                "pins_rule_packs": False,
                **over,
            }
        )

    def entry(self) -> dict[str, Any]:
        return Entries.of(0.05, self.MEMBER["salt"])

    def test_the_member_is_in(self) -> None:
        assert CanaryMembership.member(self.entry(), self.context())

    @pytest.mark.parametrize(
        "over", [{"opted_in": False}, {"pins_rule_packs": True}, {"tenant_id": ""}]
    )
    def test_an_install_that_did_not_opt_in_pins_its_packs_or_is_told_no_tenant_is_never_in(
        self, over: dict[str, Any]
    ) -> None:
        assert not CanaryMembership.member(self.entry(), self.context(**over))

    @pytest.mark.parametrize(
        "bad",
        [
            None,
            {},
            {"share": 0, "salt": "x"},
            {"share": 1.5, "salt": "x"},
            {"share": True, "salt": "x"},
            {"share": "0.05", "salt": "x"},
            {"share": float("nan"), "salt": "x"},
            {"share": 0.05, "salt": ""},
            {"share": 0.05},
            "5%",
        ],
    )
    def test_a_canary_field_that_is_malformed_names_nobody(self, bad: Any) -> None:
        assert CanaryMembership.entry({"canary": bad}) is None
        assert not CanaryMembership.member({"canary": bad}, self.context())

    def test_an_entry_with_no_canary_names_nobody(self) -> None:
        assert not CanaryMembership.member({"file": "rulepack-x.yaml"}, self.context())

    def test_a_share_of_one_takes_every_opted_in_install(self) -> None:
        assert CanaryMembership.member(Entries.of(1.0), self.context(tenant_id="anyone"))

    def test_about_five_percent_of_many_tenants_are_in(self) -> None:
        inside = sum(
            CanaryMembership.position("pack-a", f"tenant-{i}") < 0.05 for i in range(20_000)
        )
        assert 0.04 < inside / 20_000 < 0.06


class TestWhatTheInstallIsToldBy:
    def test_the_environment_names_the_tenant_the_opt_in_and_the_pin(self) -> None:
        context = CanaryContext.current(
            {"CORDON_CANARY": "1", "CORDON_CANARY_TENANT": "acme-1", "CORDON_PIN_RULE_PACKS": "1"}
        )
        assert context == CanaryContext("acme-1", opted_in=True, pins_rule_packs=True)

    def test_an_install_told_nothing_is_in_no_canary(self) -> None:
        assert CanaryContext.current({}) == CanaryContext("", opted_in=False, pins_rule_packs=False)

    @pytest.mark.parametrize("tenant", ["", " ", "a b", "-x", "x" * 129, "a\nb"])
    def test_a_tenant_id_of_no_plain_shape_is_not_taken(self, tenant: str) -> None:
        assert (
            CanaryContext.current({"CORDON_CANARY": "1", "CORDON_CANARY_TENANT": tenant}).tenant_id
            == ""
        )

    def test_only_one_turns_a_switch_on(self) -> None:
        assert not CanaryContext.current({"CORDON_CANARY": "true"}).opted_in
