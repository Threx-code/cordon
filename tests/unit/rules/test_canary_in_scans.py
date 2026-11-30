"""A pack in its canary: shadow for everyone but the install the canary names, which enforces it and counts what it did."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from kits.bundle_kit import T0
from kits.delivered_sets import GOOD, Isolated, Sets

from cordon_scanner.cloud.agent.canary_counts import KIND, CanaryCounts
from cordon_scanner.cloud.local_store import LocalStore
from cordon_scanner.intel.malware.feed_rules import FeedRules
from cordon_scanner.rules.canary import CanaryContext, CanaryMembership
from cordon_scanner.rules.feed_packs import FeedPacks
from cordon_scanner.rules.loader import RuleLoader
from support import ROOT

VECTORS = json.loads(
    (ROOT / "tests" / "unit" / "rules" / "canary_vectors.json").read_text(encoding="utf-8")
)["vectors"]
IN = next(v for v in VECTORS if v["member_at_5_percent"] and v["salt"] == "pack-a")
OUT = next(v for v in VECTORS if not v["member_at_5_percent"] and v["salt"] == "pack-a")


class Delivered:
    @staticmethod
    def install(enforcement: str = "shadow", canary: Any = "default") -> None:
        field = {"share": 0.05, "salt": "pack-a"} if canary == "default" else canary
        index: dict[str, Any] = {
            "file": "rulepack-pack-a.yaml",
            "enforcement": enforcement,
            "candidate_id": "cand:pack-a",
        }
        if field is not None:
            index["canary"] = field
        files = {
            "rulepack-pack-a.yaml": Sets.pack("pack-a", GOOD).encode(),
            "rulepacks.json": json.dumps(
                {"packs": [index], "disabled_rules": [], "tombstones": []}
            ).encode(),
        }
        FeedRules.install(Sets.archive(files))

    @staticmethod
    def tell(
        monkeypatch: pytest.MonkeyPatch, tenant: str, *, opted_in: bool = True, pins: bool = False
    ) -> None:
        monkeypatch.setenv("CORDON_CANARY_TENANT", tenant)
        for name, on in (("CORDON_CANARY", opted_in), ("CORDON_PIN_RULE_PACKS", pins)):
            if on:
                monkeypatch.setenv(name, "1")
            else:
                monkeypatch.delenv(name, raising=False)

    @staticmethod
    def ids(packs) -> set[str]:
        return {c.rule.id for p in packs for c in p.rules}


class TestWhatEachInstallDoes(Isolated):
    def test_a_member_enforces_the_pack_as_a_blocking_one(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Delivered.install()
        Delivered.tell(monkeypatch, IN["tenant"])
        (pack,) = FeedPacks.packs(RuleLoader(), set(), shadow=False)
        assert not pack.id.startswith("shadow:") and Delivered.ids([pack]) == {GOOD}
        assert all(c.rule.severity.name != "LOW" for c in pack.rules)

    def test_an_install_the_canary_does_not_name_loads_nothing_of_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Delivered.install()
        Delivered.tell(monkeypatch, OUT["tenant"])
        assert FeedPacks.packs(RuleLoader(), set(), shadow=False) == ()

    @pytest.mark.parametrize("over", [{"opted_in": False}, {"pins": True}])
    def test_a_member_that_did_not_opt_in_or_pins_its_packs_loads_nothing_of_it(
        self, monkeypatch: pytest.MonkeyPatch, over: dict[str, bool]
    ) -> None:
        Delivered.install()
        Delivered.tell(monkeypatch, IN["tenant"], **over)
        assert FeedPacks.packs(RuleLoader(), set(), shadow=False) == ()

    def test_the_analyser_fleet_keeps_reporting_it_as_shadow_whatever_the_canary_says(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Delivered.install()
        Delivered.tell(monkeypatch, IN["tenant"])
        (pack,) = FeedPacks.packs(RuleLoader(), set(), shadow=True)
        assert pack.id.startswith("shadow:")

    def test_a_pack_with_no_canary_field_stays_shadow_for_a_member(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Delivered.install(canary=None)
        Delivered.tell(monkeypatch, IN["tenant"])
        assert FeedPacks.packs(RuleLoader(), set(), shadow=False) == ()

    def test_a_blocking_pack_is_unchanged_by_a_canary_field(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Delivered.install(enforcement="block")
        Delivered.tell(monkeypatch, OUT["tenant"])
        assert Delivered.ids(FeedPacks.packs(RuleLoader(), set(), shadow=False)) == {GOOD}

    def test_the_membership_the_install_acts_on_is_the_one_of_the_vectors(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Delivered.install()
        for vector in (v for v in VECTORS if v["salt"] == "pack-a"):
            Delivered.tell(monkeypatch, vector["tenant"])
            loaded = bool(FeedPacks.packs(RuleLoader(), set(), shadow=False))
            assert loaded is vector["member_at_5_percent"], vector["tenant"]
            assert (
                CanaryMembership.member(
                    {"canary": {"share": 0.05, "salt": "pack-a"}}, CanaryContext.current()
                )
                is loaded
            )


class TestWhatTheInstallCounts(Isolated):
    def test_a_member_names_the_canary_packs_it_enforces_with_their_rules(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Delivered.install()
        Delivered.tell(monkeypatch, IN["tenant"])
        assert FeedPacks.canary(RuleLoader(), set(), shadow=False) == {
            "cand:pack-a": frozenset({GOOD})
        }

    def test_a_non_member_and_the_fleet_enforce_no_canary(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Delivered.install()
        Delivered.tell(monkeypatch, OUT["tenant"])
        assert FeedPacks.canary(RuleLoader(), set(), shadow=False) == {}
        Delivered.tell(monkeypatch, IN["tenant"])
        assert FeedPacks.canary(RuleLoader(), set(), shadow=True) == {}

    def test_scans_and_blocks_are_counted_for_each_pack_in_force_and_reported_once(
        self, tmp_path: Path
    ) -> None:
        store = LocalStore(tmp_path)
        counts = CanaryCounts(store)
        force = {"cand:a": frozenset({"R1"}), "cand:b": frozenset({"R2"})}
        counts.record(T0, force, ["R1"])
        counts.record(T0 + timedelta(minutes=1), force, [])
        counts.record(T0 + timedelta(minutes=2), force, ["R1", "R2"])
        assert counts.report(T0 + timedelta(minutes=3)) == 2
        sent = {
            json.loads(p.body)["candidate_id"]: json.loads(p.body)
            for p in store.pending()
            if p.kind == KIND
        }
        assert (sent["cand:a"]["scans"], sent["cand:a"]["blocks"]) == (3, 2)
        assert (sent["cand:b"]["scans"], sent["cand:b"]["blocks"]) == (3, 1)
        assert set(sent["cand:a"]) == {"candidate_id", "scans", "blocks", "at"}
        assert counts.report(T0 + timedelta(minutes=4)) == 0, "the counts start again from zero"

    def test_a_count_the_full_outbox_refused_is_kept_for_the_next_report(
        self, tmp_path: Path
    ) -> None:
        store = LocalStore(tmp_path, max_pending=1)
        store.enqueue("other", b"fills the outbox")
        counts = CanaryCounts(store)
        counts.record(T0, {"cand:a": frozenset({"R1"})}, ["R1"])
        assert counts.report(T0) == 0
        assert [p.kind for p in store.pending()] == ["other"]
        store2 = LocalStore(tmp_path, max_pending=5)
        assert CanaryCounts(store2).report(T0) == 1

    def test_a_scan_with_no_canary_in_force_keeps_nothing(self, tmp_path: Path) -> None:
        counts = CanaryCounts(LocalStore(tmp_path))
        counts.record(T0, {}, ["R1"])
        assert counts.report(T0) == 0


class TestACountStoreThatIsNotOurs(Isolated):
    @pytest.mark.parametrize(
        "stored",
        [b"not json", b"[1, 2]", b'{"cand:a": "text"}', b'{"cand:a": {"scans": 0, "blocks": 0}}'],
    )
    def test_what_is_not_a_table_of_counts_is_read_as_none_and_reports_nothing(
        self, tmp_path: Path, stored: bytes
    ) -> None:
        store = LocalStore(tmp_path)
        store.put_blob("canary", "counts", stored, T0.isoformat())
        assert CanaryCounts(store).report(T0) == 0
        assert not [p for p in store.pending() if p.kind == KIND]

    def test_counting_goes_on_from_a_store_that_was_damaged(self, tmp_path: Path) -> None:
        store = LocalStore(tmp_path)
        store.put_blob("canary", "counts", b"not json", T0.isoformat())
        counts = CanaryCounts(store)
        counts.record(T0, {"cand:a": frozenset({"R1"})}, ["R1"])
        assert counts.report(T0) == 1
