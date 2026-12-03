"""An install counts its scans, reports them, and is told its workspace by the platform instead of by hand."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.agent.canary_counts import KIND, PATH, CanaryCounts
from cordon_scanner.cloud.agent.canary_settings import CanarySettings
from cordon_scanner.cloud.agent.report_queue import ReportQueue
from cordon_scanner.cloud.agent.rule_breaker import RuleBreaker
from cordon_scanner.cloud.local_store import LocalStore, Pending
from cordon_scanner.decide.decision.evidence import EvidenceSet, FindingFact
from cordon_scanner.rules.canary import CanaryContext
from kits.bundle_kit import T0, Kit, Platform, Things
from kits.canary_kit import IN, OUT, Delivered
from kits.delivered_sets import GOOD, Isolated

WORKSPACE = "0d7a53a2-0000-7000-8000-000000000042"
SETTINGS = {"workspace": WORKSPACE, "opted_in": True, "pin_rule_packs": False}


class Forgotten:
    """No announced context leaks from one test into the next."""

    @pytest.fixture(autouse=True)
    def nothing_announced(self, monkeypatch: pytest.MonkeyPatch):
        for name in ("CORDON_CANARY", "CORDON_CANARY_TENANT", "CORDON_PIN_RULE_PACKS"):
            monkeypatch.delenv(name, raising=False)
        CanaryContext.announce(None)
        yield
        CanaryContext.announce(None)


class Fake:
    """The platform's side of one request: what it was sent, and what it answers."""

    def __init__(self, status: int = 202, body: dict[str, Any] | None = None) -> None:
        self.status, self.body, self.sent = status, body or {}, []

    def __call__(self, method: str, url: str, *, body: bytes | None, headers: dict[str, str]):
        self.sent.append((method, url, json.loads(body) if body else None, headers))
        return self.status, json.dumps(self.body).encode()


class Install:
    @staticmethod
    def runtime(tmp_path: Path, *, default: str = "block"):
        platform = Platform()
        runtime = Kit.runtime(platform, LocalStore(tmp_path))
        runtime.accept([Kit.first(platform, default=default)], T0)
        return runtime

    @staticmethod
    def scans(runtime, count: int, rule: str = GOOD) -> None:
        finding = FindingFact(
            rule_id=rule, severity="high", confidence="high", category="suspicious"
        )
        for number, artifact in enumerate(Things.artifacts(count)):
            runtime.ask(
                "cli",
                artifact,
                EvidenceSet(findings=(finding,)),
                T0 + timedelta(minutes=number),
                environment="production",
                scope_path=("acme",),
            )

    @staticmethod
    def reports(store: LocalStore) -> list[dict[str, Any]]:
        return [json.loads(p.body) for p in store.pending() if p.kind == KIND]


class TestCountingTheScansOfAMember(Forgotten, Isolated):
    def test_each_decided_scan_is_counted_for_the_canary_pack_and_the_blocks_it_made(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Delivered.install()
        Delivered.tell(monkeypatch, IN["tenant"])
        runtime = Install.runtime(tmp_path)
        Install.scans(runtime, 3)
        sent: list[Pending] = []
        runtime.drain(lambda item: None, canary_send=sent.append, clock=T0 + timedelta(hours=1))
        (item,) = [i for i in sent if i.kind == KIND]
        report = json.loads(item.body)
        assert (report["candidate_id"], report["scans"], report["blocks"]) == ("cand:pack-a", 3, 3)

    def test_a_scan_the_policy_allows_is_a_scan_and_not_a_block(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Delivered.install()
        Delivered.tell(monkeypatch, IN["tenant"])
        runtime = Install.runtime(tmp_path, default="allow")
        Install.scans(runtime, 2)
        runtime.drain(lambda item: None, canary_send=lambda item: None, clock=T0)
        assert Install.reports(runtime._store) == []  # sent and gone
        counts = CanaryCounts(runtime._store)
        runtime.drain(lambda item: None, canary_send=lambda item: None, clock=T0)
        assert counts.report(T0) == 0

    def test_a_scan_blocked_for_another_reason_is_not_the_packs_block(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Delivered.install()
        Delivered.tell(monkeypatch, IN["tenant"])
        runtime = Install.runtime(tmp_path)
        Install.scans(runtime, 2, rule="MALWARE.OTHER.001")
        sent: list[Pending] = []
        runtime.drain(lambda item: None, canary_send=sent.append, clock=T0)
        report = json.loads(next(i for i in sent if i.kind == KIND).body)
        assert (report["scans"], report["blocks"]) == (2, 0)

    def test_an_install_the_canary_does_not_name_keeps_and_reports_no_canary_count(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Delivered.install()
        Delivered.tell(monkeypatch, OUT["tenant"])
        runtime = Install.runtime(tmp_path)
        Install.scans(runtime, 3)
        sent: list[Pending] = []
        runtime.drain(lambda item: None, canary_send=sent.append, clock=T0)
        assert not [i for i in sent if i.kind == KIND]

    def test_the_circuit_breaker_is_counted_on_the_same_scans(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Delivered.install(enforcement="block", canary=None)
        runtime = Install.runtime(tmp_path)
        monkeypatch.setattr(RuleBreaker, "MIN_SCANS", 5)
        Install.scans(runtime, 8)
        assert RuleBreaker(runtime._store).demotions(T0 + timedelta(hours=4)).keys() == {GOOD}

    def test_without_the_canary_sender_the_reports_stay_with_the_rest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Delivered.install()
        Delivered.tell(monkeypatch, IN["tenant"])
        runtime = Install.runtime(tmp_path)
        Install.scans(runtime, 2)
        kinds: list[str] = []
        runtime.drain(lambda item: kinds.append(item.kind))
        assert KIND not in kinds


class TestSendingAReport(Forgotten):
    def item(self) -> Pending:
        body = json.dumps(
            {"candidate_id": "cand:a", "scans": 4, "blocks": 1, "at": "2026-11-30T10:00:00+00:00"}
        ).encode()
        return Pending(1, KIND, "x", body)

    def test_it_is_posted_as_a_batch_of_one_to_the_canary_endpoint_with_the_device_token(
        self,
    ) -> None:
        fake = Fake(200)
        CanaryCounts.send(
            self.item(), url="https://cloud.example", token="dev-token", transport=fake
        )
        ((method, url, body, headers),) = fake.sent
        assert (method, url) == ("POST", f"https://cloud.example{PATH}")
        assert (
            body == {"reports": [json.loads(self.item().body)]}
            and "dev-token" in headers["Authorization"]
        )

    def test_a_refusal_leaves_it_queued_by_raising(self) -> None:
        from cordon_scanner.cloud import CloudError

        with pytest.raises(CloudError):
            CanaryCounts.send(
                self.item(), url="https://cloud.example", token="t", transport=Fake(403)
            )

    def test_another_kind_and_a_missing_token_are_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.cloud import CloudError

        monkeypatch.delenv("CORDON_DEVICE_TOKEN", raising=False)
        with pytest.raises(CloudError, match="not a canary report"):
            CanaryCounts.send(Pending(1, "decision", "x", b"{}"), token="t")
        with pytest.raises(CloudError, match="CORDON_DEVICE_TOKEN"):
            CanaryCounts.send(self.item(), url="https://cloud.example")


class TestToldByThePlatform(Forgotten):
    def answer(self, canary: Any) -> Fake:
        return Fake(202, {"status": True, "receipt": "r-1", "canary": canary})

    def test_the_answer_to_a_device_report_names_the_workspace_and_is_kept_for_the_next_run(
        self, tmp_path: Path
    ) -> None:
        store = LocalStore(tmp_path)
        receipt = ReportQueue.deliver(
            {"device": {"install_id": "i-1"}},
            store,
            url="https://cloud.example",
            token="t",
            transport=self.answer(SETTINGS),
        )
        assert receipt == "r-1"
        assert CanarySettings.load(store) == CanaryContext(
            WORKSPACE, opted_in=True, pins_rule_packs=False
        )

    def test_opening_the_runtime_announces_what_was_kept_and_the_environment_overrides_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        store = LocalStore(tmp_path)
        CanarySettings.keep(store, {"canary": {**SETTINGS, "pin_rule_packs": True}}, T0)
        CanarySettings.announce(store)
        assert CanaryContext.current() == CanaryContext(
            WORKSPACE, opted_in=True, pins_rule_packs=True
        )
        monkeypatch.setenv("CORDON_PIN_RULE_PACKS", "0")
        monkeypatch.setenv("CORDON_CANARY_TENANT", "air-gapped-1")
        assert CanaryContext.current() == CanaryContext(
            "air-gapped-1", opted_in=True, pins_rule_packs=False
        )

    def test_an_announced_member_enforces_the_pack_with_no_environment_set(
        self, tmp_path: Path
    ) -> None:
        store = LocalStore(tmp_path)
        CanarySettings.keep(store, {"canary": {**SETTINGS, "workspace": IN["tenant"]}}, T0)
        CanarySettings.announce(store)
        Delivered.install()
        from cordon_scanner.rules.feed_packs import FeedPacks
        from cordon_scanner.rules.loader import RuleLoader

        assert FeedPacks.canary(RuleLoader(), set(), shadow=False) == {
            "cand:pack-a": frozenset({GOOD})
        }

    @pytest.mark.parametrize(
        "answer",
        [
            None,
            "text",
            {},
            {"workspace": WORKSPACE},
            {**SETTINGS, "opted_in": "yes"},
            {**SETTINGS, "pin_rule_packs": 1},
            {**SETTINGS, "workspace": " x"},
            {**SETTINGS, "workspace": 5},
        ],
    )
    def test_an_answer_that_is_not_the_settings_is_not_kept(
        self, tmp_path: Path, answer: Any
    ) -> None:
        store = LocalStore(tmp_path)
        assert CanarySettings.keep(store, {"canary": answer}, T0) is False
        assert CanarySettings.load(store) is None and CanarySettings.announce(store) is None

    def test_a_kept_blob_that_is_damaged_names_nobody(self, tmp_path: Path) -> None:
        store = LocalStore(tmp_path)
        store.put_blob("canary", "settings", b"not json", T0.isoformat())
        assert CanarySettings.load(store) is None

    def test_an_install_told_nothing_is_in_no_canary(self, tmp_path: Path) -> None:
        CanarySettings.announce(LocalStore(tmp_path))
        assert CanaryContext.current() == CanaryContext()


class TestWithoutAStoreOrACallback(Forgotten, Isolated):
    def test_a_runtime_with_no_store_counts_nothing_and_still_decides(self) -> None:
        platform = Platform()
        runtime = Kit.runtime(platform)
        runtime.accept([Kit.first(platform, default="block")], T0)
        decision = Kit.ask(runtime, T0 + timedelta(minutes=1))
        runtime.note_scan(decision, EvidenceSet(), T0)
        assert decision.state == "BLOCK"

    def test_a_report_posted_with_no_callback_returns_its_receipt(self) -> None:
        fake = Fake(202, {"status": True, "receipt": "r-9", "canary": SETTINGS})
        receipt = ReportQueue.post(
            {"device": {"install_id": "i-1"}},
            url="https://cloud.example",
            token="t",
            transport=fake,
        )
        assert receipt == "r-9"
