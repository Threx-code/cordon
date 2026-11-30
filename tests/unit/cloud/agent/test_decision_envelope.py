"""A decision signed by a delegated decider key verifies offline against the tenant root; an edited one, an undelegated key and a key outside its window do not."""

from __future__ import annotations

import base64
import copy
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.agent.decision_envelope import DecisionEnvelope
from cordon_scanner.cloud.bundle_chain import BundleError, Dsse
from cordon_scanner.cloud.local_runtime import LocalRuntime
from cordon_scanner.cloud.local_store import LocalStore
from cordon_scanner.contracts.digests import ArtifactDigests
from cordon_scanner.decide.decision.compiler import PolicyCompiler
from cordon_scanner.decide.decision.evidence import ArtifactRef, EvidenceSet
from cordon_scanner.decide.decision.outcome import Decision
from cordon_scanner.decide.decision.policy_source import PolicySource
from cordon_scanner.decide.decision.v2 import DecisionV2
from cordon_scanner.decide.points import PointRuntime
from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer
from kits.bundle_kit import T0, TENANT, Kit, Platform

DECIDER = Ed25519Signer(Kit.seed("decider"))
STRANGER = Ed25519Signer(Kit.seed("stranger"))
NOW = T0 + timedelta(hours=1)


class Fixture:
    @staticmethod
    def decision() -> Decision:
        source = {
            "policy_schema": 2,
            "id": "acme/policy",
            "version": 1,
            "scope": ["acme"],
            "rules": [],
            "defaults": {},
        }
        artifact = ArtifactRef(
            kind="package",
            subject_id="pkg:npm/left-pad",
            digest=ArtifactDigests.of_bytes(b"artifact"),
            ecosystem="npm",
            released_at="2026-06-01T00:00:00Z",
        )
        return PointRuntime.ask(
            "cli",
            artifact,
            EvidenceSet(),
            PolicyCompiler.compile(PolicySource.from_json(source)),
            datetime(2026, 11, 24, 10, 0, tzinfo=UTC),
            environment="production",
            scope_path=("acme",),
        )

    @staticmethod
    def delegation(
        platform: Platform, not_before: datetime = T0 - timedelta(days=1)
    ) -> dict[str, Any]:
        document = {
            "_type": "cordon.delegation/v1",
            "tenant": TENANT,
            "issued_at": T0.isoformat(),
            "keys": [
                {
                    "keyid": Dsse.keyid(DECIDER.public),
                    "public": DECIDER.public.hex(),
                    "role": "decision.cli",
                    "not_before": not_before.isoformat(),
                    "version": 1,
                }
            ],
        }
        return Platform.sign("application/vnd.cordon.delegation+json", document, platform.root)

    @staticmethod
    def sign(
        decision: Decision, signer: Ed25519Signer, format: str | None = None
    ) -> dict[str, Any]:
        return DecisionEnvelope.sign(
            decision,
            signer,
            subject_id="pkg:npm/left-pad",
            digest=ArtifactDigests.of_bytes(b"artifact"),
            format=format,
        )

    @staticmethod
    def verify(envelope: object, platform: Platform, delegation: dict[str, Any]) -> dict[str, Any]:
        return DecisionEnvelope.verify(
            envelope,
            root_public=platform.root.public,
            delegation=delegation,
            tenant=TENANT,
            now=NOW,
        )


class TestADecisionSignedByTheDecider:
    def test_it_verifies_offline_and_carries_the_decision(self) -> None:
        platform = Platform()
        decision = Fixture.decision()
        envelope = Fixture.sign(decision, DECIDER)
        found = Fixture.verify(envelope, platform, Fixture.delegation(platform))
        assert found["predicate"]["state"] == decision.state

    def test_a_signed_payload_that_is_no_statement_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        platform = Platform()
        envelope = Fixture.sign(Fixture.decision(), DECIDER)
        real = Dsse.verify

        def verify(envelope: object, keys: Any, *, payload_type: str) -> bytes:
            body = real(envelope, keys, payload_type=payload_type)
            return b"[]" if payload_type == DecisionEnvelope.TYPE else body

        monkeypatch.setattr(Dsse, "verify", staticmethod(verify))
        with pytest.raises(BundleError, match="in-toto statement"):
            Fixture.verify(envelope, platform, Fixture.delegation(platform))

    def test_an_edit_after_signing_is_refused(self) -> None:
        platform = Platform()
        envelope = Fixture.sign(Fixture.decision(), DECIDER)
        altered = copy.deepcopy(envelope)
        body = base64.b64decode(altered["payload"]).replace(b"ALLOW", b"BLOCK")
        altered["payload"] = base64.b64encode(body).decode("ascii")
        with pytest.raises(BundleError):
            Fixture.verify(altered, platform, Fixture.delegation(platform))

    def test_a_key_the_root_did_not_delegate_is_refused(self) -> None:
        platform = Platform()
        envelope = Fixture.sign(Fixture.decision(), STRANGER)
        with pytest.raises(BundleError):
            Fixture.verify(envelope, platform, Fixture.delegation(platform))

    def test_a_key_before_its_window_is_refused(self) -> None:
        platform = Platform()
        envelope = Fixture.sign(Fixture.decision(), DECIDER)
        late = Fixture.delegation(platform, not_before=T0 + timedelta(days=1))
        with pytest.raises(BundleError):
            Fixture.verify(envelope, platform, late)

    def test_a_policy_key_cannot_sign_a_decision(self) -> None:
        platform = Platform()
        envelope = Fixture.sign(Fixture.decision(), platform.policy_key)
        with pytest.raises(BundleError):
            Fixture.verify(envelope, platform, platform.delegation())


class TestTheRuntimeSignsWhatItQueues:
    def runtime(
        self, tmp_path: Path, signer: Ed25519Signer | None, decision_format: str | None = None
    ) -> tuple[LocalRuntime, LocalStore, Platform]:
        platform = Platform()
        store = LocalStore(tmp_path)
        runtime = LocalRuntime(
            root_public=platform.root.public,
            delegation=Fixture.delegation(platform),
            tenant=TENANT,
            baseline=Kit.compiled(1, T0 + timedelta(days=3650), default="allow"),
            store=store,
            signer=signer,
            decision_format=decision_format,
        )
        return runtime, store, platform

    def test_a_decision_made_is_queued_with_its_signed_envelope(self, tmp_path: Path) -> None:
        runtime, store, platform = self.runtime(tmp_path, DECIDER)
        answer = Kit.ask(runtime, NOW)
        queued = json.loads(store.pending()[0].body)
        found = Fixture.verify(queued["signed"], platform, Fixture.delegation(platform))
        assert found["predicate"] == answer.to_json() and queued["decision"] == found["predicate"]
        assert "decision_format" not in queued

    def test_written_as_v2_the_upload_carries_the_signed_record_only(self, tmp_path: Path) -> None:
        runtime, store, platform = self.runtime(tmp_path, DECIDER, "v2")
        answer = Kit.ask(runtime, NOW)
        queued = json.loads(store.pending()[0].body)
        found = Fixture.verify(queued["signed"], platform, Fixture.delegation(platform))
        assert found["predicateType"] == "https://cordonscan.com/decision/v2"
        assert found["predicate"] == DecisionV2.predicate(answer)
        assert queued["decision_format"] == "v2" and "decision" not in queued
        assert "summary" not in json.dumps(queued) and '"text"' not in json.dumps(queued)

    def test_written_as_v2_without_a_signer_the_upload_is_v2_too_never_the_old_shape(
        self, tmp_path: Path
    ) -> None:
        runtime, store, _ = self.runtime(tmp_path, None, "v2")
        answer = Kit.ask(runtime, NOW)
        queued = json.loads(store.pending()[0].body)
        assert queued["decision_format"] == "v2" and "signed" not in queued
        assert queued["decision"] == DecisionV2.predicate(answer)
        assert set(queued["decision"]["explanation"]) == {"reasons"}

    def test_with_no_signer_the_upload_carries_no_envelope(self, tmp_path: Path) -> None:
        runtime, store, _ = self.runtime(tmp_path, None)
        Kit.ask(runtime, NOW)
        assert "signed" not in json.loads(store.pending()[0].body)


class TestThePlatformsShape:
    def test_it_is_an_in_toto_statement_in_the_platforms_envelope_type(self) -> None:
        envelope = Fixture.sign(Fixture.decision(), DECIDER)
        statement = json.loads(base64.b64decode(envelope["payload"]))
        assert envelope["payloadType"] == "application/vnd.in-toto+json"
        assert statement["_type"] == "https://in-toto.io/Statement/v1"
        assert statement["predicateType"] == "https://cordonscan.com/decision/v1"
        subject = statement["subject"][0]
        assert subject["name"] == "pkg:npm/left-pad" and list(subject["digest"]) == ["sha256"]

    def test_it_is_signed_as_v1_unless_v2_is_asked_for(self) -> None:
        decision = Fixture.decision()
        digest = ArtifactDigests.of_bytes(b"artifact")
        assert DecisionEnvelope.WRITES == "v1"
        assert (
            DecisionEnvelope.statement(decision, "pkg:npm/left-pad", digest)["predicate"]
            == decision.to_json()
        )
        asked = DecisionEnvelope.statement(decision, "pkg:npm/left-pad", digest, format="v2")
        assert asked["predicateType"] == "https://cordonscan.com/decision/v2"
        assert asked["predicate"] == DecisionV2.predicate(decision)
        with pytest.raises(ValueError, match="v1 or v2"):
            DecisionEnvelope.statement(decision, "pkg:npm/left-pad", digest, format="v3")

    def test_a_decision_signed_as_v2_verifies_and_reads_back(self) -> None:
        platform = Platform()
        envelope = Fixture.sign(Fixture.decision(), DECIDER, "v2")
        found = Fixture.verify(envelope, platform, Fixture.delegation(platform))
        assert found["predicateType"] == "https://cordonscan.com/decision/v2"
        assert DecisionV2.read(found["predicate"]).state == Fixture.decision().state

    def test_a_decision_v1_statement_already_written_still_verifies(self) -> None:
        platform = Platform()
        decision = Fixture.decision()
        statement = DecisionEnvelope.statement(
            decision, "pkg:npm/left-pad", ArtifactDigests.of_bytes(b"artifact")
        )
        statement["predicateType"] = DecisionEnvelope.LEGACY_PREDICATE
        statement["predicate"] = decision.to_json()
        body = ArtifactDigests.canonical_json(statement)
        envelope = {
            "payloadType": DecisionEnvelope.TYPE,
            "payload": base64.b64encode(body).decode("ascii"),
            "signatures": [
                {
                    "keyid": Dsse.keyid(DECIDER.public),
                    "sig": base64.b64encode(
                        DECIDER.sign(Dsse.pae(DecisionEnvelope.TYPE, body))
                    ).decode("ascii"),
                }
            ],
        }
        found = Fixture.verify(envelope, platform, Fixture.delegation(platform))
        assert found["predicateType"] == "https://cordonscan.com/decision/v1"
        assert found["predicate"] == decision.to_json()

    def test_a_statement_that_is_not_about_a_decision_is_refused(self) -> None:
        platform = Platform()
        decision = Fixture.decision()
        statement = DecisionEnvelope.statement(
            decision, "pkg:npm/left-pad", ArtifactDigests.of_bytes(b"artifact")
        )
        statement["predicateType"] = "https://example.test/not-a-decision"
        body = ArtifactDigests.canonical_json(statement)
        envelope = {
            "payloadType": DecisionEnvelope.TYPE,
            "payload": base64.b64encode(body).decode("ascii"),
            "signatures": [
                {
                    "keyid": Dsse.keyid(DECIDER.public),
                    "sig": base64.b64encode(
                        DECIDER.sign(Dsse.pae(DecisionEnvelope.TYPE, body))
                    ).decode("ascii"),
                }
            ],
        }
        with pytest.raises(BundleError, match="not about a decision"):
            Fixture.verify(envelope, platform, Fixture.delegation(platform))

    def test_a_key_delegated_for_a_role_the_platform_does_not_have_is_refused(self) -> None:
        platform = Platform()
        document = {
            "_type": "cordon.delegation/v1",
            "tenant": TENANT,
            "issued_at": T0.isoformat(),
            "keys": [
                {
                    "keyid": Dsse.keyid(DECIDER.public),
                    "public": DECIDER.public.hex(),
                    "role": "decider",
                    "not_before": (T0 - timedelta(days=1)).isoformat(),
                    "version": 1,
                }
            ],
        }
        delegation = Platform.sign(
            "application/vnd.cordon.delegation+json", document, platform.root
        )
        with pytest.raises(BundleError):
            Fixture.verify(Fixture.sign(Fixture.decision(), DECIDER), platform, delegation)
