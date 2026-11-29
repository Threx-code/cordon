"""Small edges of the cloud client: a sign-in held in the system keychain or moved into it, a device with no pinned policy root,
a delegation that is not JSON, packages the registry cannot give, and the reasons a collection reads as degraded."""

from __future__ import annotations

import json
import types
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud import CloudError
from cordon_scanner.cloud.agent.cloud_decisions import CloudDecisions
from cordon_scanner.cloud.agent.collection_status import CollectionStatus
from cordon_scanner.cloud.agent.decision_delegation import DecisionDelegation
from cordon_scanner.cloud.agent.device_runtime import PINS, DeviceRuntime
from cordon_scanner.cloud.agent.feed_serials import FeedSerials
from cordon_scanner.cloud.agent.rug_pull import RugPull
from cordon_scanner.cloud.auth import CREDENTIALS_NAME, CloudAuth, Credentials
from cordon_scanner.cloud.bundle_chain import BundleChain, BundleError
from cordon_scanner.cloud.fixer import DependencyFixer
from cordon_scanner.cloud.local_runtime import LocalRuntime
from cordon_scanner.cloud.local_store import LocalStore, Pending
from cordon_scanner.cloud.policy import CloudPolicy

CREDENTIALS = Credentials(url="https://cloud.test", org="acme", access_token="t", expires_at=1.0)


class Keychain:
    """A system keychain that remembers what it was given."""

    def __init__(self, text: str = "", writes: bool = True) -> None:
        self.text, self.writes, self.written = text, writes, ""

    def read(self, service: str, account: str) -> str:
        return self.text

    def write(self, service: str, account: str, text: str) -> bool:
        self.written = text
        return self.writes


class Fixtures:
    @pytest.fixture(autouse=True)
    def config(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
        monkeypatch.setenv("CORDON_CONFIG_DIR", str(tmp_path))
        return tmp_path

    @staticmethod
    def keychain(monkeypatch: pytest.MonkeyPatch, store: Keychain) -> None:
        monkeypatch.setattr(CloudAuth, "keychain", staticmethod(lambda: store))


class TestASignInInTheKeychain(Fixtures):
    def test_the_keychains_credential_is_the_one_loaded(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self.keychain(monkeypatch, Keychain(json.dumps(asdict(CREDENTIALS))))
        assert CloudAuth.load() == CREDENTIALS

    def test_a_file_found_where_a_keychain_exists_is_moved_into_it(
        self, monkeypatch: pytest.MonkeyPatch, config: Path
    ) -> None:
        store = Keychain()
        self.keychain(monkeypatch, store)
        (config / CREDENTIALS_NAME).write_text(json.dumps(asdict(CREDENTIALS)), encoding="utf-8")
        assert CloudAuth.load() == CREDENTIALS
        assert json.loads(store.written)["org"] == "acme"
        assert not (config / CREDENTIALS_NAME).exists()

    def test_saving_to_the_keychain_says_so_and_leaves_no_file_behind(
        self, monkeypatch: pytest.MonkeyPatch, config: Path
    ) -> None:
        self.keychain(monkeypatch, Keychain())
        (config / CREDENTIALS_NAME).write_text("old", encoding="utf-8")
        assert CloudAuth.save(CREDENTIALS) == "the system keychain"
        assert not (config / CREDENTIALS_NAME).exists()


class TestADeviceStore:
    @staticmethod
    def store(*, delegation: bytes, complete: bool = True) -> Any:
        blobs = {"root": b"r", "delegation": delegation, "tenant": b"acme"}

        def blob(area: str, name: str) -> Any:
            if name == "tenant" and not complete:
                return None
            return types.SimpleNamespace(data=blobs[name])

        return types.SimpleNamespace(blob=blob)

    def test_a_store_never_pulled_for_has_no_pins(self) -> None:
        assert DeviceRuntime.pins(self.store(delegation=b"{}", complete=False)) is None

    def test_a_delegation_that_is_not_json_leaves_no_runtime(self) -> None:
        assert DeviceRuntime.pins(self.store(delegation=b"not json")) is None

    def test_no_pins_means_no_runtime_is_opened(self, tmp_path: Path) -> None:
        now = datetime.now(UTC)
        assert DeviceRuntime.open(tmp_path / "store", now) is None
        assert PINS


class TestPackagesTheRegistryCannotGive:
    def test_an_unresolved_name_is_a_failed_resolution_with_its_reason(self) -> None:
        resolve = DeviceRuntime.unresolved("package", "pkg", "source_unreachable")
        assert resolve("npm:left-pad").status != "resolved"

    def test_a_registry_that_fails_leaves_the_name_unresolved(self) -> None:
        def archive(ecosystem: str, name: str, version: str | None) -> Any:
            raise OSError("offline")

        resolved = DeviceRuntime.package(archive)("npm:left-pad@1.0.0")
        assert resolved.status != "resolved"

    def test_an_archive_the_registry_gave_is_resolved_by_its_digest(self) -> None:
        found = types.SimpleNamespace(name="left-pad", version="1.0.0", data=b"bytes")
        resolved = DeviceRuntime.package(lambda ecosystem, name, version: found)(
            "npm:left-pad@1.0.0"
        )
        assert resolved.status == "resolved" and resolved.subject_id == "pkg:npm/left-pad"


class TestWhyACollectionIsDegraded(Fixtures):
    def test_a_stored_sign_in_that_cannot_be_renewed_and_has_run_out_is_a_key_expired(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stale = types.SimpleNamespace(refresh_token="", expired=lambda now: True)
        monkeypatch.setattr(CloudAuth, "load", staticmethod(lambda: stale))
        assert CollectionStatus.of_credential() == "key_expired"

    def test_a_store_holding_no_bundle_is_a_policy_that_is_unavailable(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        (tmp_path / "bundle").mkdir()
        monkeypatch.setattr(LocalStore, "load_bundle", lambda self: [])
        assert CollectionStatus.of_store(tmp_path) == "policy_unavailable"

    def test_a_bundle_that_cannot_be_read_is_a_policy_that_is_unavailable(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        (tmp_path / "bundle").mkdir()
        monkeypatch.setattr(LocalStore, "load_bundle", lambda self: ["junk"])

        def refuse(envelope: Any) -> Any:
            raise BundleError("unreadable")

        monkeypatch.setattr(BundleChain, "unverified_payload_document", staticmethod(refuse))
        assert CollectionStatus.of_store(tmp_path) == "policy_unavailable"

    def test_a_bundle_past_its_expiry_is_expired(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        (tmp_path / "bundle").mkdir()
        monkeypatch.setattr(LocalStore, "load_bundle", lambda self: ["envelope"])
        past = (datetime.now(UTC) - timedelta(days=1)).isoformat()
        monkeypatch.setattr(
            BundleChain,
            "unverified_payload_document",
            staticmethod(lambda envelope: {"expires_at": past}),
        )
        assert CollectionStatus.of_store(tmp_path) == "bundle_expired"


class TestDeviceRecords:
    @staticmethod
    def store(blob: bytes | None, accepts: bool = True) -> Any:
        found = None if blob is None else types.SimpleNamespace(data=blob)
        return types.SimpleNamespace(
            blob=lambda kind, name: found,
            enqueue=lambda kind, body: accepts,
            put_blob=lambda *a: None,
        )

    def test_a_record_of_serials_already_reported_that_is_damaged_is_forgotten(self) -> None:
        feed = {"serial": "5", "intel_serial": "6"}
        queued = FeedSerials.queue(self.store(b"not json"), feed, datetime.now(UTC))
        assert queued is True

    def test_a_full_outbox_queues_nothing(self) -> None:
        feed = {"serial": "5", "intel_serial": "6"}
        assert FeedSerials.queue(self.store(None, accepts=False), feed, datetime.now(UTC)) is False

    def test_an_upload_of_another_kind_is_not_sent_as_a_serial(self) -> None:
        item = Pending(1, "decision", "id", b"{}")
        with pytest.raises(CloudError, match=r"not a feed serial upload"):
            FeedSerials.send(item, url="https://x.test", token="t")

    def test_a_queued_serial_that_is_not_one_is_not_sent(self) -> None:
        item = Pending(1, "feed-serial", "id", b'{"serial": "x", "intel_serial": "1"}')
        with pytest.raises(CloudError, match=r"is not a serial"):
            FeedSerials.send(item, url="https://x.test", token="t")

    def test_a_decision_delegation_that_is_not_json_is_none(self) -> None:
        assert DecisionDelegation.stored(self.store(b"not json")) is None

    def test_a_damaged_record_of_a_changed_server_is_no_record(self) -> None:
        assert RugPull.record(self.store(b"not json"), "server") is None

    def test_an_artifact_with_no_digest_has_no_platform_decision(self) -> None:
        pins = (b"root", {}, "acme")
        decide = CloudDecisions.source(pins, datetime.now(UTC), lambda *a, **k: None)
        assert decide(types.SimpleNamespace(digest=None)) is None  # type: ignore[arg-type]

    def test_an_upload_whose_file_is_gone_is_not_listed(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        store = LocalStore(tmp_path)
        monkeypatch.setattr(
            LocalStore, "_outbox", lambda self: [(1, "k", "d", tmp_path / "gone.upload")]
        )
        assert store.pending() == []


class TestSmallCloudRemainders:
    def test_a_lockfile_tree_with_entries_that_are_not_tables_is_walked_past_them(self) -> None:
        spec = types.SimpleNamespace(name="a", from_version="1", to_version="2", payload={})
        tree = {"a": "not a table", "b": {"version": "9", "dependencies": {}}}
        assert DependencyFixer._npm_legacy(tree, spec) == 0  # type: ignore[arg-type]

    def test_a_signature_entry_that_is_not_a_table_signs_nothing(self) -> None:
        import base64

        credentials = Credentials(
            url="https://cloud.test", org="acme", access_token="t", expires_at=1.0, policy_keys={}
        )
        document = {"payload": base64.b64encode(b"{}").decode(), "signatures": ["not a table"]}
        with pytest.raises(CloudError, match=r"not signed by a key pinned"):
            CloudPolicy._verify(document, credentials)

    def test_a_runtime_with_no_store_has_nothing_queued_to_send(self) -> None:
        runtime = LocalRuntime(
            root_public=b"",
            delegation={},
            tenant="acme",
            baseline=DeviceRuntime.baseline("acme"),
            store=None,
        )
        with pytest.raises(BundleError, match=r"no local store"):
            runtime.drain(lambda item: None)
