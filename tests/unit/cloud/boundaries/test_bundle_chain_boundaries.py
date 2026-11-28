"""What the bundle chain refuses: malformed envelopes, keys outside their window, tenants and scopes that do not match."""

from __future__ import annotations

import base64
import copy
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from cordon_scanner.cloud.bundle_chain import (
    BUNDLE_TYPE,
    BundleChain,
    BundleError,
    BundleRefused,
    Dsse,
)
from kits.bundle_kit import SCOPE, T0, TENANT, Platform

NOW = T0 + timedelta(hours=1)


class Built:
    platform = Platform()

    @classmethod
    def delegation(cls) -> dict[str, Any]:
        return cls.platform.delegation()

    @classmethod
    def bundle(cls, **changes: Any) -> dict[str, Any]:
        document: dict[str, Any] = {
            "tenant": TENANT,
            "scope": SCOPE,
            "version": 1,
            "prev_sha": "",
            "issued_at": T0.isoformat(),
            "expires_at": (T0 + timedelta(days=1)).isoformat(),
        }
        document.update(changes)
        return cls.platform.sign(BUNDLE_TYPE, document, cls.platform.policy_key)

    @classmethod
    def accept(
        cls, envelope: object, *, held: dict[str, Any] | None = None, now: datetime = NOW
    ) -> tuple[str, dict[str, Any]]:
        return BundleChain.accept_bundle(
            root_public=cls.platform.root.public,
            delegation=cls.delegation(),
            envelope=envelope,
            tenant=TENANT,
            now=now,
            held=held,
        )


class TestEnvelopes:
    def test_an_envelope_with_no_signatures_is_refused(self) -> None:
        envelope = Built.bundle()
        envelope["signatures"] = []
        with pytest.raises(BundleError, match="carries no signature"):
            Built.accept(envelope)

    def test_signatures_that_are_not_objects_or_name_no_key_do_not_count(self) -> None:
        envelope = Built.bundle()
        good = envelope["signatures"][0]
        envelope["signatures"] = ["junk", {"keyid": 5, "sig": "AAAA"}, {"sig": "AAAA"}, good]
        assert Built.accept(envelope)[0] == "new"

    def test_a_signature_that_is_not_base64_is_skipped_and_then_none_verify(self) -> None:
        envelope = Built.bundle()
        envelope["signatures"][0]["sig"] = "not base64 !!"
        with pytest.raises(BundleError, match="no signature by a trusted key verifies"):
            Built.accept(envelope)

    def test_an_oversized_signature_is_skipped(self) -> None:
        envelope = Built.bundle()
        envelope["signatures"][0]["sig"] = "A" * 400
        with pytest.raises(BundleError, match="no signature by a trusted key verifies"):
            Built.accept(envelope)

    def test_a_payload_that_is_not_base64_is_named(self) -> None:
        envelope = Built.bundle()
        envelope["payload"] = "###"
        with pytest.raises(BundleError, match="the payload is not base64"):
            Built.accept(envelope)

    def test_a_payload_that_is_missing_is_named(self) -> None:
        envelope = Built.bundle()
        del envelope["payload"]
        with pytest.raises(BundleError, match="the payload is missing or too large"):
            Built.accept(envelope)

    def test_a_second_signature_by_the_same_key_counts_once(self) -> None:
        envelope = Built.bundle()
        envelope["signatures"] = envelope["signatures"] * 2
        keys = {Dsse.keyid(Built.platform.policy_key.public): Built.platform.policy_key.public}
        with pytest.raises(BundleError, match="no signature by a trusted key verifies"):
            Dsse.verify(envelope, keys, payload_type=BUNDLE_TYPE, threshold=2)
        assert Dsse.verify(envelope, keys, payload_type=BUNDLE_TYPE, threshold=1)

    def test_something_that_is_not_an_envelope_cannot_be_read_unverified(self) -> None:
        for value in (None, [], {"payload": 5}, "text"):
            with pytest.raises(BundleError, match="this is not an envelope"):
                BundleChain.unverified_payload_document(value)

    def test_an_unverified_payload_that_is_not_base64_is_named(self) -> None:
        with pytest.raises(BundleError, match="the envelope payload is not base64"):
            BundleChain.unverified_payload_document({"payload": "***"})

    def test_an_unverified_payload_that_is_not_json_or_not_an_object_is_named(self) -> None:
        not_json = base64.b64encode(b"{oops").decode()
        a_list = base64.b64encode(b"[1]").decode()
        with pytest.raises(BundleError, match="the payload is not JSON"):
            BundleChain.unverified_payload_document({"payload": not_json})
        with pytest.raises(BundleError, match="the payload is not an object"):
            BundleChain.unverified_payload_document({"payload": a_list})


class TestDelegation:
    def test_a_delegation_with_no_list_of_keys_is_refused(self) -> None:
        document = {"_type": "cordon.delegation/v1", "tenant": TENANT, "keys": "all"}
        envelope = Built.platform.sign(
            "application/vnd.cordon.delegation+json", document, Built.platform.root
        )
        with pytest.raises(BundleError, match="the delegation lists no keys"):
            BundleChain.delegation(Built.platform.root.public, envelope, tenant=TENANT)

    def test_a_delegation_for_another_tenant_is_refused(self) -> None:
        with pytest.raises(BundleError, match="not for this tenant"):
            BundleChain.delegation(
                Built.platform.root.public, Built.delegation(), tenant="someone-else"
            )

    def test_a_delegation_signed_by_another_root_is_refused(self) -> None:
        other = Platform()
        other.root = Platform().policy_key
        with pytest.raises(BundleError, match="no signature by a trusted key verifies"):
            BundleChain.delegation(other.root.public, Built.delegation(), tenant=TENANT)

    def test_keys_with_a_bad_public_part_or_no_window_are_left_out(self) -> None:
        keys = [
            {"keyid": "a", "public": "zz", "role": "policy", "not_before": T0.isoformat()},
            {"keyid": "b", "public": "00" * 32, "role": "policy"},
            {"keyid": "c", "public": "00" * 32, "role": "policy", "not_before": "yesterday"},
            {"keyid": "d", "role": "policy", "not_before": (T0 - timedelta(days=1)).isoformat()},
            "not a key",
            {
                "keyid": "e",
                "public": "11" * 32,
                "role": "policy",
                "not_before": (T0 - timedelta(days=1)).isoformat(),
            },
        ]
        document = {"_type": "cordon.delegation/v1", "tenant": TENANT, "keys": keys}
        envelope = Built.platform.sign(
            "application/vnd.cordon.delegation+json", document, Built.platform.root
        )
        usable = BundleChain.policy_keys(Built.platform.root.public, envelope, TENANT, NOW)
        assert usable == {"e": bytes.fromhex("11" * 32)}

    def test_a_key_is_usable_only_inside_its_window_with_a_short_leeway_at_the_start(self) -> None:
        key = {
            "not_before": T0.isoformat(),
            "valid_until": (T0 + timedelta(days=1)).isoformat(),
        }
        assert BundleChain._valid_at(key, T0 - timedelta(minutes=4))
        assert not BundleChain._valid_at(key, T0 - timedelta(minutes=6))
        assert BundleChain._valid_at(key, T0 + timedelta(days=1))
        assert not BundleChain._valid_at(key, T0 + timedelta(days=1, seconds=1))

    def test_a_clock_with_no_zone_cannot_be_compared_so_the_key_is_not_used(self) -> None:
        key = {"not_before": T0.isoformat()}
        assert BundleChain._valid_at(key, datetime(2026, 11, 19, 9, 0)) is False


class TestBundleContents:
    def test_a_bundle_for_another_tenant_is_refused(self) -> None:
        with pytest.raises(BundleError, match="for another tenant"):
            Built.accept(Built.bundle(tenant="someone-else"))

    @pytest.mark.parametrize(
        "changes",
        [{"version": 0}, {"version": True}, {"version": "2"}, {"scope": ""}, {"scope": None}],
    )
    def test_a_bundle_with_no_usable_scope_and_version_is_refused(
        self, changes: dict[str, Any]
    ) -> None:
        with pytest.raises(BundleError, match="no usable scope and version"):
            Built.accept(Built.bundle(**changes))

    @pytest.mark.parametrize("expires", [None, "next week", 12])
    def test_a_bundle_with_no_readable_expiry_is_expired_by_name(self, expires: Any) -> None:
        with pytest.raises(BundleRefused) as caught:
            Built.accept(Built.bundle(expires_at=expires))
        assert caught.value.name == BundleRefused.EXPIRED
        assert "no usable expires_at" in str(caught.value)

    def test_a_bundle_past_its_expiry_is_expired_by_name(self) -> None:
        with pytest.raises(BundleRefused) as caught:
            Built.accept(Built.bundle(), now=T0 + timedelta(days=2))
        assert caught.value.name == BundleRefused.EXPIRED

    def test_an_expired_bundle_is_still_the_last_policy_when_reloaded(self) -> None:
        envelope = Built.bundle()
        reloaded = BundleChain.reverify(
            Built.platform.root.public,
            Built.delegation(),
            envelope,
            TENANT,
            T0 + timedelta(days=2),
        )
        assert reloaded["version"] == 1


class TestFollowingTheHeldBundle:
    @staticmethod
    def held(**changes: Any) -> dict[str, Any]:
        return BundleChain.unverified_payload_document(Built.bundle(**changes))

    def test_a_bundle_for_another_scope_than_the_held_one_breaks_the_chain(self) -> None:
        with pytest.raises(BundleRefused) as caught:
            Built.accept(Built.bundle(scope="org:other"), held=self.held())
        assert caught.value.name == BundleRefused.CHAIN_BROKEN
        assert "another scope" in str(caught.value)

    def test_an_older_version_is_a_rollback_naming_both_versions(self) -> None:
        with pytest.raises(BundleRefused) as caught:
            Built.accept(Built.bundle(version=2), held=self.held(version=3))
        assert caught.value.name == BundleRefused.ROLLED_BACK
        assert "version 2 is older than the version 3 held" in str(caught.value)

    def test_the_same_version_with_another_payload_is_a_fork(self) -> None:
        with pytest.raises(BundleRefused) as caught:
            Built.accept(Built.bundle(lists={"deny": ["x"]}), held=self.held())
        assert caught.value.name == BundleRefused.FORKED

    def test_the_same_bundle_again_is_unchanged(self) -> None:
        held = self.held()
        state, same = Built.accept(Built.bundle(), held=held)
        assert state == "unchanged"
        assert same == held

    def test_a_version_that_skips_one_is_a_gap(self) -> None:
        with pytest.raises(BundleRefused) as caught:
            Built.accept(Built.bundle(version=3), held=self.held())
        assert caught.value.name == BundleRefused.GAP
        assert "skips the versions after 1" in str(caught.value)

    def test_a_successor_that_names_another_predecessor_breaks_the_chain(self) -> None:
        with pytest.raises(BundleRefused) as caught:
            Built.accept(Built.bundle(version=2, prev_sha="sha256:" + "0" * 64), held=self.held())
        assert caught.value.name == BundleRefused.CHAIN_BROKEN

    def test_the_true_successor_is_taken(self) -> None:
        held = self.held()
        successor = Built.bundle(version=2, prev_sha=BundleChain.payload_sha(held))
        state, taken = Built.accept(successor, held=held)
        assert (state, taken["version"]) == ("new", 2)


class TestCatchingUp:
    def test_a_chain_whose_every_link_is_the_one_held_changes_nothing(self) -> None:
        envelope = Built.bundle()
        held = BundleChain.unverified_payload_document(envelope)
        state, current = BundleChain.accept_chain(
            root_public=Built.platform.root.public,
            delegation=Built.delegation(),
            envelopes=[copy.deepcopy(envelope)],
            tenant=TENANT,
            now=NOW,
            held=held,
        )
        assert (state, current) == ("unchanged", held)

    def test_only_the_newest_link_must_be_unexpired(self) -> None:
        first = Built.bundle(expires_at=(T0 + timedelta(hours=2)).isoformat())
        first_doc = BundleChain.unverified_payload_document(first)
        second = Built.bundle(
            version=2,
            prev_sha=BundleChain.payload_sha(first_doc),
            expires_at=(T0 + timedelta(days=5)).isoformat(),
        )
        state, current = BundleChain.accept_chain(
            root_public=Built.platform.root.public,
            delegation=Built.delegation(),
            envelopes=[first, second],
            tenant=TENANT,
            now=T0 + timedelta(days=1),
        )
        assert (state, current["version"]) == ("new", 2)
        with pytest.raises(BundleRefused) as caught:
            BundleChain.accept_chain(
                root_public=Built.platform.root.public,
                delegation=Built.delegation(),
                envelopes=[second, first],
                tenant=TENANT,
                now=T0 + timedelta(days=1),
            )
        assert caught.value.name == BundleRefused.EXPIRED


class TestTheClock:
    def test_the_utc_clock_the_kit_uses_is_timezone_aware(self) -> None:
        assert T0.tzinfo is UTC
