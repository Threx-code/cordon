"""`intel/provenance/sigstore_bundle`: what each real attestation proves, and each way a bundle is
refused or cannot be checked.

The bundles are the public ones in tests/unit/data/sigstore. A bundle is changed one field at a
time and must be refused with the reason for that field; the pinned trust root is changed one
authority, log or key at a time for what depends on the root. The log's own signatures cannot be
re-made, so a bundle whose signed content is altered is refused by the entry's checks, and the
checks after them are reached by making the entry's own checks pass."""

from __future__ import annotations

import base64
import copy
import datetime as dt
import json
from typing import Any

import pytest

from cordon_scanner.foundation.signatures.der import DerError
from cordon_scanner.foundation.signatures.ecdsa import Ecdsa
from cordon_scanner.intel.provenance import sigstore_bundle
from cordon_scanner.intel.provenance.sigstore_bundle import (
    Authority,
    BundleError,
    BundleVerifier,
    Log,
    Rejected,
    Strict,
    TrustRoot,
    Window,
)
from cordon_scanner.intel.provenance.x509 import Certificate, PublicKey
from support import ROOT

DATA = ROOT / "tests" / "unit" / "data" / "sigstore"
LONG_AGO = dt.datetime(2001, 1, 1, tzinfo=dt.UTC)


class Real:
    """A real bundle, and the digest it signs."""

    @staticmethod
    def load(name: str) -> tuple[dict[str, Any], str, str]:
        fixture = json.loads((DATA / f"{name}.json").read_text(encoding="utf-8"))
        bundle = fixture["bundle"]
        if "sha256" in fixture:
            return bundle, fixture["sha256"], "sha256"
        return bundle, fixture["subject_digest"]["sha512"], "sha512"

    @staticmethod
    def verify(bundle: Any, digest: str, algorithm: str, root: TrustRoot | None = None):
        return BundleVerifier(root).verify(
            json.dumps(bundle), digest_hex=digest, algorithm=algorithm
        )

    @staticmethod
    def refused(name: str, change, error: type[Exception], message: str, root=None) -> None:
        bundle, digest, algorithm = Real.load(name)
        change(bundle)
        with pytest.raises(error, match=message):
            Real.verify(bundle, digest, algorithm, root)

    @staticmethod
    def root(**changes: Any) -> TrustRoot:
        root = copy.copy(TrustRoot.production())
        for name, value in changes.items():
            setattr(root, name, value)
        return root

    @staticmethod
    def entry(bundle: dict[str, Any]) -> dict[str, Any]:
        return bundle["verificationMaterial"]["tlogEntries"][0]


class TestWhatEachRealBundleProves:
    def test_a_dsse_bundle_names_the_certificate_and_the_statement(self) -> None:
        bundle, digest, algorithm = Real.load("npm-provenance-dsse")
        verified = Real.verify(bundle, digest, algorithm)
        assert verified.certificate is not None
        assert verified.registry_key is None
        assert verified.payload_type == "application/vnd.in-toto+json"
        assert verified.payload is not None and b"subject" in verified.payload
        assert verified.integrated_time.tzinfo is dt.UTC

    def test_a_registry_signed_bundle_names_the_pinned_key_not_a_certificate(self) -> None:
        bundle, digest, algorithm = Real.load("npm-publish")
        verified = Real.verify(bundle, digest, algorithm)
        assert verified.certificate is None
        assert verified.registry_key == bundle["verificationMaterial"]["publicKey"]["hint"]

    def test_a_message_signature_proves_a_certificate_and_carries_no_payload(self) -> None:
        bundle, digest, algorithm = Real.load("maven-message-signature")
        verified = Real.verify(bundle, digest, algorithm)
        assert verified.certificate is not None
        assert (verified.payload_type, verified.payload) == (None, None)

    @pytest.mark.parametrize("name", ["npm-provenance-intoto", "npm-provenance-v0.1"])
    def test_older_bundles_and_the_intoto_entry_kind_verify(self, name: str) -> None:
        bundle, digest, algorithm = Real.load(name)
        assert Real.verify(bundle, digest, algorithm).certificate is not None

    def test_the_certificate_chain_form_is_read(self) -> None:
        bundle, digest, algorithm = Real.load("npm-provenance-intoto")
        assert "x509CertificateChain" in bundle["verificationMaterial"]
        assert Real.verify(bundle, digest, algorithm).certificate is not None


class TestTheBundleItself:
    @pytest.mark.parametrize("text", ["not json", "[]", '"text"', "{}", b"\xff\xfe"])
    def test_what_is_not_a_bundle_is_not_checked(self, text) -> None:
        with pytest.raises(BundleError, match=r"not JSON|not a Sigstore bundle"):
            BundleVerifier().verify(text)

    def test_a_duplicate_key_is_refused(self) -> None:
        with pytest.raises(BundleError, match="a duplicate JSON key: a"):
            Strict.loads('{"a": 1, "a": 2}')

    def test_a_media_type_it_does_not_know_is_refused(self) -> None:
        Real.refused(
            "npm-provenance-dsse",
            lambda b: b.update(mediaType="application/x-other"),
            BundleError,
            "not a Sigstore bundle of a known version",
        )

    def test_a_bundle_with_no_log_entry_is_rejected(self) -> None:
        Real.refused(
            "npm-provenance-dsse",
            lambda b: b["verificationMaterial"].update(tlogEntries=[]),
            Rejected,
            "no transparency-log entry",
        )

    def test_the_entries_must_be_a_list(self) -> None:
        Real.refused(
            "npm-provenance-dsse",
            lambda b: b["verificationMaterial"].update(tlogEntries={}),
            BundleError,
            "tlogEntries is missing or not a list",
        )

    def test_exactly_one_of_an_envelope_and_a_message_signature_is_needed(self) -> None:
        Real.refused(
            "npm-provenance-dsse",
            lambda b: b.pop("dsseEnvelope"),
            BundleError,
            "exactly one of a DSSE envelope and a message signature",
        )
        Real.refused(
            "npm-provenance-dsse",
            lambda b: b.update(messageSignature={}),
            BundleError,
            "exactly one of a DSSE envelope and a message signature",
        )

    def test_a_malformed_encoding_inside_is_a_bundle_error(self) -> None:
        def junk(bundle: dict[str, Any]) -> None:
            bundle["verificationMaterial"]["certificate"]["rawBytes"] = base64.b64encode(
                b"\x30\x03\x01\x01\x00"
            ).decode()

        Real.refused(
            "npm-provenance-dsse", junk, BundleError, "an encoding in the bundle is malformed"
        )

    def test_a_bundle_that_names_no_signing_key_is_refused(self) -> None:
        Real.refused(
            "npm-provenance-dsse",
            lambda b: b["verificationMaterial"].pop("certificate"),
            BundleError,
            "names no signing key",
        )

    def test_an_empty_certificate_chain_is_refused(self) -> None:
        Real.refused(
            "npm-provenance-intoto",
            lambda b: b["verificationMaterial"]["x509CertificateChain"].update(certificates=[]),
            BundleError,
            "an empty certificate chain",
        )

    def test_a_registry_key_the_verifier_does_not_pin_is_refused(self) -> None:
        Real.refused(
            "npm-publish",
            lambda b: b["verificationMaterial"]["publicKey"].update(hint="SHA256:unknown"),
            BundleError,
            "signed by a key this verifier does not pin",
        )


class TestTheTrustRoot:
    def test_a_trusted_root_of_another_media_type_is_refused(self) -> None:
        with pytest.raises(BundleError, match="trusted root of an unknown media type"):
            TrustRoot({"mediaType": "other"}, {})

    @staticmethod
    def log(key: bytes, details: str, name: str = "https://log.example") -> dict[str, Any]:
        return {
            "baseUrl": name,
            "hashAlgorithm": "SHA2_256",
            "publicKey": {"rawBytes": base64.b64encode(key).decode(), "keyDetails": details},
            "logId": {"keyId": base64.b64encode(b"\x01" * 32).decode()},
        }

    @staticmethod
    def rsa_key() -> bytes:
        def integer(value: int) -> bytes:
            raw = value.to_bytes((value.bit_length() + 8) // 8, "big")
            return b"\x02" + TestTheTrustRoot.length(len(raw)) + raw

        body = integer((1 << 2047) | (1 << 1000) | 1) + integer(65537)
        return b"\x30" + TestTheTrustRoot.length(len(body)) + body

    @staticmethod
    def length(n: int) -> bytes:
        return bytes([n]) if n < 128 else b"\x82" + n.to_bytes(2, "big")

    def test_a_log_whose_key_cannot_be_read_is_left_out_and_named(self) -> None:
        document = {
            "mediaType": TrustRoot.MEDIA_TYPE,
            "tlogs": [self.log(b"junk", "PKIX_ECDSA_P256_SHA_256")],
            "ctlogs": [self.log(b"junk", "PKIX_ECDSA_P256_SHA_256", "https://ct.example")],
        }
        root = TrustRoot(document, {})
        assert root.tlogs == {} and root.ctlogs == {}
        assert root.unread == ["https://log.example", "https://ct.example"]

    def test_a_log_without_a_key_is_left_out_and_named(self) -> None:
        document = {"mediaType": TrustRoot.MEDIA_TYPE, "tlogs": [{"baseUrl": "https://x"}]}
        root = TrustRoot(document, {})
        assert root.unread == ["https://x"]

    def test_a_pkcs1_rsa_log_key_is_read(self) -> None:
        document = {
            "mediaType": TrustRoot.MEDIA_TYPE,
            "tlogs": [self.log(self.rsa_key(), "PKCS1_RSA_PKCS1V5")],
        }
        root = TrustRoot(document, {})
        (log,) = root.tlogs.values()
        assert log.key.family == "rsa"
        assert root.unread == []

    def test_a_log_key_window_is_read_from_the_root(self) -> None:
        entry = self.log(self.rsa_key(), "PKCS1_RSA_PKCS1V5")
        entry["publicKey"]["validFor"] = {
            "start": "2021-01-01T00:00:00Z",
            "end": "2022-01-01T00:00:00Z",
        }
        root = TrustRoot({"mediaType": TrustRoot.MEDIA_TYPE, "tlogs": [entry]}, {})
        (log,) = root.tlogs.values()
        assert log.window.holds(dt.datetime(2021, 6, 1, tzinfo=dt.UTC)) is True
        assert log.window.holds(dt.datetime(2022, 6, 1, tzinfo=dt.UTC)) is False
        assert log.window.holds(dt.datetime(2020, 6, 1, tzinfo=dt.UTC)) is False
        assert Window(None, None).holds(LONG_AGO) is True

    def test_only_npm_keys_of_the_pinned_type_are_taken(self) -> None:
        production = TrustRoot.production()
        keys = json.loads((TrustRoot.DATA / "npm-registry-keys.json").read_text(encoding="utf-8"))
        extra = {"keys": [{"keytype": "rsa", "keyid": "SHA256:other", "key": "x"}, *keys["keys"]]}
        root = TrustRoot(
            json.loads((TrustRoot.DATA / "sigstore-trusted-root.json").read_text(encoding="utf-8")),
            extra,
        )
        assert set(root.npm) == set(production.npm)
        assert "SHA256:other" not in root.npm


class TestTheCertificateChain:
    @staticmethod
    def issuing() -> Authority:
        """The pinned authority that issued the npm certificate."""
        bundle, digest, algorithm = Real.load("npm-provenance-dsse")
        for authority in TrustRoot.production().authorities:
            try:
                Real.verify(bundle, digest, algorithm, Real.root(authorities=[authority]))
            except Rejected:
                continue
            return authority
        raise AssertionError("no pinned authority issued the certificate")

    def test_no_pinned_authority_means_the_certificate_is_not_trusted(self) -> None:
        root = Real.root(authorities=[])
        Real.refused(
            "npm-provenance-dsse",
            lambda b: None,
            Rejected,
            "not issued by a pinned certificate",
            root,
        )

    def test_an_authority_that_did_not_issue_it_is_passed_over(self) -> None:
        production = TrustRoot.production()
        other = Authority(production.authorities[0].chain[-1:], production.authorities[0].window)
        root = Real.root(authorities=[other])
        Real.refused(
            "npm-provenance-dsse",
            lambda b: None,
            Rejected,
            "not issued by a pinned certificate",
            root,
        )

    def test_a_pinned_chain_whose_links_do_not_join_is_rejected(self) -> None:
        authority = self.issuing()
        issuer = authority.chain[0]
        root = Real.root(authorities=[Authority((issuer, issuer), authority.window)])
        Real.refused(
            "npm-provenance-dsse",
            lambda b: None,
            Rejected,
            "pinned certificate chain does not hold",
            root,
        )

    def test_a_pinned_root_that_is_not_self_signed_is_rejected(self) -> None:
        authority = self.issuing()
        root = Real.root(authorities=[Authority(authority.chain[:1], authority.window)])
        Real.refused(
            "npm-provenance-dsse", lambda b: None, Rejected, "pinned root is not self-signed", root
        )

    def test_an_issuer_that_is_not_a_certificate_authority_is_rejected(self, monkeypatch) -> None:
        monkeypatch.setattr(Certificate, "is_ca", lambda self: self.subject == self.issuer)
        Real.refused(
            "npm-provenance-dsse",
            lambda b: None,
            Rejected,
            "issuing certificate is not a certificate authority",
        )

    def test_a_certificate_with_no_verifying_timestamp_is_rejected(self) -> None:
        root = Real.root(ctlogs={})
        Real.refused(
            "npm-provenance-dsse",
            lambda b: None,
            Rejected,
            "no certificate-transparency timestamp",
            root,
        )

    def test_a_signing_certificate_that_is_an_authority_is_rejected(self, monkeypatch) -> None:
        monkeypatch.setattr(Certificate, "is_ca", lambda self: True)
        Real.refused(
            "npm-provenance-dsse",
            lambda b: None,
            Rejected,
            "signing certificate is a certificate authority",
        )

    def test_a_certificate_not_for_code_signing_is_rejected(self, monkeypatch) -> None:
        monkeypatch.setattr(Certificate, "extended_key_usages", lambda self: [])
        Real.refused("npm-provenance-dsse", lambda b: None, Rejected, "not for code signing")

    def test_a_certificate_the_log_integrated_outside_its_validity_is_rejected(
        self, monkeypatch
    ) -> None:
        monkeypatch.setattr(Certificate, "valid_at", lambda self, when: False)
        Real.refused(
            "npm-provenance-dsse", lambda b: None, Rejected, "outside the certificate's validity"
        )

    def test_an_authority_that_was_not_valid_then_is_rejected(self) -> None:
        production = TrustRoot.production()
        old = Window(None, LONG_AGO)
        root = Real.root(authorities=[Authority(a.chain, old) for a in production.authorities])
        Real.refused(
            "npm-provenance-dsse",
            lambda b: None,
            Rejected,
            "authority was not valid when the entry",
            root,
        )


class TestTheRegistryKey:
    def test_a_key_that_had_expired_when_the_entry_was_logged_is_rejected(self) -> None:
        bundle, digest, algorithm = Real.load("npm-publish")
        hint = bundle["verificationMaterial"]["publicKey"]["hint"]
        key, _ = TrustRoot.production().npm[hint]
        root = Real.root(npm={hint: (key, LONG_AGO)})
        with pytest.raises(Rejected, match="registry key had expired"):
            Real.verify(bundle, digest, algorithm, root)

    def test_a_key_with_no_expiry_is_taken(self) -> None:
        bundle, digest, algorithm = Real.load("npm-publish")
        hint = bundle["verificationMaterial"]["publicKey"]["hint"]
        key, _ = TrustRoot.production().npm[hint]
        root = Real.root(npm={hint: (key, None)})
        assert Real.verify(bundle, digest, algorithm, root).registry_key == hint


class TestTheLogEntry:
    def test_a_log_the_verifier_does_not_pin_is_not_checked(self) -> None:
        Real.refused(
            "npm-provenance-dsse",
            lambda b: None,
            BundleError,
            "transparency log this verifier does not pin",
            Real.root(tlogs={}),
        )

    def test_an_entry_with_neither_proof_nor_timestamp_is_rejected(self) -> None:
        def strip(bundle: dict[str, Any]) -> None:
            Real.entry(bundle).pop("inclusionProof")
            Real.entry(bundle).pop("inclusionPromise")

        Real.refused("npm-provenance-dsse", strip, Rejected, "neither an inclusion proof nor")

    def test_a_current_bundle_without_an_inclusion_proof_is_rejected(self) -> None:
        Real.refused(
            "npm-provenance-dsse",
            lambda b: Real.entry(b).pop("inclusionProof"),
            Rejected,
            "must carry an inclusion proof",
        )

    def test_a_first_version_bundle_may_rest_on_the_signed_timestamp(self) -> None:
        bundle, digest, algorithm = Real.load("npm-provenance-v0.1")
        assert Real.entry(bundle).get("inclusionProof") is None
        assert Real.verify(bundle, digest, algorithm).certificate is not None

    def test_a_proof_with_no_signed_time_is_not_enough(self) -> None:
        Real.refused(
            "npm-provenance-dsse",
            lambda b: Real.entry(b).pop("inclusionPromise"),
            BundleError,
            "no signed time",
        )

    def test_an_integration_time_the_log_did_not_sign_is_rejected(self) -> None:
        def later(bundle: dict[str, Any]) -> None:
            entry = Real.entry(bundle)
            entry["integratedTime"] = str(int(entry["integratedTime"]) + 1)

        Real.refused(
            "npm-provenance-dsse", later, Rejected, "signed entry timestamp does not verify"
        )

    def test_a_log_key_that_was_not_valid_then_is_rejected(self) -> None:
        production = TrustRoot.production()
        old = Window(None, LONG_AGO)
        root = Real.root(tlogs={k: Log(v.key, old) for k, v in production.tlogs.items()})
        Real.refused(
            "npm-provenance-dsse", lambda b: None, Rejected, "log's key was not valid when", root
        )

    def test_a_missing_kind_is_a_malformed_entry(self) -> None:
        Real.refused(
            "npm-provenance-dsse",
            lambda b: Real.entry(b).pop("kindVersion"),
            BundleError,
            "kindVersion is missing or not a dict",
        )

    @pytest.mark.parametrize(
        ("change", "message"),
        [
            ("rootHash", "does not reach the stated root"),
            ("treeSize", "does not reach the stated root"),
            ("hashes", "does not reach the stated root"),
        ],
    )
    def test_an_inclusion_proof_that_does_not_reach_its_root_is_rejected(
        self, change: str, message: str
    ) -> None:
        def alter(bundle: dict[str, Any]) -> None:
            proof = Real.entry(bundle)["inclusionProof"]
            if change == "rootHash":
                proof[change] = base64.b64encode(b"\x00" * 32).decode()
            elif change == "treeSize":
                proof[change] = str(int(proof[change]) + 5)
            else:
                proof[change] = proof[change][:-1]

        Real.refused("npm-provenance-dsse", alter, Rejected, message)

    def test_a_checkpoint_for_another_tree_is_rejected(self) -> None:
        other, _, _ = Real.load("maven-message-signature")
        envelope = Real.entry(other)["inclusionProof"]["checkpoint"]["envelope"]

        def swap(bundle: dict[str, Any]) -> None:
            Real.entry(bundle)["inclusionProof"]["checkpoint"]["envelope"] = envelope

        Real.refused("npm-provenance-dsse", swap, Rejected, "checkpoint is for another tree")

    def test_a_checkpoint_the_log_did_not_sign_is_rejected(self) -> None:
        def unsign(bundle: dict[str, Any]) -> None:
            checkpoint = Real.entry(bundle)["inclusionProof"]["checkpoint"]
            text = checkpoint["envelope"].rstrip("\n")
            at = len(text) - 6
            swapped = "B" if text[at] != "B" else "C"
            checkpoint["envelope"] = text[:at] + swapped + text[at + 1 :] + "\n"

        Real.refused("npm-provenance-dsse", unsign, Rejected, "checkpoint is not signed by the log")


class TestWhatTheEntryRecords:
    """The log's entry is signed by the log, so its body is checked directly against the bundle."""

    @staticmethod
    def parts(name: str = "npm-provenance-dsse"):
        bundle, _, _ = Real.load(name)
        envelope = bundle["dsseEnvelope"]
        payload = base64.b64decode(envelope["payload"])
        signature = base64.b64decode(envelope["signatures"][0]["sig"])
        return bundle, envelope, payload, signature

    @staticmethod
    def check(body, kind, **kw) -> None:
        defaults = {
            "certificate": None,
            "registry": None,
            "root": TrustRoot.production(),
            "envelope": None,
            "message": None,
            "digest_hex": None,
        }
        sigstore_bundle.Bodies.check(body, kind, **{**defaults, **kw}) if False else (
            sigstore_bundle.Bodies.check(
                body,
                kind,
                defaults["certificate"] if "certificate" not in kw else kw["certificate"],
                kw.get("registry"),
                TrustRoot.production(),
                kw.get("envelope"),
                kw.get("message"),
                kw.get("digest_hex"),
            )
        )

    def test_a_body_that_is_not_the_kind_it_is_filed_as_is_rejected(self) -> None:
        for body in ({"kind": "other", "apiVersion": "0.0.1"}, [], "text"):
            with pytest.raises(Rejected, match="not the kind it is filed as"):
                self.check(body, ("dsse", "0.0.1"))

    def test_a_kind_this_verifier_does_not_read_is_not_checked(self) -> None:
        body = {"kind": "x", "apiVersion": "9", "spec": {}}
        with pytest.raises(BundleError, match="log entry kind this verifier does not read"):
            self.check(body, ("x", "9"))
        dsse = {"kind": "dsse", "apiVersion": "0.0.1", "spec": {}}
        with pytest.raises(BundleError, match="does not read"):
            self.check(dsse, ("dsse", "0.0.1"))  # no envelope: a message signature's kind only

    def test_a_dsse_entry_that_records_another_payload_hash_is_rejected(self) -> None:
        _, envelope, _, signature = self.parts()
        spec = {
            "payloadHash": {"algorithm": "sha256", "value": "00" * 32},
            "signatures": [{"signature": base64.b64encode(signature).decode(), "verifier": ""}],
        }
        with pytest.raises(Rejected, match="another content hash"):
            self.check(
                {"kind": "dsse", "apiVersion": "0.0.1", "spec": spec},
                ("dsse", "0.0.1"),
                envelope=envelope,
            )

    def test_a_dsse_entry_that_records_another_signature_is_rejected(self) -> None:
        import hashlib

        _, envelope, payload, signature = self.parts()
        good = {"algorithm": "sha256", "value": hashlib.sha256(payload).hexdigest()}
        other = base64.b64encode(signature[:-1] + b"\x00").decode()
        for signatures in ([{"signature": other, "verifier": ""}], []):
            spec = {"payloadHash": good, "signatures": signatures}
            with pytest.raises(Rejected, match="another signature than the envelope's"):
                self.check(
                    {"kind": "dsse", "apiVersion": "0.0.1", "spec": spec},
                    ("dsse", "0.0.1"),
                    envelope=envelope,
                )

    def test_an_entry_signed_with_another_key_is_rejected(self) -> None:
        import hashlib

        bundle, envelope, payload, signature = self.parts()
        good = {"algorithm": "sha256", "value": hashlib.sha256(payload).hexdigest()}
        certificate = Certificate.from_der(
            base64.b64decode(bundle["verificationMaterial"]["certificate"]["rawBytes"])
        )
        for verifier in (
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            b"\xff",
        ):
            spec = {
                "payloadHash": good,
                "signatures": [
                    {
                        "signature": base64.b64encode(signature).decode(),
                        "verifier": base64.b64encode(verifier).decode(),
                    }
                ],
            }
            for registry in (None, "SHA256:x"):
                with pytest.raises(Rejected, match="signed with another key than the bundle's"):
                    sigstore_bundle.Bodies.check(
                        {"kind": "dsse", "apiVersion": "0.0.1", "spec": spec},
                        ("dsse", "0.0.1"),
                        certificate if registry is None else None,
                        registry,
                        TrustRoot.production(),
                        envelope,
                        None,
                        None,
                    )

    def test_an_intoto_entry_is_checked_against_the_envelope_field_by_field(self) -> None:
        import hashlib

        _, envelope, payload, signature = self.parts("npm-provenance-intoto")
        good_hash = {"algorithm": "sha256", "value": hashlib.sha256(payload).hexdigest()}
        double = base64.b64encode(base64.b64encode(signature)).decode()
        logged = {
            "payloadType": envelope["payloadType"],
            "signatures": [{"sig": double, "publicKey": ""}],
        }

        def entry(**changes: Any) -> dict[str, Any]:
            content = {"payloadHash": good_hash, "envelope": copy.deepcopy(logged)}
            content.update(changes)
            return {"kind": "intoto", "apiVersion": "0.0.2", "spec": {"content": content}}

        def run(body: dict[str, Any], message: str) -> None:
            with pytest.raises(Rejected, match=message):
                self.check(body, ("intoto", "0.0.2"), envelope=envelope)

        run(entry(payloadHash={"algorithm": "sha256", "value": "00" * 32}), "another content hash")
        run(entry(envelope={**logged, "payloadType": "other"}), "another payload type")
        run(entry(envelope={**logged, "signatures": []}), "other than one signature")
        wrong = base64.b64encode(base64.b64encode(signature[:-1] + b"\x00")).decode()
        run(
            entry(envelope={**logged, "signatures": [{"sig": wrong, "publicKey": ""}]}),
            "another signature than the envelope's",
        )
        run(entry(), "signed with another key than the bundle's")

    def test_a_hashedrekord_entry_is_checked_against_the_message(self) -> None:
        bundle, digest, _ = Real.load("maven-message-signature")
        message = bundle["messageSignature"]
        certificate = Certificate.from_der(
            base64.b64decode(bundle["verificationMaterial"]["certificate"]["rawBytes"])
        )

        def entry(value: str, signature: str, key: str) -> dict[str, Any]:
            return {
                "kind": "hashedrekord",
                "apiVersion": "0.0.1",
                "spec": {
                    "data": {"hash": {"algorithm": "sha256", "value": value}},
                    "signature": {"content": signature, "publicKey": {"content": key}},
                },
            }

        kind = ("hashedrekord", "0.0.1")
        stated = base64.b64encode(b"x").decode()
        with pytest.raises(BundleError, match="needs a pinned digest to check"):
            self.check(entry(digest, message["signature"], stated), kind, message=message)
        with pytest.raises(Rejected, match="another content hash"):
            self.check(
                entry("00" * 32, message["signature"], stated),
                kind,
                message=message,
                digest_hex=digest,
            )
        with pytest.raises(Rejected, match="another signature than the bundle's"):
            self.check(entry(digest, stated, stated), kind, message=message, digest_hex=digest)
        with pytest.raises(Rejected, match="another key than the bundle's"):
            self.check(
                entry(digest, message["signature"], stated),
                kind,
                message=message,
                digest_hex=digest,
                certificate=certificate,
            )

    def test_a_certificate_in_pem_is_the_same_key_as_the_bundles(self) -> None:
        bundle, _, _ = Real.load("npm-provenance-dsse")
        raw = base64.b64decode(bundle["verificationMaterial"]["certificate"]["rawBytes"])
        certificate = Certificate.from_der(raw)
        pem = (
            b"-----BEGIN CERTIFICATE-----\n"
            + base64.encodebytes(raw)
            + b"-----END CERTIFICATE-----\n"
        )
        sigstore_bundle.Bodies._same_key(pem, certificate, None, TrustRoot.production())


class TestTheContent:
    def test_a_dsse_envelope_needs_exactly_one_signature(self) -> None:
        def two(bundle: dict[str, Any]) -> None:
            signatures = bundle["dsseEnvelope"]["signatures"]
            signatures.append(signatures[0])

        Real.refused("npm-provenance-dsse", two, BundleError, "other than one signature")

    def test_the_envelope_signature_is_checked_apart_from_the_entry(self, monkeypatch) -> None:
        monkeypatch.setattr(sigstore_bundle.Bodies, "check", staticmethod(lambda *a: None))

        def flip(bundle: dict[str, Any]) -> None:
            raw = bytearray(base64.b64decode(bundle["dsseEnvelope"]["signatures"][0]["sig"]))
            raw[-1] ^= 1
            bundle["dsseEnvelope"]["signatures"][0]["sig"] = base64.b64encode(bytes(raw)).decode()

        Real.refused("npm-provenance-dsse", flip, Rejected, "envelope's signature does not verify")

    def test_the_pre_authentication_encoding_is_dssev1(self) -> None:
        assert BundleVerifier.pae("t/x", b"abc") == b"DSSEv1 3 t/x 3 abc"
        assert BundleVerifier.pae("é", b"") == b"DSSEv1 2 \xc3\xa9 0 "

    @pytest.mark.parametrize(
        ("digest", "algorithm"),
        [(None, "sha256"), ("aa" * 32, "sha512"), ("aa" * 32, None)],
    )
    def test_a_message_signature_needs_a_pinned_sha256_digest(self, digest, algorithm) -> None:
        bundle, _, _ = Real.load("maven-message-signature")
        with pytest.raises(BundleError, match="needs a pinned sha256 digest"):
            BundleVerifier._message(bundle["messageSignature"], digest, algorithm)

    def test_a_message_signature_over_another_digest_is_rejected(self) -> None:
        bundle, digest, _ = Real.load("maven-message-signature")
        message = bundle["messageSignature"]
        with pytest.raises(Rejected, match="signs another digest than the pinned one"):
            BundleVerifier._message(message, "aa" * 32, "SHA256")
        wrong_algorithm = {
            **message,
            "messageDigest": {**message["messageDigest"], "algorithm": "SHA2_512"},
        }
        with pytest.raises(Rejected, match="another digest"):
            BundleVerifier._message(wrong_algorithm, digest, "sha256")
        digest_bytes, _ = BundleVerifier._message(message, digest, "SHA256")
        assert digest_bytes == bytes.fromhex(digest)

    def test_a_message_signature_that_is_not_der_is_rejected(self, monkeypatch) -> None:
        monkeypatch.setattr(sigstore_bundle.Bodies, "check", staticmethod(lambda *a: None))

        def junk(bundle: dict[str, Any]) -> None:
            bundle["messageSignature"]["signature"] = base64.b64encode(b"not der").decode()

        Real.refused("maven-message-signature", junk, Rejected, "not a DER ECDSA signature")

    def test_a_message_signature_that_does_not_verify_is_rejected(self, monkeypatch) -> None:
        monkeypatch.setattr(sigstore_bundle.Bodies, "check", staticmethod(lambda *a: None))

        def flip(bundle: dict[str, Any]) -> None:
            raw = bytearray(base64.b64decode(bundle["messageSignature"]["signature"]))
            raw[-1] ^= 1
            bundle["messageSignature"]["signature"] = base64.b64encode(bytes(raw)).decode()

        Real.refused(
            "maven-message-signature", flip, Rejected, "does not verify over the pinned digest"
        )

    def test_each_key_family_has_its_own_hash(self) -> None:
        p256 = PublicKey("ec", (Ecdsa.P256, (1, 2)), b"")
        p384 = PublicKey("ec", (Ecdsa.P384, (1, 2)), b"")
        assert BundleVerifier._hash_for(p256) == "sha256"
        assert BundleVerifier._hash_for(p384) == "sha384"
        assert BundleVerifier._hash_for(PublicKey("ed25519", b"", b"")) is None
        assert BundleVerifier._hash_for(PublicKey("rsa", (1, 3), b"")) == "sha256"

    def test_an_ecdsa_signature_is_two_integers(self) -> None:
        assert BundleVerifier._ecdsa_rs(bytes.fromhex("3006020101020102")) == (1, 2)
        with pytest.raises(DerError, match="wrong shape"):
            BundleVerifier._ecdsa_rs(bytes.fromhex("3009020101020102020103"))


class TestStrictReading:
    def test_a_field_must_be_present_and_of_its_type(self) -> None:
        assert Strict.field({"a": [1]}, "a", list) == [1]
        for container in ({"a": "x"}, {}, {"a": True}, [], None):
            with pytest.raises(BundleError):
                Strict.field(container, "a", list if container != {"a": True} else int)

    def test_a_bool_is_not_a_number(self) -> None:
        with pytest.raises(BundleError, match="is missing or not a int"):
            Strict.field({"a": True}, "a", int)
        assert Strict.field({"a": True}, "a", bool) is True

    @pytest.mark.parametrize(("value", "expected"), [(0, 0), (7, 7), ("0", 0), ("12", 12)])
    def test_an_integer_is_a_number_or_its_digits(self, value, expected) -> None:
        assert Strict.integer({"n": value}, "n") == expected

    @pytest.mark.parametrize("value", [True, "01", "1.5", "-3", "", None, 1.5, [1]])
    def test_anything_else_is_not_a_non_negative_integer(self, value) -> None:
        with pytest.raises(BundleError, match="n is not a non-negative integer"):
            Strict.integer({"n": value}, "n")
        with pytest.raises(BundleError):
            Strict.integer([], "n")

    def test_base64_is_read_only_in_its_canonical_form(self) -> None:
        assert Strict.b64("QQ==") == b"A"
        for text in ("QR==", "QQ", "Q Q=", "!!!!"):
            with pytest.raises(BundleError, match="base64"):
                Strict.b64(text)

    def test_a_time_is_iso_8601_or_absent(self) -> None:
        assert Strict.time(None) is None
        assert Strict.time("2024-05-06T07:08:09Z") == dt.datetime(
            2024, 5, 6, 7, 8, 9, tzinfo=dt.UTC
        )
        with pytest.raises(BundleError, match="a time that is not text"):
            Strict.time(5)
        with pytest.raises(BundleError, match="a time not in ISO 8601"):
            Strict.time("yesterday")


class TestAMessageSignatureOfAnotherKind:
    def test_a_key_this_cannot_check_against_a_sha256_digest_is_not_checked(
        self, monkeypatch
    ) -> None:
        monkeypatch.setattr(BundleVerifier, "_hash_for", staticmethod(lambda key: "sha512"))
        Real.refused(
            "maven-message-signature",
            lambda b: None,
            BundleError,
            "cannot check against the pinned digest",
        )
