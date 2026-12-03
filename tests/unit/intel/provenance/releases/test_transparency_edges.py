"""Transparency-log proofs (`intel/provenance/transparency.py`): Merkle inclusion proofs checked against a reference tree built here, signed
checkpoints in the C2SP note form, a log's entry timestamp, and the certificate timestamps a certificate carries. Keys and trees are made here;
a log key that must verify an ECDSA signature is a recorder that shows what it was asked to verify."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, ClassVar

import pytest

from cordon_scanner.foundation.signatures.der import DerError
from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer
from cordon_scanner.intel.provenance.transparency import (
    Checkpoint,
    DerWriter,
    EmbeddedTimestamps,
    Merkle,
    SignedEntryTimestamp,
    _Tls,
)
from cordon_scanner.intel.provenance.x509 import Certificate, PublicKey
from kits.derkit import Asn1
from support import ROOT

SCT_LIST = "1.3.6.1.4.1.11129.2.4.2"


class Reference:
    """The Merkle tree of RFC 9162 2.1, written the plain recursive way."""

    @staticmethod
    def root(leaves: list[bytes]) -> bytes:
        if len(leaves) == 1:
            return Merkle.leaf(leaves[0])
        k = 1
        while k * 2 < len(leaves):
            k *= 2
        return Merkle.node(Reference.root(leaves[:k]), Reference.root(leaves[k:]))

    @staticmethod
    def path(index: int, leaves: list[bytes]) -> list[bytes]:
        if len(leaves) == 1:
            return []
        k = 1
        while k * 2 < len(leaves):
            k *= 2
        if index < k:
            return [*Reference.path(index, leaves[:k]), Reference.root(leaves[k:])]
        return [*Reference.path(index - k, leaves[k:]), Reference.root(leaves[:k])]


class TestAnInclusionProof:
    LEAVES: ClassVar[list[bytes]] = [f"entry {i}".encode() for i in range(11)]

    def test_the_hashes_are_the_prefixed_sha256_of_rfc_9162(self) -> None:
        assert Merkle.leaf(b"x") == hashlib.sha256(b"\x00x").digest()
        assert (
            Merkle.node(b"a" * 32, b"b" * 32)
            == hashlib.sha256(b"\x01" + b"a" * 32 + b"b" * 32).digest()
        )

    @pytest.mark.parametrize("size", list(range(1, 12)))
    def test_every_leaf_of_every_tree_size_reaches_the_root(self, size: int) -> None:
        leaves = self.LEAVES[:size]
        root = Reference.root(leaves)
        for index in range(size):
            proof = Reference.path(index, leaves)
            assert Merkle.root_from_proof(index, size, Merkle.leaf(leaves[index]), proof) == root

    def test_a_leaf_that_is_not_the_one_proven_reaches_another_root(self) -> None:
        leaves = self.LEAVES[:7]
        proof = Reference.path(3, leaves)
        assert Merkle.root_from_proof(3, 7, Merkle.leaf(b"forged"), proof) != Reference.root(leaves)

    def test_a_proof_given_for_another_index_reaches_another_root_or_none(self) -> None:
        leaves = self.LEAVES[:7]
        proof = Reference.path(3, leaves)
        wrong = Merkle.root_from_proof(4, 7, Merkle.leaf(leaves[3]), proof)
        assert wrong != Reference.root(leaves)

    @pytest.mark.parametrize(("index", "size"), [(-1, 5), (5, 5), (9, 5), (0, 0)])
    def test_an_index_outside_the_tree_has_no_root(self, index: int, size: int) -> None:
        assert Merkle.root_from_proof(index, size, b"\x00" * 32, []) is None

    def test_a_proof_that_is_too_long_or_too_short_has_no_root(self) -> None:
        leaves = self.LEAVES[:7]
        proof = Reference.path(3, leaves)
        leaf = Merkle.leaf(leaves[3])
        assert Merkle.root_from_proof(3, 7, leaf, [*proof, b"\x00" * 32]) is None
        assert Merkle.root_from_proof(3, 7, leaf, proof[:-1]) is None
        assert Merkle.root_from_proof(0, 1, Merkle.leaf(b"only"), [b"\x00" * 32]) is None

    def test_a_hash_that_is_not_32_bytes_ends_the_proof(self) -> None:
        leaves = self.LEAVES[:4]
        proof = Reference.path(1, leaves)
        proof[0] = proof[0][:31]
        assert Merkle.root_from_proof(1, 4, Merkle.leaf(leaves[1]), proof) is None

    def test_a_single_leaf_tree_is_its_own_root_with_no_path(self) -> None:
        assert Merkle.root_from_proof(0, 1, Merkle.leaf(b"only"), []) == Merkle.leaf(b"only")


EM = Checkpoint.EM_DASH


class Notes:
    SIGNER = Ed25519Signer.generate()
    ROOT_HASH = hashlib.sha256(b"tree").digest()

    @classmethod
    def key(cls) -> PublicKey:
        spki = Asn1.seq(Asn1.seq(Asn1.oid("1.3.101.112")), Asn1.bits(cls.SIGNER.public))
        return PublicKey.from_spki(spki)

    @staticmethod
    def body(origin: str = "log.example", size: int = 7, root: bytes = ROOT_HASH) -> str:
        return f"{origin}\n{size}\n{base64.b64encode(root).decode()}\n"

    @classmethod
    def signed(cls, origin: str = "log.example", name: str | None = None, **keywords: Any) -> str:
        body = cls.body(origin, **keywords)
        name = name if name is not None else origin
        hint = hashlib.sha256(name.encode() + b"\n\x01" + cls.SIGNER.public).digest()[:4]
        blob = base64.b64encode(hint + cls.SIGNER.sign(body.encode())).decode()
        return f"{body}\n{EM} {name} {blob}\n"


class TestACheckpointIsRefusedWhenItIsNot:
    def test_a_signed_one_is_read(self) -> None:
        parsed = Checkpoint.parse(Notes.signed())
        assert (parsed.origin, parsed.size, parsed.root) == ("log.example", 7, Notes.ROOT_HASH)
        assert parsed.body == Notes.body().encode() and [n for n, _ in parsed.signatures] == [
            "log.example"
        ]

    def test_a_size_of_zero_is_a_size(self) -> None:
        assert Checkpoint.parse(Notes.signed(size=0)).size == 0

    def test_blank_lines_among_the_signatures_are_skipped(self) -> None:
        text = Notes.signed() + "\n\n"
        assert len(Checkpoint.parse(text).signatures) == 1

    @pytest.mark.parametrize(
        ("text", "message"),
        [
            ("log\n5\n" + base64.b64encode(b"x" * 32).decode() + "\n", "without signatures"),
            ("log\n5\n\n" + f"{EM} n AAAAAAAA\n", "a checkpoint body too short"),
            (
                "log\nfive\n" + base64.b64encode(b"x" * 32).decode() + "\n\n",
                "size that is not a number",
            ),
            (
                "log\n05\n" + base64.b64encode(b"x" * 32).decode() + "\n\n",
                "size that is not a number",
            ),
            (
                "log\n-5\n" + base64.b64encode(b"x" * 32).decode() + "\n\n",
                "size that is not a number",
            ),
            ("log\n5\n" + base64.b64encode(b"short").decode() + "\n\n", "root of the wrong length"),
            ("log\n5\nA\n\n", "Invalid base64"),
            (
                "log\n5\n" + base64.b64encode(b"x" * 32).decode() + "\n\nnot a signature line\n",
                "not in the note format",
            ),
            (
                "log\n5\n"
                + base64.b64encode(b"x" * 32).decode()
                + f"\n\n{EM} n "
                + base64.b64encode(b"abc").decode()
                + "\n",
                "signature too short",
            ),
        ],
    )
    def test_each_malformation(self, text: str, message: str) -> None:
        with pytest.raises((DerError, ValueError), match=message):
            Checkpoint.parse(text)


class TestWhoSignedACheckpoint:
    def test_the_logs_own_key_over_the_body_signs_it(self) -> None:
        assert Checkpoint.parse(Notes.signed()).signed_by(Notes.key()) is True

    def test_another_key_does_not(self) -> None:
        other = Ed25519Signer.generate()
        spki = Asn1.seq(Asn1.seq(Asn1.oid("1.3.101.112")), Asn1.bits(other.public))
        assert Checkpoint.parse(Notes.signed()).signed_by(PublicKey.from_spki(spki)) is False

    def test_a_body_that_has_changed_is_not_signed(self) -> None:
        text = Notes.signed()
        parsed = Checkpoint.parse(text.replace("\n7\n", "\n8\n", 1))
        assert parsed.signed_by(Notes.key()) is False

    def test_rekors_origin_with_a_tree_id_is_signed_by_its_name_alone(self) -> None:
        parsed = Checkpoint.parse(Notes.signed(origin="rekor.example - 1234", name="rekor.example"))
        assert parsed.signed_by(Notes.key()) is True

    def test_a_signature_by_another_name_is_not_the_logs(self) -> None:
        parsed = Checkpoint.parse(Notes.signed(origin="log.example", name="someone.else"))
        assert parsed.signed_by(Notes.key()) is False

    def test_a_signature_with_another_key_hint_is_passed_over(self) -> None:
        text = Notes.signed()
        head, _, line = text.rpartition(f"{EM} log.example ")
        raw = bytearray(base64.b64decode(line.strip()))
        raw[0] ^= 0xFF
        forged = head + f"{EM} log.example " + base64.b64encode(bytes(raw)).decode() + "\n"
        assert Checkpoint.parse(forged).signed_by(Notes.key()) is False

    def test_the_hint_of_a_key_that_is_not_ed25519_is_the_start_of_the_hash_of_its_key(
        self,
    ) -> None:
        import json as _json

        data = _json.loads(
            (
                ROOT / "tests" / "unit" / "data" / "wycheproof" / "ecdsa_secp256r1_sha256_test.json"
            ).read_text(encoding="utf-8")
        )
        spki = bytes.fromhex(data["testGroups"][0]["publicKeyDer"])
        key = PublicKey.from_spki(spki)
        assert Checkpoint.key_hint("log", key) == hashlib.sha256(spki).digest()[:4]


class TestARecordedEntryTimestamp:
    def test_the_signed_summary_is_canonical_json(self) -> None:
        payload = SignedEntryTimestamp.payload("Ym9keQ==", 1700000000, "ab" * 32, 42)
        assert payload == (
            b'{"body":"Ym9keQ==","integratedTime":1700000000,"logID":"'
            + b"ab" * 32
            + b'","logIndex":42}'
        )
        assert json.loads(payload)["logIndex"] == 42

    def test_a_signature_over_the_summary_by_the_logs_key_verifies_and_another_does_not(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        data = json.loads(
            (
                ROOT / "tests" / "unit" / "data" / "wycheproof" / "ecdsa_secp256r1_sha256_test.json"
            ).read_text(encoding="utf-8")
        )
        group = next(
            g for g in data["testGroups"] if any(t["result"] == "valid" for t in g["tests"])
        )
        test = next(t for t in group["tests"] if t["result"] == "valid")
        key = PublicKey.from_spki(bytes.fromhex(group["publicKeyDer"]))
        monkeypatch.setattr(
            SignedEntryTimestamp, "payload", staticmethod(lambda *a: bytes.fromhex(test["msg"]))
        )
        signature = bytes.fromhex(test["sig"])
        assert SignedEntryTimestamp.verify(key, signature, "b", 1, "id", 0) is True
        assert (
            SignedEntryTimestamp.verify(
                key, signature[:-1] + bytes([signature[-1] ^ 1]), "b", 1, "id", 0
            )
            is False
        )


class Certs:
    """A certificate whose extensions are given, signed by a key made here."""

    KEY = Ed25519Signer.generate()

    @staticmethod
    def extension(oid: str, value: bytes) -> bytes:
        return Asn1.seq(Asn1.oid(oid), Asn1.octets(value))

    @classmethod
    def make(cls, extensions: list[bytes]) -> Certificate:
        algorithm = Asn1.seq(Asn1.oid("1.3.101.112"))
        fields = [
            Asn1.tlv(0xA0, Asn1.integer(2)),
            Asn1.integer(9),
            algorithm,
            Asn1.name("Issuer"),
            Asn1.seq(Asn1.utc("200101000000Z"), Asn1.utc("400101000000Z")),
            Asn1.name("Subject"),
            Asn1.seq(Asn1.seq(Asn1.oid("1.3.101.112")), Asn1.bits(cls.KEY.public)),
            Asn1.tlv(0xA3, Asn1.seq(*extensions)),
        ]
        tbs = Asn1.seq(*fields)
        return Certificate.from_der(Asn1.seq(tbs, algorithm, Asn1.bits(cls.KEY.sign(tbs))))

    @staticmethod
    def sct(
        log_id: bytes = b"L" * 32,
        timestamp: int = 1_700_000_000_000,
        extensions: bytes = b"",
        hash_alg: int = 4,
        signature: bytes = b"sig",
        version: int = 0,
    ) -> bytes:
        item = (
            bytes([version]) + log_id + timestamp.to_bytes(8, "big")
            + len(extensions).to_bytes(2, "big") + extensions
            + bytes([hash_alg, 3]) + len(signature).to_bytes(2, "big") + signature
        )  # fmt: skip
        return len(item).to_bytes(2, "big") + item

    @classmethod
    def with_scts(cls, *scts: bytes, trailing: bytes = b"") -> Certificate:
        listed = b"".join(scts)
        data = len(listed).to_bytes(2, "big") + listed + trailing
        return cls.make(
            [
                cls.extension("2.5.29.15", Asn1.seq()),
                cls.extension(SCT_LIST, Asn1.octets(data)),
            ]
        )


class Recorder:
    """A log key that says what it was asked to verify."""

    def __init__(self, accepts: bool = True) -> None:
        self.asked: list[tuple[bytes, bytes, str | None]] = []
        self.answer = accepts

    def verify(self, message: bytes, signature: bytes, hash_name: str | None) -> bool:
        self.asked.append((message, signature, hash_name))
        return self.answer


class TestTheTimestampsACertificateCarries:
    def test_a_certificate_with_none_has_none(self) -> None:
        assert (
            EmbeddedTimestamps.parse(Certs.make([Certs.extension("2.5.29.15", Asn1.seq())])) == []
        )

    def test_each_is_read_field_by_field(self) -> None:
        cert = Certs.with_scts(
            Certs.sct(log_id=b"A" * 32, timestamp=5, extensions=b"ex", signature=b"one"),
            Certs.sct(log_id=b"B" * 32, timestamp=6, hash_alg=2, signature=b"two"),
        )
        found = EmbeddedTimestamps.parse(cert)
        assert [
            (s["log_id"], s["timestamp"], s["extensions"], s["hash"], s["signature"]) for s in found
        ] == [
            (b"A" * 32, 5, b"ex", 4, b"one"),
            (b"B" * 32, 6, b"", 2, b"two"),
        ]

    def test_a_version_other_than_the_first_is_refused(self) -> None:
        with pytest.raises(DerError, match="an SCT version not 1"):
            EmbeddedTimestamps.parse(Certs.with_scts(Certs.sct(version=1)))

    def test_a_list_cut_short_is_refused(self) -> None:
        cert = Certs.with_scts(Certs.sct()[:-3])
        with pytest.raises(DerError, match="past its end"):
            EmbeddedTimestamps.parse(cert)

    def test_bytes_after_the_list_are_refused(self) -> None:
        with pytest.raises(DerError, match="bytes after a TLS structure"):
            EmbeddedTimestamps.parse(Certs.with_scts(Certs.sct(), trailing=b"x"))

    def test_bytes_after_one_item_inside_the_list_are_refused(self) -> None:
        item = Certs.sct()
        padded = (len(item) - 2 + 1).to_bytes(2, "big") + item[2:] + b"x"
        with pytest.raises(DerError, match="bytes after a TLS structure"):
            EmbeddedTimestamps.parse(Certs.with_scts(padded))

    def test_the_precertificate_is_the_certificate_less_the_timestamp_list(self) -> None:
        other = Certs.extension("2.5.29.15", Asn1.seq())
        with_list = Certs.with_scts(Certs.sct())
        without = Certs.make([other])
        assert EmbeddedTimestamps.precert_tbs(with_list) == without.tbs

    def test_a_certificate_with_no_list_is_its_own_precertificate(self) -> None:
        cert = Certs.make([Certs.extension("2.5.29.15", Asn1.seq())])
        assert EmbeddedTimestamps.precert_tbs(cert) == cert.tbs


class TestWhichTimestampsVerify:
    ISSUER = b"issuer public key info"

    def expected(
        self, cert: Certificate, timestamp: int = 1_700_000_000_000, extensions: bytes = b""
    ) -> bytes:
        tbs = EmbeddedTimestamps.precert_tbs(cert)
        return (
            b"\x00\x00" + timestamp.to_bytes(8, "big") + b"\x00\x01"
            + hashlib.sha256(self.ISSUER).digest()
            + len(tbs).to_bytes(3, "big") + tbs
            + len(extensions).to_bytes(2, "big") + extensions
        )  # fmt: skip

    def test_the_log_is_asked_to_verify_the_precertificate_it_signed(self) -> None:
        cert = Certs.with_scts(Certs.sct(extensions=b"ex", signature=b"the-sig"))
        key = Recorder()
        good = EmbeddedTimestamps.verify(cert, self.ISSUER, {b"L" * 32: key})  # type: ignore[dict-item]
        assert good == 1
        assert key.asked == [(self.expected(cert, extensions=b"ex"), b"the-sig", "sha256")]

    def test_a_signature_the_log_rejects_is_not_counted(self) -> None:
        cert = Certs.with_scts(Certs.sct())
        assert EmbeddedTimestamps.verify(cert, self.ISSUER, {b"L" * 32: Recorder(False)}) == 0  # type: ignore[dict-item]

    def test_a_log_that_is_not_pinned_is_not_asked(self) -> None:
        cert = Certs.with_scts(Certs.sct())
        assert EmbeddedTimestamps.verify(cert, self.ISSUER, {b"Z" * 32: Recorder()}) == 0  # type: ignore[dict-item]

    def test_a_timestamp_signed_with_another_hash_is_not_asked(self) -> None:
        cert = Certs.with_scts(Certs.sct(hash_alg=2))
        key = Recorder()
        assert EmbeddedTimestamps.verify(cert, self.ISSUER, {b"L" * 32: key}) == 0  # type: ignore[dict-item]
        assert key.asked == []

    def test_each_timestamp_is_counted_on_its_own(self) -> None:
        cert = Certs.with_scts(
            Certs.sct(log_id=b"A" * 32), Certs.sct(log_id=b"B" * 32), Certs.sct(log_id=b"C" * 32)
        )
        logs = {b"A" * 32: Recorder(), b"B" * 32: Recorder(False)}
        assert EmbeddedTimestamps.verify(cert, self.ISSUER, logs) == 1  # type: ignore[arg-type]

    def test_a_certificate_with_no_timestamps_has_none_to_verify(self) -> None:
        cert = Certs.make([Certs.extension("2.5.29.15", Asn1.seq())])
        assert EmbeddedTimestamps.verify(cert, self.ISSUER, {b"L" * 32: Recorder()}) == 0  # type: ignore[dict-item]

    def test_a_list_that_does_not_parse_has_none_to_verify(self) -> None:
        cert = Certs.with_scts(Certs.sct(version=1))
        assert EmbeddedTimestamps.verify(cert, self.ISSUER, {b"L" * 32: Recorder()}) == 0  # type: ignore[dict-item]


class TestTheWriterAndTheReader:
    @pytest.mark.parametrize("size", [0, 1, 127, 128, 255, 256, 70000])
    def test_a_length_is_written_in_its_fewest_bytes(self, size: int) -> None:
        written = DerWriter.tlv(0x04, b"x" * size)
        assert Asn1.tlv(0x04, b"x" * size) == written

    def test_integers_and_vectors_are_read_big_endian_and_bounded(self) -> None:
        reader = _Tls(b"\x00\x02ab\x01\x02")
        assert reader.vector(2) == b"ab"
        assert reader.uint(1) == 1
        assert not reader.at_end()
        assert reader.uint(1) == 2 and reader.at_end()
        reader.done()

    def test_a_read_past_the_end_is_refused(self) -> None:
        with pytest.raises(DerError, match="past its end"):
            _Tls(b"\x00").uint(2)

    def test_bytes_left_over_are_refused_by_done(self) -> None:
        reader = _Tls(b"ab")
        reader.take(1)
        with pytest.raises(DerError, match="bytes after a TLS structure"):
            reader.done()
