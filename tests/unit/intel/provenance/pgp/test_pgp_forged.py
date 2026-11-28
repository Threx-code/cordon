"""`intel/provenance/pgp` on keys and signatures made to the standard in `pgp_forge`: the packet
framing, the key and signature readers, and what a certificate's self-signatures decide.

Each case builds the bytes the standard describes, so the refusals (a truncated header, a key with
parameters that are not valid, a signing subkey with no back-signature) are checked against input
no real publisher would send."""

from __future__ import annotations

import datetime as dt
import hashlib

import pytest
from pgp_forge import BASE, ED25519_OID, Forge, Identity, Wire

from cordon_scanner.foundation.signatures.ecdsa import Ecdsa
from cordon_scanner.intel.provenance.pgp import (
    Certs,
    Cleartext,
    Key,
    Packets,
    PgpError,
    Signature,
)

NOW = dt.datetime(2025, 1, 1, tzinfo=dt.UTC)
ALICE = Identity(b"\x01" * 32)
SUB = Identity(b"\x02" * 32, created=BASE + dt.timedelta(hours=1))
V6 = Identity(b"\x03" * 32, version=6)


class Kit:
    """Helpers the tests below share."""

    @staticmethod
    def day(n: int) -> dt.datetime:
        return BASE + dt.timedelta(days=n)


class TestPacketFraming:
    def test_each_length_form_reads_back_its_body(self) -> None:
        body = bytes(range(200))
        old = bytes([0x80 | (6 << 2) | 1]) + len(body).to_bytes(2, "big") + body
        old_one = bytes([0x80 | (13 << 2)]) + bytes([5]) + b"alice"
        old_four = bytes([0x80 | (2 << 2) | 2]) + (3).to_bytes(4, "big") + b"abc"
        data = (
            Wire.frame(6, b"x" * 10)
            + Wire.frame(13, body)
            + Wire.frame(2, b"y" * 9000)
            + old
            + old_one
            + old_four
        )
        assert Packets.read(data) == [
            (6, b"x" * 10),
            (13, body),
            (2, b"y" * 9000),
            (6, body),
            (13, b"alice"),
            (2, b"abc"),
        ]

    def test_more_packets_than_a_keyring_holds_is_refused(self, monkeypatch) -> None:
        monkeypatch.setattr(Packets, "MAX_PACKETS", 2)
        assert len(Packets.read(Wire.frame(13, b"a") * 2)) == 2
        with pytest.raises(PgpError, match="more packets than a keyring holds"):
            Packets.read(Wire.frame(13, b"a") * 3)

    @pytest.mark.parametrize(
        ("data", "message"),
        [
            (b"\x06", "not a packet header"),
            (b"\xc6", "truncated packet header"),
            (b"\xc6\xc0", "truncated packet length"),
            (b"\xc6\xff\x00\x00\x00", "truncated packet length"),
            (b"\xc6\xe0abc", "partial body length"),
            (b"\x9b", "indeterminate length"),
            (b"\x81\x00", "truncated packet length"),
            (b"\x80\x05ab", "packet past the end"),
            (b"\xc6\x05ab", "packet past the end"),
        ],
    )
    def test_a_malformed_header_is_refused_with_its_reason(self, data: bytes, message: str) -> None:
        with pytest.raises(PgpError, match=message):
            Packets.read(data)


class TestKeys:
    def test_a_version_4_key_is_fingerprinted_by_sha1_over_its_framed_body(self) -> None:
        key = Key.parse(ALICE.body)
        assert (key.version, key.algorithm) == (4, 22)
        assert key.fingerprint == ALICE.fingerprint
        assert key.key_id == ALICE.fingerprint[-8:]
        assert key.created == BASE
        assert key.framed() == ALICE.framed
        assert key.material == ALICE.signer.public

    def test_a_version_6_key_is_fingerprinted_by_sha256_and_named_by_its_first_octets(self) -> None:
        key = Key.parse(V6.body)
        assert (key.version, key.algorithm) == (6, 27)
        assert key.fingerprint == V6.fingerprint
        assert len(key.fingerprint) == 32
        assert key.key_id == V6.fingerprint[:8]
        assert key.framed() == V6.framed
        assert key.material == V6.signer.public

    def test_bytes_after_the_key_material_are_refused(self) -> None:
        with pytest.raises(PgpError, match="bytes after a key's material"):
            Key.parse(ALICE.body + b"\x00")
        wide = bytearray(V6.body)
        wide[6:10] = (33).to_bytes(4, "big")
        with pytest.raises(PgpError, match="bytes after a key's material"):
            Key.parse(bytes(wide) + b"\x00")

    def test_another_version_is_refused(self) -> None:
        with pytest.raises(PgpError, match="version 5 key"):
            Key.parse(b"\x05" + ALICE.body[1:])

    def test_an_encryption_key_is_read_for_its_fingerprint_and_never_verifies(self) -> None:
        body = bytes([4]) + Wire.stamp(BASE) + bytes([16]) + b"opaque elgamal material"
        key = Key.parse(body)
        assert key.material is None
        assert (
            key.fingerprint
            == hashlib.sha1(  # noqa: S324
                b"\x99" + len(body).to_bytes(2, "big") + body
            ).digest()
        )
        assert key.verifies(b"\x00" * 32, [1, 2], "sha256") is False

    def test_an_unknown_algorithm_is_refused(self) -> None:
        body = bytes([4]) + Wire.stamp(BASE) + bytes([99]) + b"\x00"
        with pytest.raises(PgpError, match="algorithm this does not read: 99"):
            Key.parse(body)

    def test_a_legacy_eddsa_key_must_be_ed25519(self) -> None:
        point = Wire.mpi(int.from_bytes(b"\x40" + b"\x09" * 32, "big"))
        head = bytes([4]) + Wire.stamp(BASE) + bytes([22])
        other_curve = head + bytes([3]) + b"\x2b\x65\x70" + point
        with pytest.raises(PgpError, match="EdDSA key that is not Ed25519"):
            Key.parse(other_curve)
        short = head + bytes([len(ED25519_OID)]) + ED25519_OID + Wire.mpi(1 << 100)
        with pytest.raises(PgpError, match="EdDSA key that is not Ed25519"):
            Key.parse(short)
        unmarked = Wire.mpi(int.from_bytes(b"\x41" + b"\x09" * 32, "big"))
        wrong_prefix = head + bytes([len(ED25519_OID)]) + ED25519_OID + unmarked
        with pytest.raises(PgpError, match="EdDSA key that is not Ed25519"):
            Key.parse(wrong_prefix)

    def test_a_p256_key_is_read_when_its_point_is_on_the_curve(self) -> None:
        curve = Ecdsa.P256
        point = b"\x04" + curve.gx.to_bytes(32, "big") + curve.gy.to_bytes(32, "big")
        oid = Wire.mpi(int.from_bytes(point, "big"))
        head = bytes([4]) + Wire.stamp(BASE) + bytes([19])
        key = Key.parse(head + bytes([8]) + bytes.fromhex("2a8648ce3d030107") + oid)
        assert key.material == (curve, (curve.gx, curve.gy))
        off_curve = b"\x04" + curve.gx.to_bytes(32, "big") + (curve.gy + 1).to_bytes(32, "big")
        bad = head + bytes([8]) + bytes.fromhex("2a8648ce3d030107")
        with pytest.raises(PgpError, match="parameters are not valid"):
            Key.parse(bad + Wire.mpi(int.from_bytes(off_curve, "big")))

    def test_an_ecdsa_curve_this_does_not_read_is_refused(self) -> None:
        head = bytes([4]) + Wire.stamp(BASE) + bytes([19])
        body = head + bytes([5]) + b"\x2b\x24\x03\x03\x02" + Wire.mpi(1 << 200)
        with pytest.raises(PgpError, match="ECDSA curve this does not read"):
            Key.parse(body)

    def test_an_rsa_key_under_1024_bits_is_refused(self) -> None:
        body = bytes([4]) + Wire.stamp(BASE) + bytes([1])
        body += Wire.mpi((1 << 511) | 12345 | 1) + Wire.mpi(65537)
        with pytest.raises(PgpError, match="parameters are not valid"):
            Key.parse(body)

    def test_an_rsa_signature_value_wider_than_the_modulus_does_not_verify(self) -> None:
        body = bytes([4]) + Wire.stamp(BASE) + bytes([1])
        modulus = (1 << 1023) | (1 << 700) | 0x1235
        body += Wire.mpi(modulus) + Wire.mpi(65537)
        key = Key.parse(body)
        assert key.verifies(b"\x00" * 32, [1 << 1024], "sha256") is False

    def test_a_key_does_not_verify_values_of_another_shape(self) -> None:
        key = Key.parse(ALICE.body)
        assert key.verifies(b"\x00" * 32, b"\x00" * 64, "sha256") is False
        assert key.verifies(b"\x00" * 32, [1], "sha256") is False
        assert key.verifies(b"\x00" * 32, [1 << 256, 1], "sha256") is False
        assert key.verifies(b"\x00" * 32, [1, 1 << 256], "sha256") is False
        v6 = Key.parse(V6.body)
        assert v6.verifies(b"\x00" * 32, b"\x00" * 63, "sha256") is False
        assert v6.verifies(b"\x00" * 32, [1, 2], "sha256") is False

    def test_a_wrong_ecdsa_signature_does_not_verify(self) -> None:
        curve = Ecdsa.P256
        point = b"\x04" + curve.gx.to_bytes(32, "big") + curve.gy.to_bytes(32, "big")
        head = bytes([4]) + Wire.stamp(BASE) + bytes([19, 8])
        body = head + bytes.fromhex("2a8648ce3d030107") + Wire.mpi(int.from_bytes(point, "big"))
        key = Key.parse(body)
        assert key.verifies(b"\x01" * 32, [12345, 67890], "sha256") is False

    def test_a_signature_made_by_each_ed25519_form_verifies_and_a_changed_digest_does_not(
        self,
    ) -> None:
        for who in (ALICE, V6):
            signed = b"the data"
            raw = Forge.signature(who, signed, 0)
            sig = Signature.parse(raw)
            key = Key.parse(who.body)
            assert sig.verified_by(key, signed) is True
            assert sig.verified_by(key, signed + b"!") is False


class TestSignatureReading:
    def test_a_version_6_signature_carries_its_salt_and_a_raw_ed25519_value(self) -> None:
        sig = Signature.parse(Forge.signature(V6, b"data", 0, salt=b"\x09" * 16))
        assert sig.version == 6
        assert sig.salt == b"\x09" * 16
        assert isinstance(sig.values, bytes)
        assert len(sig.values) == 64
        assert sig.created == Kit.day(1)

    def test_the_salt_is_hashed_so_another_salt_does_not_verify(self) -> None:
        raw = Forge.signature(V6, b"data", 0, salt=b"\x09" * 16)
        sig = Signature.parse(raw)
        key = Key.parse(V6.body)
        assert sig.verified_by(key, b"data") is True
        sig.salt = b"\x0a" * 16
        assert sig.verified_by(key, b"data") is False

    def test_a_version_6_signature_does_not_verify_under_a_version_4_key(self) -> None:
        sig = Signature.parse(Forge.signature(V6, b"data", 0))
        sig.algorithm = 22
        assert sig.verified_by(Key.parse(ALICE.body), b"data") is False

    def test_bytes_after_the_values_are_refused(self) -> None:
        with pytest.raises(PgpError, match="bytes after a signature's values"):
            Signature.parse(Forge.signature(ALICE, b"data", 0, trailing=b"\x00"))

    def test_another_version_is_refused(self) -> None:
        raw = bytearray(Forge.signature(ALICE, b"data", 0))
        raw[0] = 3
        with pytest.raises(PgpError, match="version 3 signature"):
            Signature.parse(bytes(raw))

    def test_an_algorithm_this_does_not_read_is_refused(self) -> None:
        raw = bytearray(Forge.signature(ALICE, b"data", 0))
        raw[2] = 18
        with pytest.raises(PgpError, match="signature algorithm this does not read: 18"):
            Signature.parse(bytes(raw))

    def test_expiry_and_key_expiry_are_read_and_zero_means_never(self) -> None:
        extra = Wire.subpacket(3, (3600).to_bytes(4, "big")) + Wire.subpacket(
            9, (86400).to_bytes(4, "big")
        )
        sig = Signature.parse(Forge.signature(ALICE, b"d", 0x13, extra=extra))
        assert sig.expires_after == 3600
        assert sig.key_expires_after == 86400
        never = Wire.subpacket(3, bytes(4)) + Wire.subpacket(9, bytes(4))
        sig = Signature.parse(Forge.signature(ALICE, b"d", 0x13, extra=never))
        assert sig.expires_after is None
        assert sig.key_expires_after is None

    def test_a_subpacket_with_a_two_octet_or_five_octet_length_is_read(self) -> None:
        filler = bytes(300)
        extra = Wire.subpacket(100, filler) + Wire.subpacket(27, b"\x03", wide=True)
        sig = Signature.parse(Forge.signature(ALICE, b"d", 0x13, extra=extra))
        assert sig.key_flags == 0x03
        assert sig.critical_unknown is False

    def test_an_empty_subpacket_is_refused(self) -> None:
        with pytest.raises(PgpError, match="an empty subpacket"):
            Signature.parse(Forge.signature(ALICE, b"d", 0, extra=b"\x00"))

    def test_the_unhashed_area_gives_issuer_hints_and_embedded_signatures_only(self) -> None:
        unhashed = (
            Wire.subpacket(16, b"\x11" * 8)
            + Wire.subpacket(33, bytes([4]) + b"\x22" * 20)
            + Wire.subpacket(32, b"embedded")
            + Wire.subpacket(2, Wire.stamp(Kit.day(500)))
            + Wire.subpacket(3, (5).to_bytes(4, "big"))
            + Wire.subpacket(27, b"\xff")
        )
        sig = Signature.parse(Forge.signature(ALICE, b"d", 0, unhashed=unhashed))
        assert b"\x11" * 8 in sig.issuer_ids
        assert b"\x22" * 20 in sig.issuer_fingerprints
        assert sig.embedded == [b"embedded"]
        # what the unhashed area says about time and flags is never believed
        assert sig.created == Kit.day(1)
        assert sig.expires_after is None
        assert sig.key_flags is None

    def test_a_hashed_embedded_signature_is_kept(self) -> None:
        sig = Signature.parse(
            Forge.signature(ALICE, b"d", 0x18, extra=Wire.subpacket(32, b"inner"))
        )
        assert sig.embedded == [b"inner"]

    def test_a_critical_subpacket_it_does_not_know_stops_the_signature_verifying(self) -> None:
        key = Key.parse(ALICE.body)
        unknown = Forge.signature(ALICE, b"d", 0, extra=Wire.subpacket(77, b"x", critical=True))
        sig = Signature.parse(unknown)
        assert sig.critical_unknown is True
        assert sig.verified_by(key, b"d") is False
        harmless = Forge.signature(ALICE, b"d", 0, extra=Wire.subpacket(5, b"x", critical=True))
        assert Signature.parse(harmless).critical_unknown is False
        quiet = Forge.signature(ALICE, b"d", 0, extra=Wire.subpacket(77, b"x"))
        assert Signature.parse(quiet).verified_by(key, b"d") is True

    def test_a_hash_this_does_not_compute_does_not_verify(self) -> None:
        sig = Signature.parse(Forge.signature(ALICE, b"d", 0))
        sig.hash_algorithm = 99
        assert sig.digest(b"d") is None
        assert sig.verified_by(Key.parse(ALICE.body), b"d") is False

    def test_a_signature_made_for_another_algorithm_does_not_verify(self) -> None:
        sig = Signature.parse(Forge.signature(ALICE, b"d", 0))
        assert sig.verified_by(Key.parse(V6.body), b"d") is False

    def test_the_left_16_bits_are_checked_before_the_signature(self) -> None:
        sig = Signature.parse(Forge.signature(ALICE, b"d", 0))
        sig.left16 = b"\x00\x00"
        assert sig.verified_by(Key.parse(ALICE.body), b"d") is False

    def test_the_issuer_is_named_by_fingerprint_or_key_id_or_not_at_all(self) -> None:
        key = Key.parse(ALICE.body)
        other = Key.parse(SUB.body)
        named = Signature.parse(Forge.signature(ALICE, b"d", 0))
        assert named.issued_by(key) is True
        assert named.issued_by(other) is False
        by_id = Signature.parse(
            Forge.signature(
                ALICE, b"d", 0, stated_fingerprint=False, extra=Wire.subpacket(16, key.key_id)
            )
        )
        assert by_id.issued_by(key) is True
        assert by_id.issued_by(other) is False
        anonymous = Signature.parse(Forge.signature(ALICE, b"d", 0, stated_fingerprint=False))
        assert anonymous.issued_by(other) is True

    def test_a_signature_is_valid_from_its_creation_until_its_expiry(self) -> None:
        extra = Wire.subpacket(3, (3600).to_bytes(4, "big"))
        sig = Signature.parse(Forge.signature(ALICE, b"d", 0, created=Kit.day(1), extra=extra))
        assert sig.valid_at(Kit.day(1)) is True
        assert sig.valid_at(Kit.day(1) + dt.timedelta(seconds=3599)) is True
        assert sig.valid_at(Kit.day(1) + dt.timedelta(seconds=3600)) is False
        assert sig.valid_at(Kit.day(1) - dt.timedelta(minutes=4)) is True
        assert sig.valid_at(Kit.day(1) - dt.timedelta(minutes=6)) is False
        sig.created = None
        assert sig.valid_at(Kit.day(1)) is False


class TestACertificatesSelfSignatures:
    @staticmethod
    def cert(*parts: bytes, now: dt.datetime = NOW):
        return Certs.split(b"".join(parts), now=now)[0]

    @staticmethod
    def with_uid(**kwargs: object) -> bytes:
        return Wire.frame(13, b"alice") + Wire.frame(
            2, Forge.certification(ALICE, b"alice", **kwargs)
        )

    def test_a_user_id_certification_makes_the_cert_current_and_dates_it(self) -> None:
        extra = Wire.subpacket(9, (86400 * 30).to_bytes(4, "big")) + Wire.subpacket(27, b"\x03")
        cert = self.cert(ALICE.packet(), self.with_uid(created=Kit.day(2), extra=extra))
        assert cert.user_ids == [b"alice"]
        assert cert.certified == [Kit.day(2)]
        assert cert.current is not None
        assert cert.expiration() == BASE + dt.timedelta(days=30)
        assert cert.signing_keys()[0].fingerprint == ALICE.fingerprint
        assert cert.fingerprint == ALICE.fingerprint.hex().upper()
        assert cert.revoked is False and cert.problems == []

    def test_a_certification_that_does_not_verify_is_not_believed(self) -> None:
        raw = bytearray(Forge.certification(ALICE, b"alice"))
        raw[-1] ^= 1
        cert = self.cert(ALICE.packet(), Wire.frame(13, b"alice"), Wire.frame(2, bytes(raw)))
        assert cert.current is None and cert.certified == []
        assert cert.expiration() is None

    def test_a_certification_by_someone_else_is_not_the_keys_own(self) -> None:
        stranger = Forge.certification(SUB, b"alice")
        cert = self.cert(ALICE.packet(), Wire.frame(13, b"alice"), Wire.frame(2, stranger))
        assert cert.current is None

    def test_a_key_whose_flags_say_it_cannot_sign_is_left_out_of_the_signing_keys(self) -> None:
        extra = Wire.subpacket(27, b"\x01")
        cert = self.cert(ALICE.packet(), self.with_uid(extra=extra))
        assert cert.signing_keys() == []

    @pytest.mark.parametrize(("hash_id", "accepted"), [(8, True), (1, False)])
    def test_an_md5_self_signature_is_refused(self, hash_id: int, accepted: bool) -> None:
        cert = self.cert(ALICE.packet(), self.with_uid(hash_id=hash_id))
        assert (cert.current is not None) is accepted

    def test_a_sha1_self_signature_counts_only_when_made_before_2023(self) -> None:
        before = dt.datetime(2023, 1, 31, tzinfo=dt.UTC)
        after = dt.datetime(2023, 2, 1, tzinfo=dt.UTC)
        old = self.cert(ALICE.packet(), self.with_uid(hash_id=2, created=before))
        assert old.current is not None
        new = self.cert(ALICE.packet(), self.with_uid(hash_id=2, created=after))
        assert new.current is None

    def test_a_direct_key_signature_gives_the_expiry(self) -> None:
        extra = Wire.subpacket(9, (3600).to_bytes(4, "big"))
        cert = self.cert(ALICE.packet(), Wire.frame(2, Forge.direct(ALICE, extra=extra)))
        assert cert.current is not None
        assert cert.certified == [Kit.day(1)]
        assert cert.expiration() == BASE + dt.timedelta(hours=1)

    def test_a_direct_key_signature_that_does_not_verify_is_not_believed(self) -> None:
        raw = bytearray(Forge.direct(ALICE))
        raw[-1] ^= 1
        assert self.cert(ALICE.packet(), Wire.frame(2, bytes(raw))).current is None

    def test_the_newest_self_signature_is_the_current_one(self) -> None:
        older = Wire.subpacket(9, (100).to_bytes(4, "big"))
        newer = Wire.subpacket(9, (200).to_bytes(4, "big"))
        cert = self.cert(
            ALICE.packet(),
            Wire.frame(2, Forge.direct(ALICE, created=Kit.day(5), extra=newer)),
            Wire.frame(2, Forge.direct(ALICE, created=Kit.day(3), extra=older)),
        )
        assert cert.current is not None and cert.current.key_expires_after == 200
        assert cert.certified == [Kit.day(3), Kit.day(5)]

    def test_a_key_revocation_marks_the_cert_revoked(self) -> None:
        cert = self.cert(ALICE.packet(), Wire.frame(2, Forge.direct(ALICE, kind=0x20)))
        assert cert.revoked is True

    def test_a_revocation_that_does_not_verify_does_not_revoke(self) -> None:
        raw = bytearray(Forge.direct(ALICE, kind=0x20))
        raw[-1] ^= 1
        assert self.cert(ALICE.packet(), Wire.frame(2, bytes(raw))).revoked is False

    def test_attribute_and_trust_packets_are_passed_over(self) -> None:
        cert = self.cert(
            ALICE.packet(),
            Wire.frame(17, b"photo"),
            Wire.frame(12, b"\x00"),
            self.with_uid(),
        )
        assert cert.current is not None and cert.user_ids == [b"alice"]

    def test_a_signature_that_cannot_be_read_is_a_problem_not_a_crash(self) -> None:
        cert = self.cert(ALICE.packet(), Wire.frame(13, b"alice"), Wire.frame(2, b"\x09junk"))
        assert len(cert.problems) == 1
        assert cert.problems[0].startswith("a self-signature is not readable (")
        assert "version 9 signature" in cert.problems[0]

    def test_a_subkey_that_cannot_be_read_is_a_problem_and_is_left_out(self) -> None:
        cert = self.cert(ALICE.packet(), Wire.frame(14, b"\x03junk"), self.with_uid())
        assert cert.subkeys == []
        assert len(cert.problems) == 1
        assert cert.problems[0].startswith("a subkey is not readable (")
        assert cert.current is not None

    def test_signatures_before_any_primary_key_are_refused(self) -> None:
        with pytest.raises(PgpError, match="packets before any primary key"):
            Certs.split(Wire.frame(2, b"x"), now=NOW)

    def test_a_packet_that_is_not_part_of_a_key_is_refused(self) -> None:
        with pytest.raises(PgpError, match="a packet of type 1 in a keyring"):
            Certs.split(ALICE.packet() + Wire.frame(1, b"x"), now=NOW)

    def test_the_cert_packets_read_back_as_the_same_packets(self) -> None:
        uid = b"u" * 9000
        certification = Forge.certification(ALICE, uid)
        data = ALICE.packet() + Wire.frame(13, uid) + Wire.frame(2, certification)
        data += Wire.frame(13, b"a" * 300) + Wire.frame(13, b"b")
        cert = self.cert(data)
        assert Packets.read(cert.packets) == Packets.read(data)


class TestSubkeys:
    @staticmethod
    def keyring(*, flags: bytes = b"\x02", back: bool | bytes = True, kind: int = 0x18, **kw):
        extra = Wire.subpacket(27, flags)
        if back is True:
            extra += Wire.subpacket(32, Forge.back_signature(ALICE, SUB))
        elif back:
            extra += Wire.subpacket(32, back)
        parts = [
            ALICE.packet(),
            Wire.frame(13, b"alice"),
            Wire.frame(2, Forge.certification(ALICE, b"alice")),
            SUB.packet(14),
            Wire.frame(2, Forge.binding(ALICE, SUB, kind=kind, extra=extra, **kw)),
        ]
        return Certs.split(b"".join(parts), now=NOW)[0]

    def test_a_signing_subkey_with_a_valid_back_signature_may_sign(self) -> None:
        cert = self.keyring()
        assert [k.fingerprint for k in cert.signing_keys()] == [
            ALICE.fingerprint,
            SUB.fingerprint,
        ]
        assert cert.bindings()[SUB.fingerprint.hex().upper()] == [Kit.day(1)]
        assert SUB.fingerprint.hex().upper() in cert.key_ids()
        assert SUB.fingerprint[-8:].hex().upper() in cert.key_ids()

    def test_a_signing_subkey_without_a_back_signature_is_not_bound(self) -> None:
        cert = self.keyring(back=False)
        assert [k.fingerprint for k in cert.signing_keys()] == [ALICE.fingerprint]
        assert cert.bindings() == {}

    def test_an_unreadable_back_signature_does_not_bind_the_subkey(self) -> None:
        cert = self.keyring(back=b"\x09junk")
        assert [k.fingerprint for k in cert.signing_keys()] == [ALICE.fingerprint]

    def test_a_back_signature_made_by_the_wrong_key_does_not_bind_the_subkey(self) -> None:
        forged = Forge.signature(ALICE, ALICE.framed + SUB.framed, 0x19)
        cert = self.keyring(back=forged)
        assert [k.fingerprint for k in cert.signing_keys()] == [ALICE.fingerprint]

    def test_a_back_signature_of_another_type_does_not_bind_the_subkey(self) -> None:
        other_type = Forge.signature(SUB, ALICE.framed + SUB.framed, 0x18)
        cert = self.keyring(back=other_type)
        assert [k.fingerprint for k in cert.signing_keys()] == [ALICE.fingerprint]

    def test_a_subkey_that_cannot_sign_needs_no_back_signature(self) -> None:
        cert = self.keyring(flags=b"\x0c", back=False)
        assert cert.subkeys[0].binding is not None
        assert [k.fingerprint for k in cert.signing_keys()] == [ALICE.fingerprint]

    def test_a_revoked_subkey_does_not_sign(self) -> None:
        revoked = Forge.binding(ALICE, SUB, kind=0x28)
        cert = Certs.split(
            ALICE.packet()
            + SUB.packet(14)
            + Wire.frame(2, Forge.binding(ALICE, SUB, extra=self.back_extra()))
            + Wire.frame(2, revoked),
            now=NOW,
        )[0]
        assert cert.subkeys[0].revoked is True
        assert [k.fingerprint for k in cert.signing_keys()] == [ALICE.fingerprint]

    @staticmethod
    def back_extra() -> bytes:
        return Wire.subpacket(27, b"\x02") + Wire.subpacket(32, Forge.back_signature(ALICE, SUB))

    def test_a_binding_that_does_not_verify_binds_nothing(self) -> None:
        raw = bytearray(Forge.binding(ALICE, SUB, extra=self.back_extra()))
        raw[-1] ^= 1
        cert = Certs.split(ALICE.packet() + SUB.packet(14) + Wire.frame(2, bytes(raw)), now=NOW)[0]
        assert cert.subkeys[0].binding is None

    def test_the_newer_of_two_bindings_is_the_one_kept(self) -> None:
        older = Forge.binding(ALICE, SUB, created=Kit.day(2), extra=self.back_extra())
        newer = Forge.binding(ALICE, SUB, created=Kit.day(9), extra=self.back_extra())
        for order in ((older, newer), (newer, older)):
            cert = Certs.split(
                ALICE.packet() + SUB.packet(14) + b"".join(Wire.frame(2, b) for b in order),
                now=NOW,
            )[0]
            assert cert.subkeys[0].binding is not None
            assert cert.subkeys[0].binding.created == Kit.day(9)
        assert cert.bindings()[SUB.fingerprint.hex().upper()] == [Kit.day(9)]


class TestCleartext:
    SIGNED = (
        b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n"
        b"- -dashed line\nplain line\n"
        b"-----BEGIN PGP SIGNATURE-----\n\nabc\n-----END PGP SIGNATURE-----\n"
    )

    def test_the_text_is_unescaped_and_the_signature_block_is_kept(self) -> None:
        text, block = Cleartext.split(self.SIGNED)
        assert text == b"-dashed line\nplain line"
        assert block.startswith(b"-----BEGIN PGP SIGNATURE-----")

    def test_crlf_line_ends_read_the_same(self) -> None:
        text, _ = Cleartext.split(self.SIGNED.replace(b"\n", b"\r\n"))
        assert text == b"-dashed line\nplain line"

    def test_a_message_that_is_not_cleartext_signed_is_refused(self) -> None:
        with pytest.raises(PgpError, match="not a cleartext-signed message"):
            Cleartext.split(b"just text\n")

    def test_an_armor_header_that_is_not_hash_is_refused(self) -> None:
        message = self.SIGNED.replace(b"Hash: SHA256", b"Comment: hi")
        with pytest.raises(PgpError, match="armor header that is not Hash"):
            Cleartext.split(message)

    def test_a_line_starting_with_a_dash_that_is_not_escaped_is_refused(self) -> None:
        message = self.SIGNED.replace(b"- -dashed", b"-dashed")
        with pytest.raises(PgpError, match="not dash-escaped"):
            Cleartext.split(message)

    def test_a_message_with_no_signature_is_refused(self) -> None:
        message = self.SIGNED[: self.SIGNED.index(b"-----BEGIN PGP SIGNATURE-----")]
        with pytest.raises(PgpError, match="without its signature"):
            Cleartext.split(message)

    def test_a_text_signature_covers_each_line_without_trailing_blanks_with_crlf(self) -> None:
        assert Cleartext.canonical(b"a \t\nb\r\nc") == b"a\r\nb\r\nc"


class TestFieldsAreBoundsChecked:
    def test_a_key_cut_short_is_refused(self) -> None:
        with pytest.raises(PgpError, match="a field past the end of its packet"):
            Key.parse(ALICE.body[:-3])

    def test_an_mpi_with_more_bits_than_it_states_is_refused(self) -> None:
        body = bytes([4]) + Wire.stamp(BASE) + bytes([1]) + b"\x00\x01\xff" + Wire.mpi(65537)
        with pytest.raises(PgpError, match="an MPI longer than it states"):
            Key.parse(body)

    def test_a_dsa_key_with_parameters_that_are_not_a_group_is_refused(self) -> None:
        body = bytes([4]) + Wire.stamp(BASE) + bytes([17])
        body += b"".join(Wire.mpi(v) for v in (23, 11, 4, 9))
        with pytest.raises(PgpError, match="parameters are not valid"):
            Key.parse(body)
