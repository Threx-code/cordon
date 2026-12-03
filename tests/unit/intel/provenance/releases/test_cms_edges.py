"""CMS SignedData and RFC 3161 time-stamp tokens, read strictly (`intel/provenance/releases/cms.py`): each shape a token is refused for and
each link of the chain that decides whether a stamp is trusted. Authorities, keys and tokens are made here, signed with Ed25519, so each
refusal is the one change that causes it."""

from __future__ import annotations

import datetime as dt
import hashlib
from typing import Any

import pytest

from cordon_scanner.foundation.signatures.der import Der
from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer
from cordon_scanner.intel.provenance.releases.cms import (
    Authority,
    CertificatePath,
    Cms,
    CmsError,
    TimestampToken,
)
from cordon_scanner.intel.provenance.x509 import Certificate
from kits.derkit import Asn1

ED25519 = "1.3.101.112"
SHA256 = "2.16.840.1.101.3.4.2.1"
SHA1 = "1.3.14.3.2.26"
TST_INFO = "1.2.840.113549.1.9.16.1.4"
SIGNED_DATA = "1.2.840.113549.1.7.2"
CONTENT_TYPE = "1.2.840.113549.1.9.3"
MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
TIME_STAMPING = "1.3.6.1.5.5.7.3.8"
SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
WHEN = dt.datetime(2026, 6, 1, 12, 0, 0, tzinfo=dt.UTC)
DATA = b"the bytes that were stamped"


class Pki:
    """A root, an optional intermediate and a time-stamping certificate, each signed by the one above."""

    ROOT = Ed25519Signer.generate()
    MIDDLE = Ed25519Signer.generate()
    TSA = Ed25519Signer.generate()
    OTHER = Ed25519Signer.generate()

    @staticmethod
    def cert(
        subject: str,
        issuer: str,
        key: Ed25519Signer,
        signer: Ed25519Signer,
        *,
        serial: int = 1,
        ca: bool = False,
        usages: tuple[str, ...] = (),
        not_before: str = "200101000000Z",
        not_after: str = "400101000000Z",
    ) -> bytes:
        extensions: list[bytes] = []
        if ca:
            extensions.append(
                Asn1.seq(
                    Asn1.oid("2.5.29.19"),
                    Asn1.boolean(True),
                    Asn1.octets(Asn1.seq(Asn1.boolean(True))),
                )
            )
        if usages:
            body = Asn1.seq(*(Asn1.oid(u) for u in usages))
            extensions.append(Asn1.seq(Asn1.oid("2.5.29.37"), Asn1.octets(body)))
        algorithm = Asn1.seq(Asn1.oid(ED25519))
        fields = [
            Asn1.tlv(0xA0, Asn1.integer(2)),
            Asn1.integer(serial),
            algorithm,
            Asn1.name(issuer),
            Asn1.seq(Asn1.utc(not_before), Asn1.utc(not_after)),
            Asn1.name(subject),
            Asn1.seq(Asn1.seq(Asn1.oid(ED25519)), Asn1.bits(key.public)),
        ]
        if extensions:
            fields.append(Asn1.tlv(0xA3, Asn1.seq(*extensions)))
        tbs = Asn1.seq(*fields)
        return Asn1.seq(tbs, algorithm, Asn1.bits(signer.sign(tbs)))

    @classmethod
    def root(cls, **keywords: Any) -> Certificate:
        return Certificate.from_der(
            cls.cert("Root", "Root", cls.ROOT, cls.ROOT, ca=True, **keywords)
        )

    @classmethod
    def middle(cls, **keywords: Any) -> Certificate:
        return Certificate.from_der(
            cls.cert("Middle", "Root", cls.MIDDLE, cls.ROOT, serial=2, ca=True, **keywords)
        )

    @classmethod
    def tsa(
        cls, *, under: str = "Root", signer: Ed25519Signer | None = None, **keywords: Any
    ) -> Certificate:
        keywords.setdefault("usages", (TIME_STAMPING,))
        return Certificate.from_der(
            cls.cert("Tsa", under, cls.TSA, signer or cls.ROOT, serial=3, **keywords)
        )


class Tokens:
    @staticmethod
    def info(
        data: bytes = DATA,
        *,
        version: int = 1,
        hash_oid: str = SHA256,
        serial: int = 77,
        generated: bytes | None = None,
    ) -> bytes:
        algorithm = {SHA256: "sha256", SHA1: "sha1"}.get(hash_oid, "sha256")
        imprint = Asn1.seq(
            Asn1.seq(Asn1.oid(hash_oid)), Asn1.octets(hashlib.new(algorithm, data).digest())
        )
        when = generated if generated is not None else Asn1.general("20260601120000Z")
        return Asn1.seq(
            Asn1.integer(version), Asn1.oid("1.2.3.4"), imprint, Asn1.integer(serial), when
        )

    @staticmethod
    def attribute(oid: str, value: bytes) -> bytes:
        return Asn1.seq(Asn1.oid(oid), Asn1.tlv(0x31, value))

    @classmethod
    def signer_info(
        cls,
        content: bytes,
        key: Ed25519Signer,
        certificate: Certificate,
        *,
        content_type: str | None = TST_INFO,
        digest: bytes | None = None,
        attributes: list[bytes] | None = None,
        identifier: bytes | None = None,
        digest_oid: str = SHA256,
        algorithm: bytes | None = None,
        unsigned: bytes | None = None,
        flip: bool = False,
        trailing: list[bytes] | None = None,
        signed: bool = True,
    ) -> bytes:
        stated = digest if digest is not None else hashlib.sha256(content).digest()
        attrs = attributes
        if attrs is None:
            attrs = [cls.attribute(MESSAGE_DIGEST, Asn1.octets(stated))]
            if content_type is not None:
                attrs.insert(0, cls.attribute(CONTENT_TYPE, Asn1.oid(content_type)))
        body = b"".join(attrs)
        signature = key.sign(Asn1.tlv(0x31, body))
        if flip:
            signature = bytes([signature[0] ^ 1]) + signature[1:]
        sid = identifier or Asn1.seq(certificate.issuer, Asn1.integer(certificate.serial))
        parts = [Asn1.integer(1), sid, Asn1.seq(Asn1.oid(digest_oid))]
        if signed:
            parts.append(Asn1.tlv(0xA0, body))
        parts += [algorithm or Asn1.seq(Asn1.oid(ED25519)), Asn1.octets(signature)]
        if unsigned is not None:
            parts.append(Asn1.tlv(0xA1, unsigned))
        parts += trailing or []
        return Asn1.seq(*parts)

    @classmethod
    def content_info(
        cls,
        content: bytes,
        signers: list[bytes],
        certificates: list[Certificate],
        *,
        content_type: str = TST_INFO,
        extra: list[bytes] | None = None,
        no_signer_set: bool = False,
        with_certificates: bool = True,
        encapsulated: bytes | None = None,
    ) -> bytes:
        parts = [
            Asn1.integer(3),
            Asn1.tlv(0x31, Asn1.seq(Asn1.oid(SHA256))),
            encapsulated or Asn1.seq(Asn1.oid(content_type), Asn1.tlv(0xA0, Asn1.octets(content))),
        ]
        if with_certificates:
            parts.append(Asn1.tlv(0xA0, b"".join(c.raw for c in certificates)))
        if not no_signer_set:
            parts.append(Asn1.tlv(0x31, b"".join(signers)))
        parts += extra or []
        return Asn1.seq(Asn1.oid(SIGNED_DATA), Asn1.tlv(0xA0, Asn1.seq(*parts)))

    @classmethod
    def valid(cls, data: bytes = DATA, **keywords: Any) -> tuple[bytes, Certificate]:
        tsa = Pki.tsa()
        content = cls.info(data, **keywords)
        signer = cls.signer_info(content, Pki.TSA, tsa)
        return cls.content_info(content, [signer], [tsa]), tsa

    @staticmethod
    def response(token: bytes, status: int = 0, *, parts: int = 2) -> bytes:
        pieces = [Asn1.seq(Asn1.integer(status)), token]
        return Asn1.seq(*pieces[:parts])

    @staticmethod
    def authority(
        *chain: Certificate, start: dt.datetime | None = None, end: dt.datetime | None = None
    ) -> Authority:
        return Authority(tuple(chain), start, end)


class Trust:
    @staticmethod
    def trusting() -> list[Authority]:
        return [Tokens.authority(Pki.tsa(), Pki.root())]


trusting = Trust.trusting


class TestAValidStamp:
    def test_it_yields_the_time_the_hash_and_the_serial(self) -> None:
        token, _ = Tokens.valid()
        stamp = TimestampToken.verify(Tokens.response(token), DATA, trusting())
        assert (stamp.time, stamp.hash_algorithm, stamp.serial) == (WHEN, "sha256", 77)
        assert stamp.imprint == hashlib.sha256(DATA).digest()

    def test_a_response_that_grants_with_modifications_is_accepted(self) -> None:
        token, _ = Tokens.valid()
        assert (
            TimestampToken.verify(Tokens.response(token, status=1), DATA, trusting()).serial == 77
        )

    def test_a_token_alone_is_verified_as_a_signatures_unsigned_attribute_is(self) -> None:
        token, _ = Tokens.valid()
        assert TimestampToken.verify_token(Der.parse(token), DATA, trusting()).serial == 77

    def test_a_stamp_over_a_sha1_hash_is_read_with_its_algorithm(self) -> None:
        token, _ = Tokens.valid(hash_oid=SHA1)
        assert (
            TimestampToken.verify(Tokens.response(token), DATA, trusting()).hash_algorithm == "sha1"
        )

    def test_a_stamp_is_trusted_when_the_authority_holds_for_its_time(self) -> None:
        token, _ = Tokens.valid()
        bounded = [
            Tokens.authority(Pki.tsa(), Pki.root(), start=WHEN - dt.timedelta(days=1), end=WHEN)
        ]
        assert TimestampToken.verify(Tokens.response(token), DATA, bounded).serial == 77


class TestAResponseThatIsRefused:
    @pytest.mark.parametrize("status", [2, 3, 5])
    def test_one_that_does_not_grant_a_stamp(self, status: int) -> None:
        token, _ = Tokens.valid()
        with pytest.raises(CmsError, match="does not grant a stamp"):
            TimestampToken.verify(Tokens.response(token, status), DATA, trusting())

    def test_one_with_no_token(self) -> None:
        token, _ = Tokens.valid()
        with pytest.raises(CmsError, match="a time-stamp response with no token"):
            TimestampToken.verify(Tokens.response(token, parts=1), DATA, trusting())

    def test_one_with_an_empty_status(self) -> None:
        token, _ = Tokens.valid()
        with pytest.raises(CmsError, match="does not grant a stamp"):
            TimestampToken.verify(Asn1.seq(Asn1.seq(), token), DATA, trusting())

    @pytest.mark.parametrize("answer", [b"", b"\x01\x02", b"not der at all"])
    def test_one_that_is_not_der(self, answer: bytes) -> None:
        with pytest.raises(CmsError, match="the time-stamp is not well formed"):
            TimestampToken.verify(answer, DATA, trusting())


class TestATokenThatIsRefused:
    def test_one_that_is_not_signed_data(self) -> None:
        with pytest.raises(CmsError, match="not CMS SignedData"):
            Cms.parse(Der.parse(Asn1.seq(Asn1.oid("1.2.3.4"), Asn1.tlv(0xA0, Asn1.seq()))))
        with pytest.raises(CmsError, match="not CMS SignedData"):
            Cms.parse(Der.parse(Asn1.seq(Asn1.oid(SIGNED_DATA))))

    def test_one_whose_signed_data_is_too_short(self) -> None:
        short = Asn1.seq(Asn1.oid(SIGNED_DATA), Asn1.tlv(0xA0, Asn1.seq(Asn1.integer(3))))
        with pytest.raises(CmsError, match="a SignedData of the wrong shape"):
            Cms.parse(Der.parse(short))

    def test_one_with_no_content(self) -> None:
        _token, tsa = Tokens.valid()
        bare = Tokens.content_info(b"", [], [tsa], encapsulated=Asn1.seq(Asn1.oid(TST_INFO)))
        with pytest.raises(CmsError, match="a SignedData with no content"):
            Cms.parse(Der.parse(bare))

    def test_one_with_no_signers(self) -> None:
        _token, tsa = Tokens.valid()
        content = Tokens.info()
        none = Tokens.content_info(content, [], [tsa], no_signer_set=True)
        with pytest.raises(CmsError, match="a SignedData with no signers"):
            Cms.parse(Der.parse(none))

    def test_one_that_carries_more_certificates_than_any_real_token(self) -> None:
        tsa = Pki.tsa()
        content = Tokens.info()
        signer = Tokens.signer_info(content, Pki.TSA, tsa)
        crowded = Tokens.content_info(content, [signer], [tsa] * (Cms.MAX_CERTIFICATES + 1))
        with pytest.raises(CmsError, match="more certificates than any real token carries"):
            Cms.parse(Der.parse(crowded))

    def test_one_that_is_not_a_time_stamp(self) -> None:
        tsa = Pki.tsa()
        content = Tokens.info()
        signer = Tokens.signer_info(content, Pki.TSA, tsa)
        other = Tokens.content_info(content, [signer], [tsa], content_type="1.2.3.4")
        with pytest.raises(CmsError, match="not one TSTInfo with one signer"):
            TimestampToken.verify_token(Der.parse(other), DATA, trusting())

    def test_one_with_two_signers(self) -> None:
        tsa = Pki.tsa()
        content = Tokens.info()
        signer = Tokens.signer_info(content, Pki.TSA, tsa)
        two = Tokens.content_info(content, [signer, signer], [tsa])
        with pytest.raises(CmsError, match="not one TSTInfo with one signer"):
            TimestampToken.verify_token(Der.parse(two), DATA, trusting())

    @pytest.mark.parametrize(
        ("content", "message"),
        [
            (Asn1.seq(Asn1.integer(2), Asn1.oid("1.2"), Asn1.seq(), Asn1.integer(1), Asn1.general("20260601120000Z")), "a TSTInfo of the wrong shape"),
            (Asn1.seq(Asn1.integer(1)), "a TSTInfo of the wrong shape"),
        ],
    )  # fmt: skip
    def test_one_whose_stamp_is_of_the_wrong_shape(self, content: bytes, message: str) -> None:
        with pytest.raises(CmsError, match=message):
            TimestampToken.info(content)

    def test_one_that_stamps_with_a_hash_it_does_not_accept(self) -> None:
        imprint = Asn1.seq(Asn1.seq(Asn1.oid("1.2.3.4")), Asn1.octets(b"x" * 32))
        content = Asn1.seq(
            Asn1.integer(1),
            Asn1.oid("1.2"),
            imprint,
            Asn1.integer(1),
            Asn1.general("20260601120000Z"),
        )
        with pytest.raises(CmsError, match="a stamped-hash algorithm not accepted"):
            TimestampToken.info(content)

    def test_one_with_no_generation_time(self) -> None:
        content = Tokens.info(generated=Asn1.utc("260601120000Z"))
        with pytest.raises(CmsError, match="a TSTInfo with no generation time"):
            TimestampToken.info(content)

    def test_one_stamped_over_other_data(self) -> None:
        token, _ = Tokens.valid()
        with pytest.raises(CmsError, match="the stamp is over other data"):
            TimestampToken.verify(Tokens.response(token), b"other data", trusting())


class TestASignerInfoThatIsRefused:
    @staticmethod
    def parse(**keywords: Any) -> Any:
        tsa = Pki.tsa()
        content = Tokens.info()
        signer = Tokens.signer_info(content, Pki.TSA, tsa, **keywords)
        return Cms.parse(Der.parse(Tokens.content_info(content, [signer], [tsa])))

    def test_one_that_is_too_short(self) -> None:
        tsa = Pki.tsa()
        content = Tokens.info()
        short = Asn1.seq(Asn1.integer(1), Asn1.seq(), Asn1.seq(Asn1.oid(SHA256)))
        with pytest.raises(CmsError, match="a SignerInfo of the wrong shape"):
            Cms.parse(Der.parse(Tokens.content_info(content, [short], [tsa])))

    def test_one_named_by_an_issuer_and_serial_of_the_wrong_shape(self) -> None:
        with pytest.raises(CmsError, match="a signer identifier of the wrong shape"):
            self.parse(identifier=Asn1.seq(Asn1.name("x")))

    def test_one_named_by_neither_an_issuer_and_serial_nor_a_key_id(self) -> None:
        with pytest.raises(CmsError, match="neither issuer and serial nor a key id"):
            self.parse(identifier=Asn1.integer(5))

    def test_one_named_by_key_id_is_read(self) -> None:
        signed = self.parse(identifier=Asn1.tlv(0x80, b"key-id"))
        assert signed.signers[0].key_id == b"key-id" and signed.signers[0].issuer is None

    def test_one_with_a_digest_algorithm_it_does_not_accept(self) -> None:
        with pytest.raises(CmsError, match="a digest algorithm not accepted"):
            self.parse(digest_oid="1.2.3.4")

    def test_one_with_no_signed_attributes_has_none_to_verify(self) -> None:
        signed = self.parse(signed=False)
        assert signed.signers[0].signed_attributes == b""

    def test_one_with_signed_attributes_of_an_unreasonable_size(self) -> None:
        with pytest.raises(CmsError, match="signed attributes of an unreasonable size"):
            self.parse(attributes=[])
        many = [
            Tokens.attribute(f"1.2.3.{i}", Asn1.octets(b"x")) for i in range(Cms.MAX_ATTRIBUTES + 1)
        ]
        with pytest.raises(CmsError, match="signed attributes of an unreasonable size"):
            self.parse(attributes=many)

    def test_one_that_repeats_an_attribute_or_gives_it_several_values(self) -> None:
        once = Tokens.attribute(MESSAGE_DIGEST, Asn1.octets(b"x"))
        with pytest.raises(CmsError, match="a repeated attribute, or one with several values"):
            self.parse(attributes=[once, once])
        several = Asn1.seq(
            Asn1.oid(CONTENT_TYPE), Asn1.tlv(0x31, Asn1.oid(TST_INFO) + Asn1.oid(TST_INFO))
        )
        with pytest.raises(CmsError, match="a repeated attribute, or one with several values"):
            self.parse(attributes=[several])

    def test_one_with_something_other_than_unsigned_attributes_after_the_signature(self) -> None:
        with pytest.raises(CmsError, match="something other than unsigned attributes"):
            self.parse(trailing=[Asn1.integer(1)])
        with pytest.raises(CmsError, match="something other than unsigned attributes"):
            self.parse(unsigned=b"", trailing=[Asn1.integer(1)])

    def test_unsigned_attributes_are_kept_as_their_values(self) -> None:
        attribute = Asn1.seq(Asn1.oid("1.2.3.4"), Asn1.tlv(0x31, Asn1.octets(b"v")))
        signed = self.parse(unsigned=attribute)
        ((oid, value),) = signed.signers[0].unsigned
        assert oid == "1.2.3.4" and value.body == b"v"

    def test_unsigned_attributes_past_the_most_are_refused(self) -> None:
        attribute = Asn1.seq(Asn1.oid("1.2.3.4"), Asn1.tlv(0x31, Asn1.octets(b"v")))
        with pytest.raises(CmsError, match="unsigned attributes of an unreasonable size"):
            self.parse(unsigned=attribute * (Cms.MAX_ATTRIBUTES + 1))


class TestTheSignatureOverAStamp:
    def test_signed_attributes_that_do_not_bind_the_content_are_refused(self) -> None:
        tsa = Pki.tsa()
        content = Tokens.info()
        signer = Tokens.signer_info(content, Pki.TSA, tsa, digest=hashlib.sha256(b"other").digest())
        token = Tokens.content_info(content, [signer], [tsa])
        with pytest.raises(CmsError, match="the signature over the stamp does not verify"):
            TimestampToken.verify_token(Der.parse(token), DATA, trusting())

    def test_a_missing_content_type_attribute_is_refused(self) -> None:
        tsa = Pki.tsa()
        content = Tokens.info()
        signer = Tokens.signer_info(content, Pki.TSA, tsa, content_type=None)
        token = Tokens.content_info(content, [signer], [tsa])
        with pytest.raises(CmsError, match="the signature over the stamp does not verify"):
            TimestampToken.verify_token(Der.parse(token), DATA, trusting())

    def test_a_missing_message_digest_attribute_is_refused(self) -> None:
        tsa = Pki.tsa()
        content = Tokens.info()
        attrs = [Tokens.attribute(CONTENT_TYPE, Asn1.oid(TST_INFO))]
        signer = Tokens.signer_info(content, Pki.TSA, tsa, attributes=attrs)
        token = Tokens.content_info(content, [signer], [tsa])
        with pytest.raises(CmsError, match="the signature over the stamp does not verify"):
            TimestampToken.verify_token(Der.parse(token), DATA, trusting())

    def test_a_message_digest_that_is_not_an_octet_string_is_refused(self) -> None:
        tsa = Pki.tsa()
        content = Tokens.info()
        attrs = [
            Tokens.attribute(CONTENT_TYPE, Asn1.oid(TST_INFO)),
            Tokens.attribute(MESSAGE_DIGEST, Asn1.integer(5)),
        ]
        signer = Tokens.signer_info(content, Pki.TSA, tsa, attributes=attrs)
        token = Tokens.content_info(content, [signer], [tsa])
        with pytest.raises(CmsError, match="the signature over the stamp does not verify"):
            TimestampToken.verify_token(Der.parse(token), DATA, trusting())

    def test_a_signature_that_has_been_changed_is_refused(self) -> None:
        tsa = Pki.tsa()
        content = Tokens.info()
        signer = Tokens.signer_info(content, Pki.TSA, tsa, flip=True)
        token = Tokens.content_info(content, [signer], [tsa])
        with pytest.raises(CmsError, match="the signature over the stamp does not verify"):
            TimestampToken.verify_token(Der.parse(token), DATA, trusting())

    def test_a_signature_by_another_key_is_refused(self) -> None:
        tsa = Pki.tsa()
        content = Tokens.info()
        signer = Tokens.signer_info(content, Pki.OTHER, tsa)
        token = Tokens.content_info(content, [signer], [tsa])
        with pytest.raises(CmsError, match="the signature over the stamp does not verify"):
            TimestampToken.verify_token(Der.parse(token), DATA, trusting())

    def test_a_signature_algorithm_of_another_family_is_refused(self) -> None:
        tsa = Pki.tsa()
        content = Tokens.info()
        ecdsa = Asn1.seq(Asn1.oid("1.2.840.10045.4.3.2"))
        signer = Tokens.signer_info(content, Pki.TSA, tsa, algorithm=ecdsa)
        token = Tokens.content_info(content, [signer], [tsa])
        with pytest.raises(CmsError, match="the signature over the stamp does not verify"):
            TimestampToken.verify_token(Der.parse(token), DATA, trusting())

    @pytest.mark.parametrize("bare", ["1.2.840.10045.2.1", "1.2.840.113549.1.1.1"])
    def test_a_bare_key_family_algorithm_needs_a_key_of_that_family(self, bare: str) -> None:
        tsa = Pki.tsa()
        content = Tokens.info()
        signer = Tokens.signer_info(content, Pki.TSA, tsa, algorithm=Asn1.seq(Asn1.oid(bare)))
        token = Tokens.content_info(content, [signer], [tsa])
        with pytest.raises(CmsError, match="the signature over the stamp does not verify"):
            TimestampToken.verify_token(Der.parse(token), DATA, trusting())

    def test_a_counter_signature_has_no_content_type(self) -> None:
        tsa = Pki.tsa()
        content = b"counter-signed bytes"
        signer = Tokens.signer_info(content, Pki.TSA, tsa, content_type=None)
        parsed = Cms.parse(Der.parse(Tokens.content_info(content, [signer], [tsa])))
        assert Cms.signature_ok(parsed.signers[0], tsa, content, None) is True
        assert Cms.signature_ok(parsed.signers[0], tsa, content, TST_INFO) is False

    def test_a_signer_with_no_signed_attributes_verifies_nothing(self) -> None:
        tsa = Pki.tsa()
        content = Tokens.info()
        signer = Tokens.signer_info(content, Pki.TSA, tsa, signed=False)
        parsed = Cms.parse(Der.parse(Tokens.content_info(content, [signer], [tsa])))
        assert Cms.signature_ok(parsed.signers[0], tsa, content, TST_INFO) is False


class TestWhoMayStampATime:
    def stamp(self, authorities: list[Authority], **made: Any) -> Any:
        token, _ = Tokens.valid(**made)
        return TimestampToken.verify(Tokens.response(token), DATA, authorities)

    def refused(self, authorities: list[Authority]) -> None:
        with pytest.raises(CmsError, match="not signed by a pinned time-stamping authority"):
            self.stamp(authorities)

    def test_no_authority_at_all(self) -> None:
        self.refused([])

    def test_an_authority_not_trusted_at_the_stamped_time(self) -> None:
        later = Tokens.authority(Pki.tsa(), Pki.root(), start=WHEN + dt.timedelta(days=1))
        earlier = Tokens.authority(Pki.tsa(), Pki.root(), end=WHEN - dt.timedelta(days=1))
        self.refused([later])
        self.refused([earlier])

    def test_a_signer_that_is_not_a_certificate_of_a_pinned_authority(self) -> None:
        other_root = Certificate.from_der(Pki.cert("Other", "Other", Pki.OTHER, Pki.OTHER, ca=True))
        self.refused([Tokens.authority(other_root)])

    def test_a_certificate_not_valid_at_the_stamped_time(self) -> None:
        for made in (
            Pki.tsa(not_after="250101000000Z"),
            Pki.tsa(not_before="270101000000Z"),
        ):
            content = Tokens.info()
            token = Tokens.content_info(
                content, [Tokens.signer_info(content, Pki.TSA, made)], [made]
            )
            with pytest.raises(CmsError, match="not signed by a pinned time-stamping authority"):
                TimestampToken.verify(
                    Tokens.response(token), DATA, [Tokens.authority(made, Pki.root())]
                )

    def test_a_certificate_that_is_not_for_time_stamping(self) -> None:
        wrong = Pki.tsa(usages=(SERVER_AUTH,))
        token = Tokens.content_info(
            Tokens.info(), [Tokens.signer_info(Tokens.info(), Pki.TSA, wrong)], [wrong]
        )
        with pytest.raises(CmsError, match="not signed by a pinned time-stamping authority"):
            TimestampToken.verify(
                Tokens.response(token), DATA, [Tokens.authority(wrong, Pki.root())]
            )

    def test_a_signer_whose_chain_does_not_reach_the_pinned_root(self) -> None:
        orphan = Pki.tsa(under="Nobody", signer=Pki.OTHER)
        token = Tokens.content_info(
            Tokens.info(), [Tokens.signer_info(Tokens.info(), Pki.TSA, orphan)], [orphan]
        )
        with pytest.raises(CmsError, match="not signed by a pinned time-stamping authority"):
            TimestampToken.verify(
                Tokens.response(token), DATA, [Tokens.authority(orphan, Pki.root())]
            )

    def test_a_signer_named_by_key_id_is_not_matched_to_any_certificate(self) -> None:
        tsa = Pki.tsa()
        content = Tokens.info()
        signer = Tokens.signer_info(content, Pki.TSA, tsa, identifier=Asn1.tlv(0x80, b"id"))
        token = Tokens.content_info(content, [signer], [tsa])
        with pytest.raises(CmsError, match="not signed by a pinned time-stamping authority"):
            TimestampToken.verify(Tokens.response(token), DATA, trusting())

    def test_a_signer_certificate_carried_in_the_token_is_found_when_the_chain_does_not_hold_it(
        self,
    ) -> None:
        tsa = Pki.tsa()
        content = Tokens.info()
        token = Tokens.content_info(content, [Tokens.signer_info(content, Pki.TSA, tsa)], [tsa])
        authorities = [Tokens.authority(Pki.root())]
        assert TimestampToken.verify(Tokens.response(token), DATA, authorities).serial == 77

    def test_an_authority_trusted_from_the_start_and_to_the_end_holds_any_time(self) -> None:
        authority = Tokens.authority(Pki.root())
        assert authority.holds(WHEN) and authority.holds(dt.datetime(1999, 1, 1, tzinfo=dt.UTC))
        bounded = Tokens.authority(Pki.root(), start=WHEN, end=WHEN)
        assert bounded.holds(WHEN) and not bounded.holds(WHEN + dt.timedelta(seconds=1))
        assert not bounded.holds(WHEN - dt.timedelta(seconds=1))


class TestACertificatePath:
    def test_a_pinned_certificate_is_its_own_path(self) -> None:
        root = Pki.root()
        assert CertificatePath.holds(root, (root,), WHEN) is True

    def test_a_certificate_signed_by_a_pinned_one_holds(self) -> None:
        assert CertificatePath.holds(Pki.tsa(), (Pki.root(),), WHEN) is True

    def test_a_certificate_reached_through_an_intermediate_from_the_pool_holds(self) -> None:
        tsa = Pki.tsa(under="Middle", signer=Pki.MIDDLE)
        assert CertificatePath.holds(tsa, (Pki.root(),), WHEN, (Pki.middle(),)) is True
        assert CertificatePath.holds(tsa, (Pki.root(),), WHEN) is False

    def test_a_certificate_whose_issuer_is_not_a_ca_does_not_hold(self) -> None:
        plain = Certificate.from_der(Pki.cert("Root", "Root", Pki.ROOT, Pki.ROOT, ca=False))
        assert CertificatePath.holds(Pki.tsa(), (plain,), WHEN) is False

    def test_a_certificate_with_an_issuer_nobody_holds_does_not(self) -> None:
        stranger = Pki.tsa(under="Stranger", signer=Pki.OTHER)
        assert CertificatePath.holds(stranger, (Pki.root(),), WHEN) is False

    def test_a_path_longer_than_the_most_does_not_hold(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(CertificatePath, "MAX_DEPTH", 1)
        tsa = Pki.tsa(under="Middle", signer=Pki.MIDDLE)
        assert CertificatePath.holds(tsa, (Pki.root(),), WHEN, (Pki.middle(),)) is False

    def test_a_pinned_chain_whose_links_are_not_signed_by_each_other_does_not_hold(self) -> None:
        unrelated = Certificate.from_der(Pki.cert("Top", "Top", Pki.OTHER, Pki.OTHER, ca=True))
        assert CertificatePath.holds(Pki.root(), (Pki.root(), unrelated), WHEN) is False

    def test_a_pinned_chain_with_a_link_that_is_not_a_ca_does_not_hold(self) -> None:
        middle = Certificate.from_der(
            Pki.cert("Middle", "Root", Pki.MIDDLE, Pki.ROOT, serial=2, ca=False)
        )
        assert (
            CertificatePath.holds(
                Pki.tsa(under="Middle", signer=Pki.MIDDLE),
                (Pki.tsa(under="Middle", signer=Pki.MIDDLE), middle, Pki.root()),
                WHEN,
            )
            is False
        )

    def test_a_certificate_outside_its_validity_at_that_time_does_not_hold(self) -> None:
        old = Pki.tsa(not_after="250101000000Z")
        assert CertificatePath.holds(old, (Pki.root(),), WHEN) is False

    def test_a_pinned_top_that_is_not_self_signed_does_not_hold(self) -> None:
        not_top = Pki.middle()
        assert (
            CertificatePath.holds(Pki.tsa(under="Middle", signer=Pki.MIDDLE), (not_top,), WHEN)
            is False
        )


class TestAnythingElseInTheSignedData:
    def test_a_part_that_is_neither_certificates_nor_signers_is_passed_over(self) -> None:
        tsa = Pki.tsa()
        content = Tokens.info()
        signer = Tokens.signer_info(content, Pki.TSA, tsa)
        token = Tokens.content_info(content, [signer], [tsa], extra=[Asn1.integer(9)])
        assert Cms.parse(Der.parse(token)).signers[0].digest == "sha256"


class TestTheLimitsOnWhatATokenCarries:
    @staticmethod
    def parsed(certificates: int = 1, signed: int = 2, unsigned: int = 0) -> Any:
        tsa = Pki.tsa()
        content = Tokens.info()
        attrs = [Tokens.attribute(CONTENT_TYPE, Asn1.oid(TST_INFO))]
        attrs.append(
            Tokens.attribute(MESSAGE_DIGEST, Asn1.octets(hashlib.sha256(content).digest()))
        )
        attrs += [Tokens.attribute(f"1.2.3.{i}", Asn1.octets(b"x")) for i in range(signed - 2)]
        extra = b"".join(
            Asn1.seq(Asn1.oid(f"1.2.4.{i}"), Asn1.tlv(0x31, Asn1.octets(b"v")))
            for i in range(unsigned)
        )
        signer = Tokens.signer_info(content, Pki.TSA, tsa, attributes=attrs, unsigned=extra or None)
        return Cms.parse(Der.parse(Tokens.content_info(content, [signer], [tsa] * certificates)))

    def test_exactly_the_most_certificates_are_read_and_one_more_is_not(self) -> None:
        assert (
            len(self.parsed(certificates=Cms.MAX_CERTIFICATES).certificates) == Cms.MAX_CERTIFICATES
        )
        with pytest.raises(CmsError, match="more certificates"):
            self.parsed(certificates=Cms.MAX_CERTIFICATES + 1)

    def test_exactly_the_most_signed_attributes_are_read_and_one_more_is_not(self) -> None:
        assert (
            len(self.parsed(signed=Cms.MAX_ATTRIBUTES).signers[0].attributes) == Cms.MAX_ATTRIBUTES
        )
        with pytest.raises(CmsError, match="signed attributes of an unreasonable size"):
            self.parsed(signed=Cms.MAX_ATTRIBUTES + 1)

    def test_exactly_the_most_unsigned_attributes_are_read_and_one_more_is_not(self) -> None:
        assert (
            len(self.parsed(unsigned=Cms.MAX_ATTRIBUTES).signers[0].unsigned) == Cms.MAX_ATTRIBUTES
        )
        with pytest.raises(CmsError, match="unsigned attributes of an unreasonable size"):
            self.parsed(unsigned=Cms.MAX_ATTRIBUTES + 1)

    def test_the_limits_are_the_ones_a_real_token_needs(self) -> None:
        assert (Cms.MAX_CERTIFICATES, Cms.MAX_ATTRIBUTES, CertificatePath.MAX_DEPTH) == (16, 32, 6)


class TestWhoTheSignerNames:
    def test_the_issuer_and_the_serial_must_both_be_the_certificates(self) -> None:
        tsa = Pki.tsa()
        content = Tokens.info()
        wrong_serial = Asn1.seq(tsa.issuer, Asn1.integer(tsa.serial + 1))
        wrong_issuer = Asn1.seq(Asn1.name("Another"), Asn1.integer(tsa.serial))
        for identifier in (wrong_serial, wrong_issuer):
            signer = Tokens.signer_info(content, Pki.TSA, tsa, identifier=identifier)
            token = Tokens.content_info(content, [signer], [tsa])
            with pytest.raises(CmsError, match="not signed by a pinned time-stamping authority"):
                TimestampToken.verify_token(Der.parse(token), DATA, trusting())

    def test_a_negative_serial_is_read(self) -> None:
        tsa = Pki.tsa()
        content = Tokens.info()
        signer = Tokens.signer_info(
            content, Pki.TSA, tsa, identifier=Asn1.seq(tsa.issuer, Asn1.integer(-7))
        )
        parsed = Cms.parse(Der.parse(Tokens.content_info(content, [signer], [tsa])))
        assert parsed.signers[0].serial == -7

    def test_a_pinned_intermediate_that_has_expired_breaks_the_path(self) -> None:
        tsa = Pki.tsa(under="Middle", signer=Pki.MIDDLE)
        old = Certificate.from_der(
            Pki.cert(
                "Middle", "Root", Pki.MIDDLE, Pki.ROOT, serial=2, ca=True, not_after="250101000000Z"
            )
        )
        assert CertificatePath.holds(tsa, (tsa, old, Pki.root()), WHEN) is False
        assert CertificatePath.holds(tsa, (tsa, Pki.middle(), Pki.root()), WHEN) is True
