"""X.509 certificates and keys, read strictly (`intel/provenance/x509.py`): each shape a certificate or a key is refused for, the fields it
yields, and PEM armour. Certificates are built here byte by byte, signed with Ed25519, so each refusal is the one change that causes it."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
from dataclasses import FrozenInstanceError
from typing import Any

import pytest

from cordon_scanner.foundation.signatures.der import DerError
from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer
from cordon_scanner.intel.provenance.x509 import Certificate, Pem, PublicKey
from support import ROOT

ED25519 = "1.3.101.112"
RSA_SHA256 = "1.2.840.113549.1.1.11"
ECDSA_SHA256 = "1.2.840.10045.4.3.2"
BASIC = "2.5.29.19"
SAN = "2.5.29.17"
EKU = "2.5.29.37"
POISON = "1.3.6.1.4.1.11129.2.4.3"


class Asn1:
    """Just enough DER to write a certificate: every length and integer in its fewest bytes."""

    @staticmethod
    def tlv(tag: int, body: bytes) -> bytes:
        if len(body) < 0x80:
            return bytes([tag, len(body)]) + body
        size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
        return bytes([tag, 0x80 | len(size)]) + size + body

    @staticmethod
    def seq(*parts: bytes) -> bytes:
        return Asn1.tlv(0x30, b"".join(parts))

    @staticmethod
    def oid(text: str) -> bytes:
        arcs = [int(p) for p in text.split(".")]
        body = bytearray([arcs[0] * 40 + arcs[1]])
        for arc in arcs[2:]:
            chunk = [arc & 0x7F]
            arc >>= 7
            while arc:
                chunk.append(0x80 | (arc & 0x7F))
                arc >>= 7
            body += bytes(reversed(chunk))
        return Asn1.tlv(0x06, bytes(body))

    @staticmethod
    def integer(value: int) -> bytes:
        size = max(1, (value.bit_length() + 8) // 8)
        return Asn1.tlv(0x02, value.to_bytes(size, "big", signed=True))

    @staticmethod
    def boolean(value: bool) -> bytes:
        return Asn1.tlv(0x01, b"\xff" if value else b"\x00")

    @staticmethod
    def octets(data: bytes) -> bytes:
        return Asn1.tlv(0x04, data)

    @staticmethod
    def bits(data: bytes) -> bytes:
        return Asn1.tlv(0x03, b"\x00" + data)

    @staticmethod
    def null() -> bytes:
        return Asn1.tlv(0x05, b"")

    @staticmethod
    def utc(text: str) -> bytes:
        return Asn1.tlv(0x17, text.encode("ascii"))

    @staticmethod
    def general(text: str) -> bytes:
        return Asn1.tlv(0x18, text.encode("ascii"))

    @staticmethod
    def name(common: str) -> bytes:
        return Asn1.seq(
            Asn1.tlv(0x31, Asn1.seq(Asn1.oid("2.5.4.3"), Asn1.tlv(0x0C, common.encode())))
        )


class Armour:
    @staticmethod
    def block(label: str, data: bytes) -> str:
        encoded = base64.b64encode(data).decode()
        return f"-----BEGIN {label}-----\n{encoded}\n-----END {label}-----\n"


class Keys:
    ISSUER = Ed25519Signer.generate()
    SUBJECT = Ed25519Signer.generate()

    @staticmethod
    def spki(public: bytes) -> bytes:
        return Asn1.seq(Asn1.seq(Asn1.oid(ED25519)), Asn1.bits(public))


class Built:
    """One certificate as a test builds it: the defaults are a valid v3 certificate signed by `Keys.ISSUER`."""

    @staticmethod
    def algorithm(oid: str = ED25519) -> bytes:
        return Asn1.seq(Asn1.oid(oid))

    @staticmethod
    def extension(oid: str, value: bytes, *, critical: bool = False) -> bytes:
        parts = [Asn1.oid(oid)] + ([Asn1.boolean(True)] if critical else []) + [Asn1.octets(value)]
        return Asn1.seq(*parts)

    @staticmethod
    def make(
        *,
        version: bytes | None = None,
        serial: int = 7,
        inner: bytes | None = None,
        outer: bytes | None = None,
        validity: bytes | None = None,
        extensions: list[bytes] | None = None,
        extra: list[bytes] | None = None,
        spki: bytes | None = None,
        outer_parts: int = 3,
    ) -> bytes:
        version = version if version is not None else Asn1.tlv(0xA0, Asn1.integer(2))
        inner = inner if inner is not None else Built.algorithm()
        validity = validity or Asn1.seq(Asn1.utc("200101000000Z"), Asn1.utc("300101000000Z"))
        fields = [
            version,
            Asn1.integer(serial),
            inner,
            Asn1.name("issuer"),
            validity,
            Asn1.name("subject"),
            spki or Keys.spki(Keys.SUBJECT.public),
        ]
        if extensions is not None:
            fields.append(Asn1.tlv(0xA3, Asn1.seq(*extensions)))
        fields += extra or []
        tbs = Asn1.seq(*fields)
        signature = Keys.ISSUER.sign(tbs)
        parts = [tbs, outer if outer is not None else Built.algorithm(), Asn1.bits(signature)]
        return Asn1.seq(*parts[:outer_parts])

    @staticmethod
    def load(**keywords: Any) -> Certificate:
        return Certificate.from_der(Built.make(**keywords))


class TestAKeyIsReadStrictly:
    def test_an_ed25519_key_is_read_and_verifies_its_own_signature(self) -> None:
        key = PublicKey.from_spki(Keys.spki(Keys.SUBJECT.public))
        signature = Keys.SUBJECT.sign(b"message")
        assert key.family == "ed25519"
        assert key.verify(b"message", signature, None) is True
        assert key.verify(b"another", signature, None) is False

    def test_a_key_info_of_the_wrong_shape_is_refused(self) -> None:
        with pytest.raises(DerError, match="a key info of the wrong shape"):
            PublicKey.from_spki(Asn1.seq(Built.algorithm()))

    def test_ed25519_parameters_must_be_absent(self) -> None:
        spki = Asn1.seq(Asn1.seq(Asn1.oid(ED25519), Asn1.null()), Asn1.bits(Keys.SUBJECT.public))
        with pytest.raises(DerError, match="Ed25519 key parameters must be absent"):
            PublicKey.from_spki(spki)

    def test_an_ed25519_key_of_the_wrong_length_is_refused(self) -> None:
        with pytest.raises(DerError, match="an Ed25519 key of the wrong length"):
            PublicKey.from_spki(Keys.spki(b"\x01" * 31))

    def test_a_key_algorithm_it_does_not_know_is_refused_by_name(self) -> None:
        spki = Asn1.seq(Asn1.seq(Asn1.oid("1.2.3.4")), Asn1.bits(b"\x01"))
        with pytest.raises(DerError, match=r"a key algorithm not supported: 1\.2\.3\.4"):
            PublicKey.from_spki(spki)

    def test_a_key_is_read_from_pem(self) -> None:
        pem = Armour.block("PUBLIC KEY", Keys.spki(Keys.SUBJECT.public))
        assert PublicKey.from_pem(pem).family == "ed25519"

    def test_a_key_is_never_used_with_a_signature_algorithm_of_another_family(self) -> None:
        key = PublicKey.from_spki(Keys.spki(Keys.SUBJECT.public))
        signature = Keys.SUBJECT.sign(b"m")
        assert key.verify_algorithm(ED25519, b"m", signature) is True
        assert key.verify_algorithm(ECDSA_SHA256, b"m", signature) is False
        assert key.verify_algorithm(RSA_SHA256, b"m", signature) is False
        assert key.verify_algorithm("1.2.3.4", b"m", signature) is False

    @pytest.mark.parametrize("hash_name", ["sha256", "sha512"])
    def test_ed25519_is_not_verified_under_a_hash(self, hash_name: str) -> None:
        key = PublicKey.from_spki(Keys.spki(Keys.SUBJECT.public))
        assert key.verify(b"m", Keys.SUBJECT.sign(b"m"), hash_name) is False

    def test_a_verdict_reached_once_is_served_again_and_the_oldest_are_dropped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        key = PublicKey.from_spki(Keys.spki(Keys.SUBJECT.public))
        monkeypatch.setattr(PublicKey, "VERDICTS", type(PublicKey.VERDICTS)())
        monkeypatch.setattr(PublicKey, "VERDICTS_MAX", 2)
        first = Keys.SUBJECT.sign(b"one")
        assert key.verify(b"one", first, None) is True
        assert key.verify(b"one", first, None) is True
        assert len(PublicKey.VERDICTS) == 1
        key.verify(b"two", Keys.SUBJECT.sign(b"two"), None)
        key.verify(b"three", Keys.SUBJECT.sign(b"three"), None)
        assert len(PublicKey.VERDICTS) == 2


class TestACertificateIsRefusedWhenItIsNot:
    def test_a_well_formed_certificate_yields_its_fields(self) -> None:
        cert = Built.load()
        assert cert.serial == 7
        assert cert.signature_algorithm == ED25519
        assert cert.not_before == dt.datetime(2020, 1, 1, tzinfo=dt.UTC)
        assert cert.not_after == dt.datetime(2030, 1, 1, tzinfo=dt.UTC)
        assert cert.extensions == {}
        assert cert.public_key().family == "ed25519"

    def test_it_is_signed_by_its_issuer_and_by_no_one_else(self) -> None:
        cert = Built.load()
        assert cert.signed_by(PublicKey.from_spki(Keys.spki(Keys.ISSUER.public))) is True
        assert cert.signed_by(PublicKey.from_spki(Keys.spki(Keys.SUBJECT.public))) is False

    def test_a_certificate_of_the_wrong_shape_is_refused(self) -> None:
        with pytest.raises(DerError, match="a certificate of the wrong shape"):
            Certificate.from_der(Built.make(outer_parts=2))

    def test_a_version_one_certificate_is_refused(self) -> None:
        with pytest.raises(DerError, match=r"not an X\.509 v3 certificate"):
            Built.load(version=Asn1.tlv(0xA0, Asn1.integer(0)))

    def test_a_certificate_with_no_version_is_refused(self) -> None:
        with pytest.raises(DerError, match=r"not an X\.509 v3 certificate"):
            Built.load(version=Asn1.integer(7))

    def test_signature_algorithms_that_differ_between_the_signed_part_and_outside_are_refused(
        self,
    ) -> None:
        with pytest.raises(DerError, match="the inner and outer signature algorithms differ"):
            Built.load(outer=Built.algorithm(ECDSA_SHA256))

    def test_a_validity_of_the_wrong_shape_is_refused(self) -> None:
        with pytest.raises(DerError, match="a validity of the wrong shape"):
            Built.load(validity=Asn1.seq(Asn1.utc("200101000000Z")))

    def test_a_field_after_the_key_that_is_not_the_extensions_is_refused(self) -> None:
        with pytest.raises(DerError, match="an unexpected certificate field"):
            Built.load(extra=[Asn1.tlv(0x84, b"x")])

    def test_unique_identifiers_are_allowed_and_unused(self) -> None:
        cert = Built.load(extra=[Asn1.tlv(0x81, b"\x00a"), Asn1.tlv(0x82, b"\x00b")])
        assert cert.extensions == {}


class TestTheAlgorithmIdentifiers:
    def test_an_empty_one_is_refused(self) -> None:
        with pytest.raises(DerError, match="an empty algorithm identifier"):
            Built.load(inner=Asn1.seq(), outer=Asn1.seq())

    @pytest.mark.parametrize("oid", [ED25519, ECDSA_SHA256])
    def test_ecdsa_and_ed25519_carry_no_parameters(self, oid: str) -> None:
        with_null = Asn1.seq(Asn1.oid(oid), Asn1.null())
        with pytest.raises(DerError, match="parameters that must be absent"):
            Built.load(inner=with_null, outer=with_null)

    def test_rsa_carries_an_explicit_null(self) -> None:
        plain = Asn1.seq(Asn1.oid(RSA_SHA256), Asn1.null())
        assert Built.load(inner=plain, outer=plain).signature_algorithm == RSA_SHA256

    @pytest.mark.parametrize(
        "algorithm",
        [Asn1.seq(Asn1.oid(RSA_SHA256)), Asn1.seq(Asn1.oid(RSA_SHA256), Asn1.integer(0))],
    )
    def test_rsa_with_anything_else_is_refused(self, algorithm: bytes) -> None:
        with pytest.raises(DerError, match="RSA signature algorithm parameters that are not NULL"):
            Built.load(inner=algorithm, outer=algorithm)


class TestTheValidityWindow:
    @pytest.mark.parametrize(
        ("text", "year"),
        [("490101000000Z", 2049), ("500101000000Z", 1950), ("991231235959Z", 1999)],
    )
    def test_a_two_digit_year_is_read_with_the_century_rfc_5280_gives_it(
        self, text: str, year: int
    ) -> None:
        cert = Built.load(validity=Asn1.seq(Asn1.utc(text), Asn1.utc("300101000000Z")))
        assert cert.not_before.year == year

    def test_a_four_digit_year_is_a_generalized_time(self) -> None:
        cert = Built.load(
            validity=Asn1.seq(Asn1.general("20400101000000Z"), Asn1.general("21000101000000Z"))
        )
        assert (cert.not_before.year, cert.not_after.year) == (2040, 2100)

    @pytest.mark.parametrize("text", ["2001010000Z", "200101000000", "200101000000+0000"])
    def test_a_utc_time_not_in_its_fixed_form_is_refused(self, text: str) -> None:
        with pytest.raises(DerError, match="a UTCTime not in YYMMDDHHMMSSZ"):
            Built.load(validity=Asn1.seq(Asn1.utc(text), Asn1.utc("300101000000Z")))

    @pytest.mark.parametrize("text", ["2040010100Z", "20400101000000", "20400101000000+00"])
    def test_a_generalized_time_not_in_its_fixed_form_is_refused(self, text: str) -> None:
        with pytest.raises(DerError, match="a GeneralizedTime not in YYYYMMDDHHMMSSZ"):
            Built.load(validity=Asn1.seq(Asn1.general(text), Asn1.general("21000101000000Z")))

    def test_anything_else_is_not_a_time(self) -> None:
        with pytest.raises(DerError, match="not a time"):
            Built.load(
                validity=Asn1.seq(Asn1.tlv(0x0C, b"200101000000Z"), Asn1.utc("300101000000Z"))
            )

    def test_the_window_includes_both_of_its_ends(self) -> None:
        cert = Built.load()
        start, end = cert.not_before, cert.not_after
        assert cert.valid_at(start) and cert.valid_at(end)
        assert not cert.valid_at(start - dt.timedelta(seconds=1))
        assert not cert.valid_at(end + dt.timedelta(seconds=1))


class TestTheExtensions:
    def test_an_extension_is_kept_by_its_oid_with_its_criticality(self) -> None:
        cert = Built.load(
            extensions=[
                Built.extension(BASIC, Asn1.seq(Asn1.boolean(True)), critical=True),
                Built.extension(EKU, Asn1.seq(Asn1.oid("1.3.6.1.5.5.7.3.3"))),
            ]
        )
        assert cert.extensions[BASIC].critical is True
        assert cert.extensions[EKU].critical is False

    def test_a_default_written_out_is_refused(self) -> None:
        written = Asn1.seq(Asn1.oid(EKU), Asn1.boolean(False), Asn1.octets(Asn1.seq()))
        with pytest.raises(DerError, match="a DEFAULT FALSE written out"):
            Built.load(extensions=[written])

    @pytest.mark.parametrize("parts", [1, 4])
    def test_an_extension_of_the_wrong_shape_is_refused(self, parts: int) -> None:
        pieces = [Asn1.oid(EKU), Asn1.boolean(True), Asn1.boolean(True), Asn1.octets(b"")]
        with pytest.raises(DerError, match="an extension of the wrong shape"):
            Built.load(extensions=[Asn1.seq(*pieces[:1] if parts == 1 else pieces)])

    def test_an_extension_that_appears_twice_is_refused(self) -> None:
        once = Built.extension(EKU, Asn1.seq())
        with pytest.raises(DerError, match=r"extension 2\.5\.29\.37 appears twice"):
            Built.load(extensions=[once, once])

    def test_a_critical_extension_it_does_not_understand_is_refused(self) -> None:
        with pytest.raises(DerError, match=r"a critical extension not understood: 1\.2\.3\.4"):
            Built.load(extensions=[Built.extension("1.2.3.4", Asn1.seq(), critical=True)])

    def test_the_precertificate_poison_may_be_critical(self) -> None:
        cert = Built.load(extensions=[Built.extension(POISON, Asn1.null(), critical=True)])
        assert cert.extensions[POISON].critical is True

    def test_an_unknown_extension_that_is_not_critical_is_kept(self) -> None:
        cert = Built.load(extensions=[Built.extension("1.2.3.4", Asn1.seq())])
        assert "1.2.3.4" in cert.extensions


class TestWhatTheExtensionsSay:
    def test_a_certificate_with_no_basic_constraints_is_not_a_ca(self) -> None:
        assert Built.load().is_ca() is False

    @pytest.mark.parametrize(
        ("value", "ca"),
        [
            (Asn1.seq(Asn1.boolean(True)), True),
            (Asn1.seq(), False),
            (Asn1.seq(Asn1.integer(0)), False),
        ],
    )
    def test_the_ca_flag_is_the_first_boolean_of_the_basic_constraints(
        self, value: bytes, ca: bool
    ) -> None:
        cert = Built.load(extensions=[Built.extension(BASIC, value, critical=True)])
        assert cert.is_ca() is ca

    def test_the_extended_key_usages_are_their_oids(self) -> None:
        assert Built.load().extended_key_usages() == set()
        usages = Asn1.seq(Asn1.oid("1.3.6.1.5.5.7.3.3"), Asn1.oid("1.3.6.1.5.5.7.3.1"))
        cert = Built.load(extensions=[Built.extension(EKU, usages)])
        assert cert.extended_key_usages() == {"1.3.6.1.5.5.7.3.3", "1.3.6.1.5.5.7.3.1"}

    def test_the_alternative_names_are_the_emails_and_uris_and_nothing_else(self) -> None:
        assert Built.load().subject_alternative_names() == []
        names = Asn1.seq(
            Asn1.tlv(0x81, b"dev@example.org"),
            Asn1.tlv(0x82, b"host.example.org"),
            Asn1.tlv(0x86, b"https://example.org/workflow"),
        )
        cert = Built.load(extensions=[Built.extension(SAN, names, critical=True)])
        assert cert.subject_alternative_names() == [
            ("email", "dev@example.org"),
            ("uri", "https://example.org/workflow"),
        ]

    def test_an_extension_is_read_as_a_der_string_or_as_raw_text(self) -> None:
        claim = "1.3.6.1.4.1.57264.1.1"
        cert = Built.load(
            extensions=[
                Built.extension(claim, Asn1.tlv(0x0C, b"issuer-name")),
                Built.extension("1.3.6.1.4.1.57264.1.2", b"raw text"),
            ]
        )
        assert cert.extension_text(claim, der_string=True) == "issuer-name"
        assert cert.extension_text("1.3.6.1.4.1.57264.1.2", der_string=False) == "raw text"

    def test_an_extension_that_is_absent_or_unreadable_is_none(self) -> None:
        cert = Built.load(
            extensions=[
                Built.extension("1.2.3.4", Asn1.null()),
                Built.extension("1.2.3.5", b"\xff\xfe"),
            ]
        )
        assert cert.extension_text("9.9.9", der_string=True) is None
        assert cert.extension_text("1.2.3.4", der_string=True) is None
        assert cert.extension_text("1.2.3.5", der_string=False) is None


class TestPemArmour:
    BODY = b"\x01\x02\x03\x04"

    def test_every_block_of_the_named_label_is_decoded_in_order(self) -> None:
        text = (
            Armour.block("CERTIFICATE", b"one")
            + Armour.block("OTHER", b"x")
            + Armour.block("CERTIFICATE", b"two")
        )
        assert Pem.decode_all(text, "CERTIFICATE") == [b"one", b"two"]

    def test_no_block_is_an_empty_list(self) -> None:
        assert Pem.decode_all("nothing here", "CERTIFICATE") == []

    def test_a_block_that_is_never_closed_is_refused(self) -> None:
        with pytest.raises(DerError, match="an unterminated PEM block"):
            Pem.decode_all("-----BEGIN CERTIFICATE-----\nAAAA\n", "CERTIFICATE")

    def test_text_that_is_not_base64_is_refused(self) -> None:
        text = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"
        with pytest.raises(DerError, match="PEM that is not base64"):
            Pem.decode_all(text, "CERTIFICATE")

    def test_exactly_one_block_is_expected_of_a_single_decode(self) -> None:
        assert Pem.decode(Armour.block("PUBLIC KEY", self.BODY), "PUBLIC KEY") == self.BODY
        with pytest.raises(DerError, match="expected one PUBLIC KEY, found 0"):
            Pem.decode("", "PUBLIC KEY")
        two = Armour.block("PUBLIC KEY", b"a") * 2
        with pytest.raises(DerError, match="expected one PUBLIC KEY, found 2"):
            Pem.decode(two, "PUBLIC KEY")

    def test_a_chain_of_certificates_is_read_from_pem(self) -> None:
        text = Armour.block("CERTIFICATE", Built.make()) + Armour.block("CERTIFICATE", Built.make())
        assert [c.serial for c in Certificate.from_pem(text)] == [7, 7]


class TestKeysOfTheOtherFamilies:
    """A key and one signature each, taken from the Wycheproof vectors, so no key is made here."""

    VECTORS = ROOT / "tests" / "unit" / "data" / "wycheproof"

    @staticmethod
    def first_valid(name: str) -> tuple[bytes, bytes, bytes, str]:
        data = json.loads((TestKeysOfTheOtherFamilies.VECTORS / name).read_text(encoding="utf-8"))
        for group in data["testGroups"]:
            for test in group["tests"]:
                if test["result"] == "valid":
                    return (
                        bytes.fromhex(group["publicKeyDer"]),
                        bytes.fromhex(test["msg"]),
                        bytes.fromhex(test["sig"]),
                        group["sha"].replace("-", "").lower(),
                    )
        raise AssertionError("no valid vector")

    @pytest.mark.parametrize(
        ("name", "family"),
        [
            ("ecdsa_secp256r1_sha256_test.json", "ec"),
            ("rsa_signature_2048_sha256_test.json", "rsa"),
        ],
    )
    def test_a_key_verifies_a_signature_of_its_own_family_and_hash(
        self, name: str, family: str
    ) -> None:
        spki, message, signature, digest = self.first_valid(name)
        key = PublicKey.from_spki(spki)
        assert key.family == family
        assert key.verify(message, signature, digest) is True
        assert key.verify(message + b"x", signature, digest) is False

    @pytest.mark.parametrize(
        "name", ["ecdsa_secp256r1_sha256_test.json", "rsa_signature_2048_sha256_test.json"]
    )
    def test_such_a_key_signs_nothing_without_a_hash(self, name: str) -> None:
        spki, message, signature, _ = self.first_valid(name)
        assert PublicKey.from_spki(spki).verify(message, signature, None) is False


class TestWhatTheCertificateStates:
    def test_the_issuer_and_the_subject_are_kept_as_the_exact_bytes_written(self) -> None:
        cert = Built.load()
        assert cert.issuer == Asn1.name("issuer")
        assert cert.subject == Asn1.name("subject")
        assert cert.issuer != cert.subject

    def test_a_negative_serial_is_read_as_one(self) -> None:
        assert Built.load(serial=-5).serial == -5

    def test_a_time_with_the_right_length_and_no_zulu_is_refused(self) -> None:
        with pytest.raises(DerError, match="a UTCTime not in YYMMDDHHMMSSZ"):
            Built.load(validity=Asn1.seq(Asn1.utc("2001010000001"), Asn1.utc("300101000000Z")))
        with pytest.raises(DerError, match="a GeneralizedTime not in YYYYMMDDHHMMSSZ"):
            Built.load(
                validity=Asn1.seq(Asn1.general("204001010000001"), Asn1.general("21000101000000Z"))
            )

    def test_an_alternative_name_that_is_not_ascii_is_refused_not_guessed(self) -> None:
        names = Asn1.seq(Asn1.tlv(0x81, b"d\xffv@example.org"))
        cert = Built.load(extensions=[Built.extension(SAN, names)])
        with pytest.raises(UnicodeDecodeError):
            cert.subject_alternative_names()

    def test_an_extension_once_read_cannot_be_changed(self) -> None:
        cert = Built.load(extensions=[Built.extension("1.2.3.4", Asn1.seq())])
        with pytest.raises(FrozenInstanceError):
            cert.extensions["1.2.3.4"].critical = True  # type: ignore[misc]


class TestTheVerdictsKeptForReuse:
    @staticmethod
    def signed(key: PublicKey, text: bytes) -> bytes:
        signature = Keys.SUBJECT.sign(text)
        assert key.verify(text, signature, None) is True
        return signature

    def test_the_verdict_used_most_recently_is_the_last_to_be_dropped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        key = PublicKey.from_spki(Keys.spki(Keys.SUBJECT.public))
        monkeypatch.setattr(PublicKey, "VERDICTS", type(PublicKey.VERDICTS)())
        monkeypatch.setattr(PublicKey, "VERDICTS_MAX", 2)
        self.signed(key, b"a")
        self.signed(key, b"b")
        key.verify(b"a", Keys.SUBJECT.sign(b"a"), None)  # a is used again: b is now the oldest
        self.signed(key, b"c")
        kept = [entry[2] for entry in PublicKey.VERDICTS]
        assert len(kept) == 2
        assert hashlib.sha512(b"b").digest() not in kept
        assert hashlib.sha512(b"a").digest() in kept and hashlib.sha512(b"c").digest() in kept

    def test_the_default_bound_is_four_thousand_and_ninety_six(self) -> None:
        assert PublicKey.VERDICTS_MAX == 4096
