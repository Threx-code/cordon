"""The Authenticode signature reader (modules.signature) against the reference engine's recorded values, plus
the ASN.1 primitives it is built on. ``values()`` returns schema-shaped data; recode() renders it the way
the reference reports ``pe.signatures`` (bytes as hex, a sequence as its slots in order, integers signed) so
the two compare leaf by leaf. The real-file and malformed-file differentials live in the review harness;
these pin the fixture's values and the structured parse's opacity contract: a malformation in declared
structure fails the parse, one inside an opaque value (an OCTET STRING, or a CMS non-certificate
CertificateChoices) does not.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest

from cordon_scanner.detect.binary.modules import signature as rs
from cordon_scanner.detect.binary.modules.der import BadDer, Clock, Tlv
from cordon_scanner.detect.binary.modules.values import Call, Data, Record, Scalar, Seq
from cordon_scanner.detect.binary.modules.x509 import X500
from support import ROOT

DIR = ROOT / "tests" / "unit" / "data" / "rule_reference" / "modules"
EXPECTED: dict[str, Any] = json.loads((DIR / "expected.json").read_text(encoding="utf-8"))
SIGNED = sorted(n for n, e in EXPECTED.items() if (e["modules"].get("pe") or {}).get("signatures"))


class Render:
    """Schema-shaped data rendered and flattened the way the reference reports ``pe.signatures``."""

    @staticmethod
    def recode(declared: Any, data: Any) -> Any:
        if data is None or isinstance(declared, Call):
            return None
        if isinstance(declared, Scalar):
            if declared is Scalar.TEXT:
                return {"b": data.hex()}
            if declared is Scalar.INT:
                v = data & ((1 << 64) - 1)
                return v - (1 << 64) if v >> 63 else v
            return data
        if isinstance(declared, Record):
            out = {}
            for k, kind in declared.fields.items():
                if k in data and data[k] is not None:
                    rendered = Render.recode(kind, data[k])
                    if rendered is not None:
                        out[k] = rendered
            return out
        if isinstance(declared, Seq):
            return [Render.recode(declared.item, v) for _k, v in sorted(data.items())]
        return data

    @staticmethod
    def leaves(value: Any, prefix: str, out: dict[str, Any]) -> dict[str, Any]:
        if isinstance(value, dict) and "b" not in value:
            for k, x in value.items():
                Render.leaves(x, f"{prefix}.{k}" if prefix else str(k), out)
        elif isinstance(value, list):
            for i, x in enumerate(value):
                Render.leaves(x, f"{prefix}[{i}]", out)
            out[prefix + "#len"] = len(value)
        else:
            out[prefix] = value
        return out


class TestSignatureValues:
    """Every signature value the reference recorded for a signed fixture comes back byte-identical."""

    def test_values_match_the_reference(self) -> None:
        assert SIGNED, "expected at least one signed fixture"
        for name in SIGNED:
            data = (DIR / name).read_bytes()
            signatures, _is_signed = rs.Signatures.signature_values(data)
            got = Render.leaves(Render.recode(Seq(rs.SIGNATURE), signatures), "", {})
            want = Render.leaves(EXPECTED[name]["modules"]["pe"]["signatures"], "", {})
            assert {
                k: got.get(k, "MISSING") for k in want if got.get(k, "MISSING") != want[k]
            } == {}
            assert sorted(set(got) - set(want)) == []

    def test_is_signed_matches(self) -> None:
        for name in SIGNED:
            _sigs, is_signed = rs.Signatures.signature_values((DIR / name).read_bytes())
            assert is_signed == EXPECTED[name]["modules"]["pe"].get("is_signed", 0)

    def test_conforms_to_the_declared_schema(self) -> None:
        for name in SIGNED:
            signatures, _ = rs.Signatures.signature_values((DIR / name).read_bytes())
            assert Data.conforms(Seq(rs.SIGNATURE), signatures) == []

    def test_a_non_pe_has_no_signatures(self) -> None:
        signatures, is_signed = rs.Signatures.signature_values(
            b"not an executable at all, no MZ header"
        )
        assert signatures == {}
        assert is_signed == 0


class TestAsn1Decoder:
    """The BER decoder the structured parse reads through."""

    @staticmethod
    def tlv(tag: int, body: bytes) -> bytes:
        return bytes([tag, len(body)]) + body

    def test_decode_reads_a_sequence(self) -> None:
        inner = self.tlv(0x02, b"\x01") + self.tlv(0x02, b"\x02")  # two INTEGERs
        node = Tlv.decode(self.tlv(0x30, inner))
        assert node.is_tag(16) and node.constructed
        assert [c.whole_number() for c in node.row(2)] == [1, 2]

    def test_integer_rejects_non_minimal_padding(self) -> None:
        # 0x00 0x01 is a padded encoding of 1; OpenSSL's c2i refuses it
        try:
            Tlv.number_from(b"\x00\x01")
        except BadDer:
            pass
        else:
            raise AssertionError("expected BadDer on a padded integer")


class TestCountersignCertSetOpacity:
    """The parse is the template: a Microsoft timestamp's certificate set may hold a non-certificate
    CertificateChoices (a v1AttrCert [1]), which CMS types as one opaque SEQUENCE and never descends. A
    scatter inside such an element must not fail the countersignature -- it still verifies with its full
    chain and digest, the signed content being untouched -- while a malformed element's own TLV header, or a
    damaged plain certificate (declared structure, which is descended), is refused. cpython-wmi.pyd carries a
    real, verifying Microsoft timestamp; we append elements to its countersignature's certificate set and
    refix the enclosing DER lengths, so the signature over the untouched signed content still holds.

    The named difference (modules.signature): the reference empties such a countersignature; this
    reader reports it verified, since its signature, imprint and digest all check. It is the only
    difference left on the 14,292-file malformed set: 43 values, on one file."""

    @staticmethod
    def _der_len(length: int) -> bytes:
        if length < 0x80:
            return bytes([length])
        body = length.to_bytes((length.bit_length() + 7) // 8, "big")
        return bytes([0x80 | len(body)]) + body

    @staticmethod
    def _reseal(tag: int, body: bytes) -> bytes:
        return bytes([tag]) + TestCountersignCertSetOpacity._der_len(len(body)) + body

    def _timestamp(self) -> tuple[Tlv, bytes]:
        """The real Microsoft-timestamp countersignature value, and the parent signature it stamps."""
        data = (DIR / "cpython-wmi.pyd").read_bytes()
        at = int.from_bytes(data[0x3C:0x40], "little")
        is64 = int.from_bytes(data[at + 0x18 : at + 0x1A], "little") == 0x20B
        table = at + (16 if is64 else 0) + 0x98
        addr = int.from_bytes(data[table : table + 4], "little")
        length = int.from_bytes(data[addr : addr + 4], "little")
        _, signed = rs.Pkcs7.parse(data[addr + 8 : addr + length])
        assert signed is not None
        signer = signed.signers[0]
        value = rs.Signer.values_of(signer.unsigned_attrs, rs.Signatures.MS_TIMESTAMP)
        assert value is not None
        return value[0], signer.signature

    def _with_extra(self, value: Tlv, extra: bytes) -> Tlv:
        """``value`` (a ContentInfo) with ``extra`` appended to its SignedData certificate set, the enclosing
        DER lengths refixed."""
        oid, content = value.row(2)
        (signed,) = content.unpack()
        parts = signed.unpack()
        index = next(i for i, p in enumerate(parts) if p.is_context(0) and p.constructed)
        spans = [p.span for p in parts]
        spans[index] = self._reseal(parts[index].span[0], parts[index].body + extra)
        new_signed = self._reseal(signed.span[0], b"".join(spans))
        new_content = self._reseal(content.span[0], new_signed)
        return Tlv.decode(self._reseal(value.span[0], oid.span + new_content))

    def test_the_real_timestamp_verifies(self) -> None:
        value, parent = self._timestamp()
        counter = rs.Countersign.from_microsoft(value, parent, 0)
        assert counter.verified
        assert len(counter.chain or []) == 2
        assert counter.digest_alg == "sha256"

    def test_a_scatter_inside_an_opaque_choice_still_verifies(self) -> None:
        # a well-formed v1AttrCert [1] whose interior is a truncated SEQUENCE: kept opaque, so untouched
        value, parent = self._timestamp()
        counter = rs.Countersign.from_microsoft(
            self._with_extra(value, bytes([0xA1, 0x03, 0x30, 0x01, 0x02])), parent, 0
        )
        assert counter.verified
        assert len(counter.chain or []) == 2
        assert counter.digest_alg == "sha256"

    def test_a_choice_whose_own_tlv_overruns_is_refused(self) -> None:
        # the element must still be one well-formed TLV: a [1] whose length runs past the set is refused
        value, parent = self._timestamp()
        counter = rs.Countersign.from_microsoft(
            self._with_extra(value, bytes([0xA1, 0x7F, 0x30, 0x01, 0x02])), parent, 0
        )
        assert not counter.verified
        assert not counter.chain
        assert counter.digest_alg is None

    def test_a_damaged_plain_certificate_is_refused(self) -> None:
        # a malformed plain certificate (a SEQUENCE that is not a certificate) is declared structure: it is
        # descended, fails the whole parse, and the countersignature comes out empty
        value, parent = self._timestamp()
        counter = rs.Countersign.from_microsoft(
            self._with_extra(value, bytes([0x30, 0x01, 0x02])), parent, 0
        )
        assert not counter.verified
        assert not counter.chain
        assert counter.digest_alg is None


class TestClock:
    """ASN.1 time to seconds since the epoch, matching OpenSSL's ASN1_TIME_to_tm then timegm."""

    @staticmethod
    def utc(text: bytes) -> Tlv:
        return Tlv(0, False, 23, b"\x17" + bytes([len(text)]) + text, text)

    @staticmethod
    def generalized(text: bytes) -> Tlv:
        return Tlv(0, False, 24, b"\x18" + bytes([len(text)]) + text, text)

    def test_utc_time_and_its_century(self) -> None:
        assert Clock.seconds(self.utc(b"200101000000Z")) == 1577836800
        assert Clock.seconds(self.utc(b"500101000000Z")) == -631152000

    def test_offset_and_omitted_seconds(self) -> None:
        assert Clock.seconds(self.utc(b"2001010000Z")) == 1577836800
        assert Clock.seconds(self.utc(b"200101010000+0100")) == 1577836800

    def test_fractional_seconds_only_in_generalized_time(self) -> None:
        assert Clock.seconds(self.generalized(b"20200101000000.123Z")) == 1577836800
        assert Clock.seconds(self.utc(b"200101000000.1Z")) is None

    def test_an_impossible_date_reads_as_the_fallback(self) -> None:
        bad = self.utc(b"200230000000Z")
        assert Clock.seconds(bad) is None
        assert Clock.at_or_fallback(bad) == Clock.FALLBACK == -2209075200

    def test_timegm_reaches_any_year(self) -> None:
        assert Clock.timegm(1970, 1, 1, 0, 0, 0) == 0
        assert Clock.timegm(1, 1, 1, 0, 0, 0) == -62135596800


class TestX500Names:
    """X.509 names: the one-line form and the folded comparison key, as OpenSSL builds them."""

    @staticmethod
    def name(*entries: tuple[str, int, bytes]) -> X500:
        rdns = []
        for oid, tag, value in entries:
            arcs = [int(x) for x in oid.split(".")]
            body = bytes([arcs[0] * 40 + arcs[1], *arcs[2:]])
            atv = b"\x06" + bytes([len(body)]) + body + bytes([tag, len(value)]) + value
            atv = b"\x30" + bytes([len(atv)]) + atv
            rdns.append(b"\x31" + bytes([len(atv)]) + atv)
        raw = b"".join(rdns)
        return X500.parse(Tlv.decode(b"\x30" + bytes([len(raw)]) + raw))

    def test_oneline_short_names_and_escapes(self) -> None:
        n = self.name(("2.5.4.6", 19, b"US"), ("2.5.4.3", 12, b"caf\xc3\xa9"))
        assert n.one_line() == b"/C=US/CN=caf\\xC3\\xA9"

    def test_names_fold_as_openssl_compares_them(self) -> None:
        spaced = self.name(("2.5.4.3", 19, b"  Example   CA "))
        plain = self.name(("2.5.4.3", 12, b"example ca"))
        assert spaced.key == plain.key

    def test_a_refused_value_type_fails_the_name(self) -> None:
        try:
            self.name(("2.5.4.3", 26, b"visible"))
        except BadDer:
            pass
        else:
            raise AssertionError("expected BadDer on a value type OpenSSL refuses")


class TestMoreAsn1:
    def test_integer_signed_values(self) -> None:
        assert Tlv.number_from(b"\x00\x80") == 128
        assert Tlv.number_from(b"\xff\x00") == -256

    def test_indefinite_length_is_read(self) -> None:
        node = Tlv.decode(b"\x30\x80\x02\x01\x05\x00\x00")
        assert node.indefinite
        assert node.unpack()[0].whole_number() == 5


class TestDerAtItsEdges:
    @staticmethod
    def tlv(data: bytes) -> Tlv:
        return Tlv.decode(data)

    @pytest.mark.parametrize(
        ("data", "use", "reason"),
        [
            (b"\x02\x01\x01", lambda t: t.insist(4), "expected universal 4"),
            (b"\x02\x01\x01", lambda t: t.unpack(), "not constructed"),
            (b"\x31\x00", lambda t: t.row(), "not a SEQUENCE"),
            (b"\x30\x03\x02\x01\x01", lambda t: t.row(2), "wrong length"),
            (b"\x30\x00", lambda t: t.bag(), "not a SET"),
            (b"\x30\x00", lambda t: t.tagged_bag(0), "not an implicit SET"),
            (b"\x04\x01\x01", lambda t: t.whole_number(), "not an INTEGER"),
            (b"\x02\x00", lambda t: t.whole_number(), "an empty integer"),
            (b"\x06\x00", lambda t: t.object_id(), "malformed object identifier"),
            (b"\x06\x02\x2a\x80", lambda t: t.object_id(), "malformed object identifier"),
            (b"\x02\x01\x01", lambda t: t.bytes_of(), "not an OCTET STRING"),
        ],
    )
    def test_a_value_of_the_wrong_shape_is_refused(self, data: bytes, use, reason: str) -> None:
        with pytest.raises(BadDer, match=reason):
            use(self.tlv(data))

    def test_a_leading_zero_arc_and_joined_pieces(self) -> None:
        with pytest.raises(BadDer, match="leading zero"):
            self.tlv(b"\x06\x03\x2a\x80\x01").object_id()
        assert self.tlv(b"\x24\x06\x04\x01a\x04\x01b").joined() == b"ab"

    def test_a_high_tag_number_and_its_bounds(self) -> None:
        assert self.tlv(b"\x1f\x81\x00\x00").tag == 128
        with pytest.raises(BadDer, match="tag out of range"):
            self.tlv(b"\x1f" + b"\xff" * 6 + b"\x00\x00")

    def test_indefinite_lengths(self) -> None:
        with pytest.raises(BadDer, match="indefinite length on a primitive"):
            self.tlv(b"\x04\x80\x00\x00")
        with pytest.raises(BadDer, match="no end-of-contents"):
            self.tlv(b"\x30\x80\x02\x01\x01")

    @pytest.mark.parametrize(
        "text",
        [b"2501010000", b"250101000060Z", b"250230000000Z", b"2501010000a0Z", b"250101000000+01",
         b"250101000000+0a00", b"250101000000+2500", b"250101000000X", b"250101000000Zx"],
    )  # fmt: skip
    def test_a_utc_time_openssl_would_not_read_is_none(self, text: bytes) -> None:
        assert Clock.seconds(self.tlv(bytes([0x17, len(text)]) + text)) is None

    @pytest.mark.parametrize("text", [b"20250101000000.", b"20250101000000.Z"])
    def test_a_generalized_time_with_an_empty_fraction_is_none(self, text: bytes) -> None:
        assert Clock.seconds(self.tlv(bytes([0x18, len(text)]) + text)) is None

    def test_an_offset_time_and_a_digest_this_python_lacks(self, monkeypatch) -> None:
        from cordon_scanner.detect.binary.modules.der import Hash

        assert Clock.seconds(self.tlv(b"\x17\x11" + b"250101000000+0100")) == Clock.seconds(
            self.tlv(b"\x17\x0d" + b"241231230000Z")
        )

        def missing(name, data=b""):
            raise ValueError("unsupported")

        from cordon_scanner.detect.binary.modules import der

        monkeypatch.setattr(der.hashlib, "new", missing)
        assert Hash.compute("sha256", b"x") is None


class TestPkcs9Countersignatures:
    """The legacy (PKCS #9) countersignature, read step by step: a signer info built here that names a
    certificate of the signed fixture, with or without each attribute the reader needs."""

    SHA256 = bytes.fromhex("0609608648016503040201") + b"\x05\x00"
    RSA = bytes.fromhex("06092a864886f70d010101") + b"\x05\x00"
    SIGNING_TIME = bytes.fromhex("06092a864886f70d010905")
    MESSAGE_DIGEST = bytes.fromhex("06092a864886f70d010904")

    @staticmethod
    def seal(tag: int, body: bytes) -> bytes:
        return TestCountersignCertSetOpacity._reseal(tag, body)

    def certificates(self) -> tuple[list[Any], bytes]:
        data = (DIR / "cpython-wmi.pyd").read_bytes()
        at = int.from_bytes(data[0x3C:0x40], "little")
        is64 = int.from_bytes(data[at + 0x18 : at + 0x1A], "little") == 0x20B
        table = at + (16 if is64 else 0) + 0x98
        addr = int.from_bytes(data[table : table + 4], "little")
        length = int.from_bytes(data[addr : addr + 4], "little")
        _, signed = rs.Pkcs7.parse(data[addr + 8 : addr + length])
        assert signed is not None
        return list(signed.certs), signed.signers[0].signature

    def signer(
        self, cert: Any, *, time: bool = True, digest: bool = True, algorithm: bytes = SHA256
    ) -> Tlv:
        seal = self.seal
        attrs = b""
        if time:
            attrs += seal(0x30, self.SIGNING_TIME + seal(0x31, seal(0x17, b"250101000000Z")))
        if digest:
            attrs += seal(0x30, self.MESSAGE_DIGEST + seal(0x31, seal(0x04, b"\x11" * 32)))
        sid = seal(0x30, cert.issuer.raw + seal(0x02, cert.serial_bytes))
        body = seal(0x02, b"\x01") + sid + seal(0x30, algorithm) + seal(0xA0, attrs)
        body += seal(0x30, self.RSA) + seal(0x04, b"\x01" * 256)
        return Tlv.decode(seal(0x30, body))

    def test_a_value_that_is_no_signer_info_is_an_empty_countersignature(self) -> None:
        out = rs.Countersign.from_pkcs9(Tlv.decode(b"\x02\x01\x01"), [], b"", 0)
        assert (out.sign_time, out.digest_alg, out.verified) == (0, None, False)

    def test_each_missing_step_stops_the_reading_there(self) -> None:
        certs, parent = self.certificates()
        cert = certs[0]
        no_time = rs.Countersign.from_pkcs9(self.signer(cert, time=False), certs, parent, 0)
        assert (no_time.sign_time, no_time.digest_alg, no_time.chain) == (0, "sha256", None)
        unknown_signer = rs.Countersign.from_pkcs9(self.signer(cert), [], parent, 0)
        assert unknown_signer.sign_time == 1735689600 and unknown_signer.chain is None
        no_digest = rs.Countersign.from_pkcs9(self.signer(cert, digest=False), certs, parent, 0)
        assert no_digest.chain is not None and not no_digest.digest
        odd = bytes.fromhex("06032a0304") + b"\x05\x00"
        unknown_hash = rs.Countersign.from_pkcs9(self.signer(cert, algorithm=odd), certs, parent, 0)
        assert not unknown_hash.digest and not unknown_hash.verified

    def test_a_signature_that_is_not_the_certificates_is_not_verified(self) -> None:
        certs, parent = self.certificates()
        out = rs.Countersign.from_pkcs9(self.signer(certs[0]), certs, parent, 0)
        assert out.digest == b"\x11" * 32 and not out.verified


class Der:
    """Hand-built SignedData pieces: a ContentInfo, its SignedData and a signer info, each field given."""

    SIGNED = bytes.fromhex("06092a864886f70d010702")
    DATA = bytes.fromhex("06092a864886f70d010701")
    TST_INFO = bytes.fromhex("060b2a864886f70d0109100104")
    SPC_INDIRECT = bytes.fromhex("060a2b060104018237020104")
    SPC_NESTED = bytes.fromhex("060a2b060104018237020401")
    PKCS9_COUNTERSIG = bytes.fromhex("06092a864886f70d010906")
    MS_TIMESTAMP = bytes.fromhex("060a2b060104018237030301")
    SHA256 = TestPkcs9Countersignatures.SHA256
    RSA = TestPkcs9Countersignatures.RSA
    MESSAGE_DIGEST = TestPkcs9Countersignatures.MESSAGE_DIGEST

    @staticmethod
    def seal(tag: int, body: bytes) -> bytes:
        return TestCountersignCertSetOpacity._reseal(tag, body)

    @staticmethod
    def attribute(oid: bytes, value: bytes) -> bytes:
        return Der.seal(0x30, oid + Der.seal(0x31, value))

    @staticmethod
    def by_name(cert: Any) -> bytes:
        return Der.seal(0x30, cert.issuer.raw + Der.seal(0x02, cert.serial_bytes))

    @staticmethod
    def signer_info(*fields: bytes) -> bytes:
        return Der.seal(0x30, b"".join(fields))

    @staticmethod
    def plain_signer(
        sid: bytes, *, signed: bytes | None = None, unsigned: bytes | None = None
    ) -> bytes:
        seal = Der.seal
        fields = [seal(0x02, b"\x01"), sid, seal(0x30, Der.SHA256)]
        if signed is not None:
            fields.append(seal(0xA0, signed))
        fields += [seal(0x30, Der.RSA), seal(0x04, b"\x01" * 16)]
        if unsigned is not None:
            fields.append(seal(0xA1, unsigned))
        return Der.signer_info(*fields)

    @staticmethod
    def signed_data(
        *,
        inner: bytes | None = None,
        certs: bytes = b"",
        crls: bytes = b"",
        signers: bytes | None = None,
        after: bytes = b"",
    ) -> bytes:
        seal = Der.seal
        body = seal(0x02, b"\x01") + seal(0x31, seal(0x30, Der.SHA256))
        body += inner if inner is not None else seal(0x30, Der.DATA)
        body += certs + crls
        body += seal(0x31, signers if signers is not None else b"") + after
        return seal(0x30, Der.SIGNED + seal(0xA0, seal(0x30, body)))

    @staticmethod
    def no_name() -> bytes:
        return Der.seal(0x30, Der.seal(0x30, b"") + Der.seal(0x02, b"\x05"))


class TestSignedDataTemplate:
    """SignedData and its signer infos read field by field: a field missing or out of its place is refused where
    the template refuses it, and each optional field is taken when it is there."""

    def test_a_plain_signed_data_reads(self) -> None:
        kind, signed = rs.Pkcs7.parse(Der.signed_data(signers=Der.plain_signer(Der.no_name())))
        assert kind == rs.Pkcs7.SIGNED and signed is not None
        assert (signed.version, signed.content_type, signed.content, signed.certs) == (
            1,
            "1.2.840.113549.1.7.1",
            None,
            [],
        )
        assert [s.serial for s in signed.signers] == [5]

    def test_a_revocation_set_is_stepped_over(self) -> None:
        _, signed = rs.Pkcs7.parse(Der.signed_data(crls=Der.seal(0xA1, b"")))
        assert signed is not None and signed.signers == []

    def test_a_field_after_the_signers_is_refused(self) -> None:
        with pytest.raises(BadDer, match="fields out of place"):
            rs.Pkcs7.parse(Der.signed_data(after=Der.seal(0x02, b"\x01")))

    def test_an_inner_content_without_its_explicit_tag_is_refused(self) -> None:
        inner = Der.seal(0x30, Der.DATA + Der.seal(0x04, b"x"))
        with pytest.raises(BadDer, match="inner content that is not"):
            rs.Pkcs7.parse(Der.signed_data(inner=inner))

    def test_cms_wants_the_encapsulated_content_as_octets(self) -> None:
        inner = Der.seal(0x30, Der.DATA + Der.seal(0xA0, Der.seal(0x30, b"")))
        with pytest.raises(BadDer, match="not an OCTET STRING"):
            rs.Pkcs7.parse(Der.signed_data(inner=inner), cms=True)
        _, signed = rs.Pkcs7.parse(Der.signed_data(inner=inner))
        assert signed is not None and signed.content is not None and signed.content.is_tag(16)

    def test_signed_data_whose_content_is_not_tagged_is_refused(self) -> None:
        with pytest.raises(BadDer, match="content that is not"):
            rs.Pkcs7.parse(Der.seal(0x30, Der.SIGNED + Der.seal(0x04, b"x")))

    def test_signed_data_without_content_is_nothing_for_pkcs7_and_refused_by_cms(self) -> None:
        bare = Der.seal(0x30, Der.SIGNED)
        assert rs.Pkcs7.parse(bare) == (rs.Pkcs7.SIGNED, None)
        with pytest.raises(BadDer, match="without content"):
            rs.Pkcs7.parse(bare, cms=True)

    def test_another_content_type_is_named_but_not_read(self) -> None:
        tagged = Der.seal(0x30, Der.DATA + Der.seal(0xA0, b""))
        assert rs.Pkcs7.parse(tagged) == ("1.2.840.113549.1.7.1", None)
        with pytest.raises(BadDer, match="not SignedData"):
            rs.Pkcs7.parse(tagged, cms=True)
        with pytest.raises(BadDer, match="content that is not"):
            rs.Pkcs7.parse(Der.seal(0x30, Der.DATA + Der.seal(0x04, b"x")))

    def test_a_signer_named_by_key_is_cms_only(self) -> None:
        certs, _ = TestPkcs9Countersignatures().certificates()
        cert = next(c for c in certs if c.subject_key_id)
        named = Der.signed_data(signers=Der.plain_signer(Der.seal(0x80, cert.subject_key_id)))
        _, signed = rs.Pkcs7.parse(named, cms=True)
        assert signed is not None
        (signer,) = signed.signers
        assert (signer.key_id, signer.issuer, signer.serial) == (cert.subject_key_id, None, None)
        assert signer.locate(certs) is cert
        other = Der.signed_data(signers=Der.plain_signer(Der.seal(0x80, b"\x00" * 20)))
        _, unknown = rs.Pkcs7.parse(other, cms=True)
        assert unknown is not None and unknown.signers[0].locate(certs) is None
        with pytest.raises(BadDer, match="neither issuer and serial nor key"):
            rs.Pkcs7.parse(named)

    def test_a_signer_info_short_of_its_signature_is_refused(self) -> None:
        seal = Der.seal
        short = Der.signer_info(
            seal(0x02, b"\x01"),
            Der.no_name(),
            seal(0x30, Der.SHA256),
            seal(0xA0, b""),
            seal(0x30, Der.RSA),
        )
        with pytest.raises(BadDer, match="missing a field"):
            rs.Signer.parse(Tlv.decode(short), cms=False)

    def test_a_field_after_the_unsigned_attributes_is_refused(self) -> None:
        seal = Der.seal
        long = Der.signer_info(
            seal(0x02, b"\x01"),
            Der.no_name(),
            seal(0x30, Der.SHA256),
            seal(0x30, Der.RSA),
            seal(0x04, b"\x01"),
            seal(0xA1, b""),
            seal(0x02, b"\x01"),
        )
        with pytest.raises(BadDer, match="fields out of place"):
            rs.Signer.parse(Tlv.decode(long), cms=False)


class TestContentChecks:
    """``verifies_content`` when a digest cannot be made: of the content, or of the signed attributes."""

    @staticmethod
    def fixture() -> tuple[rs.Pkcs7, Any, bytes]:
        data = (DIR / "cpython-wmi.pyd").read_bytes()
        at = int.from_bytes(data[0x3C:0x40], "little")
        is64 = int.from_bytes(data[at + 0x18 : at + 0x1A], "little") == 0x20B
        table = at + (16 if is64 else 0) + 0x98
        addr = int.from_bytes(data[table : table + 4], "little")
        length = int.from_bytes(data[addr : addr + 4], "little")
        _, signed = rs.Pkcs7.parse(data[addr + 8 : addr + length])
        assert signed is not None and signed.content is not None
        cert = signed.signers[0].locate(signed.certs)
        assert cert is not None
        return signed, cert, signed.content.body

    def test_the_fixture_signs_its_content(self) -> None:
        signed, cert, content = self.fixture()
        assert signed.verifies_content(signed.signers[0], cert, content)

    def test_no_digest_of_the_content_is_not_verified(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        signed, cert, content = self.fixture()
        monkeypatch.setattr(rs.Hash, "compute", staticmethod(lambda name, data: None))
        assert not signed.verifies_content(signed.signers[0], cert, content)

    def test_no_digest_of_the_signed_attributes_is_not_verified(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        signed, cert, content = self.fixture()
        real = rs.Hash.compute
        calls: list[int] = []

        def first_only(name: str, data: bytes) -> bytes | None:
            calls.append(1)
            return real(name, data) if len(calls) == 1 else None

        monkeypatch.setattr(rs.Hash, "compute", staticmethod(first_only))
        assert not signed.verifies_content(signed.signers[0], cert, content)
        assert len(calls) == 2


class TestPkcs9SignatureRecovery:
    """The PKCS #9 countersignature's own signature: the recovered block is either the bare digest of the signed
    attributes or a DigestInfo around it, and only then is the stamped digest held against the parent's."""

    @staticmethod
    def stamped(
        recovered: bytes | None, monkeypatch: pytest.MonkeyPatch, *, right: bool
    ) -> rs.Countersign:
        maker = TestPkcs9Countersignatures()
        certs, parent = maker.certificates()
        node = maker.signer(certs[0])
        if right:
            node = Tlv.decode(node.span.replace(b"\x11" * 32, hashlib.sha256(parent).digest()))
        monkeypatch.setattr(rs.PublicKey, "rsa_recover", staticmethod(lambda *a, **k: recovered))
        return rs.Countersign.from_pkcs9(node, certs, parent, 0)

    @staticmethod
    def over_attributes(*, right: bool) -> bytes:
        maker = TestPkcs9Countersignatures()
        certs, parent = maker.certificates()
        node = maker.signer(certs[0])
        if right:
            node = Tlv.decode(node.span.replace(b"\x11" * 32, hashlib.sha256(parent).digest()))
        attrs = rs.Signer.parse(node, cms=False).signed_attrs or []
        return hashlib.sha256(rs.Encode.signed_attributes(attrs)).digest()

    def test_a_bare_digest_that_matches_verifies(self, monkeypatch: pytest.MonkeyPatch) -> None:
        out = self.stamped(self.over_attributes(right=True), monkeypatch, right=True)
        assert out.verified

    def test_a_digest_info_that_matches_verifies(self, monkeypatch: pytest.MonkeyPatch) -> None:
        wrapped = Der.seal(
            0x30, Der.seal(0x30, Der.SHA256) + Der.seal(0x04, self.over_attributes(right=True))
        )
        assert self.stamped(wrapped, monkeypatch, right=True).verified

    def test_a_stamp_of_another_signature_is_not_verified(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        out = self.stamped(self.over_attributes(right=False), monkeypatch, right=False)
        assert out.digest == b"\x11" * 32 and not out.verified

    def test_a_recovered_block_that_is_neither_is_not_verified(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for block in (b"\x30\x01", b"\x00" * 32):
            out = self.stamped(block, monkeypatch, right=True)
            assert out.digest is not None and not out.verified


class TestTimestampsBuiltHere:
    """Microsoft timestamps built around a certificate of the signed fixture, each stopping at one step."""

    PARENT = b"the parent signature"

    @staticmethod
    def tst_info(*, imprint: bytes, algorithm: bytes = Der.SHA256, version: int = 1) -> bytes:
        seal = Der.seal
        return seal(
            0x30,
            seal(0x02, bytes([version]))
            + bytes.fromhex("06032a0304")
            + seal(0x30, seal(0x30, algorithm) + seal(0x04, imprint))
            + seal(0x02, b"\x07")
            + seal(0x18, b"20250101000000Z"),
        )

    def stamp(
        self,
        *,
        imprint: bytes | None = None,
        algorithm: bytes = Der.SHA256,
        as_octets: bool = True,
        signer: bytes | None = None,
        signers: bool = True,
    ) -> rs.Countersign:
        seal = Der.seal
        certs, _ = TestPkcs9Countersignatures().certificates()
        cert = next(c for c in certs if c.subject_key_id)
        if imprint is None:
            imprint = hashlib.sha256(self.PARENT).digest()
        tst = self.tst_info(imprint=imprint, algorithm=algorithm)
        wrapped = seal(0x04, tst) if as_octets else tst
        inner = seal(0x30, Der.TST_INFO + seal(0xA0, wrapped))
        who = signer if signer is not None else Der.plain_signer(Der.by_name(cert))
        value = Der.signed_data(
            inner=inner, certs=seal(0xA0, cert.raw), signers=who if signers else b""
        )
        return rs.Countersign.from_microsoft(Tlv.decode(value), self.PARENT, 0)

    def test_an_empty_imprint_stops_after_the_chain(self) -> None:
        out = self.stamp(imprint=b"")
        assert out.chain and out.digest is None and not out.verified

    def test_an_unknown_imprint_hash_stops_after_the_digest(self) -> None:
        out = self.stamp(algorithm=bytes.fromhex("06032a0304") + b"\x05\x00")
        assert out.digest is not None and not out.verified

    def test_a_timestamp_not_held_as_octets_is_empty(self) -> None:
        out = self.stamp(as_octets=False)
        assert (out.sign_time, out.chain, out.verified) == (0, None, False)

    def test_a_timestamp_with_no_signer_has_no_chain(self) -> None:
        out = self.stamp(signers=False)
        assert out.sign_time != 0 and out.chain is None and not out.verified

    def test_a_cms_signer_without_a_message_digest_is_not_verified(self) -> None:
        certs, _ = TestPkcs9Countersignatures().certificates()
        cert = next(c for c in certs if c.subject_key_id)
        other = Der.attribute(
            bytes.fromhex("06092a864886f70d010903"), Der.seal(0x06, Der.TST_INFO[2:])
        )
        signer = Der.plain_signer(Der.seal(0x80, cert.subject_key_id), signed=other)
        out = self.stamp(signer=signer)
        assert out.chain and out.digest == hashlib.sha256(self.PARENT).digest()
        assert not out.verified


class TestAuthenticodeBuiltHere:
    """``Signatures.parse`` on SpcIndirectData built here: each outcome flag where the reading stops."""

    @staticmethod
    def spc(*, signers: bytes = b"", certs: bytes = b"") -> bytes:
        seal = Der.seal
        indirect = seal(
            0x30,
            seal(0x30, Der.DATA) + seal(0x30, seal(0x30, Der.SHA256) + seal(0x04, b"\x22" * 32)),
        )
        inner = seal(0x30, Der.SPC_INDIRECT + seal(0xA0, indirect))
        return Der.signed_data(inner=inner, certs=certs, signers=signers)

    def test_no_signer_info_is_flagged_and_not_reported(self) -> None:
        (sig,) = rs.Signatures.parse(self.spc(), 0)
        assert sig.flags == rs.Signed.SIGNER_INFO_ABSENT and sig.has_signer
        assert rs.Signatures.records([sig]) == ({}, 0)

    def test_nested_signatures_and_countersignatures_are_each_read(self) -> None:
        unsigned = Der.attribute(Der.SPC_NESTED, self.spc()) + Der.attribute(
            Der.PKCS9_COUNTERSIG, Der.seal(0x02, b"\x01")
        )
        found = rs.Signatures.parse(
            self.spc(signers=Der.plain_signer(Der.no_name(), unsigned=unsigned)), 0
        )
        assert [s.flags for s in found] == [rs.Signed.SIGNER_ABSENT, rs.Signed.SIGNER_INFO_ABSENT]
        assert found[0].countersigs is not None and len(found[0].countersigs) == 1
        assert not found[0].countersigs[0].verified

    def test_a_signer_without_a_message_digest_is_flagged(self) -> None:
        certs, _ = TestPkcs9Countersignatures().certificates()
        cert = certs[0]
        other = Der.attribute(
            bytes.fromhex("06092a864886f70d010903"), Der.seal(0x06, Der.SPC_INDIRECT[2:])
        )
        signer = Der.plain_signer(Der.by_name(cert), signed=other)
        (sig,) = rs.Signatures.parse(self.spc(signers=signer, certs=Der.seal(0xA0, cert.raw)), 0)
        assert sig.flags == rs.Signed.DIGEST_ABSENT and sig.chain

    def test_bundled_timestamp_chains_draw_on_the_signatures_certificates(self) -> None:
        data = (DIR / "cpython-wmi.pyd").read_bytes()
        at = int.from_bytes(data[0x3C:0x40], "little")
        is64 = int.from_bytes(data[at + 0x18 : at + 0x1A], "little") == 0x20B
        table = at + (16 if is64 else 0) + 0x98
        addr = int.from_bytes(data[table : table + 4], "little")
        length = int.from_bytes(data[addr : addr + 4], "little")
        (sig, *_) = rs.Signatures.parse(data[addr + 8 : addr + length], 0, bundled=True)
        stamps = [c for c in sig.countersigs or [] if c.chain]
        assert stamps and all(c.verified for c in stamps)


class TestSmallReaders:
    """The program name, the file digest and the outcome bookkeeping, each read on its own."""

    def test_a_program_name_in_each_string_form(self) -> None:
        seal = Der.seal

        def program(choice: bytes) -> bytes | None:
            return rs.Signatures._opus_program(Tlv.decode(seal(0x30, seal(0xA0, choice))))

        assert program(seal(0x80, b"\x00a\x00b")) == b"ab"
        assert program(seal(0x80, b"\x00a\x00")) is None
        assert program(seal(0x81, b"tool")) == b"tool"
        assert program(seal(0x82, b"tool")) is None

    def test_a_certificate_table_before_the_headers_has_no_digest(self) -> None:
        assert rs.Signatures.authenticode_digest(b"MZ" * 200, "sha256", 0x80, False, 0x10) is None

    def test_headers_too_short_for_the_certificate_table_have_no_signatures(self) -> None:
        data = bytearray(0x60)
        data[:2] = b"MZ"
        data[0x3C:0x40] = (0x40).to_bytes(4, "little")
        assert rs.Signatures.read(bytes(data), 0) == []

    def test_a_certificate_table_shorter_than_its_header_has_no_signatures(self) -> None:
        data = bytearray(0x200)
        data[:2] = b"MZ"
        data[0x3C:0x40] = (0x40).to_bytes(4, "little")
        data[0x58:0x5A] = (0x10B).to_bytes(2, "little")
        data[0xD8:0xE0] = (0x100).to_bytes(4, "little") + (4).to_bytes(4, "little")
        assert rs.Signatures.read(bytes(data), 0) == []

    def test_digest_checks_flag_an_unknown_algorithm_and_stop_at_an_unreadable_digest(self) -> None:
        unknown = rs.Signed(digest_alg="no such hash", digest=b"\x01")
        unreadable = rs.Signed(digest_alg="sha256", digest=b"\x01" * 32)
        after = rs.Signed(digest_alg="sha256", digest=b"\x01" * 32)
        rs.Signatures.check_digests([unknown, unreadable, after], lambda name: None)
        assert (unknown.flags, unreadable.flags, after.flags) == (
            rs.Signed.ALGORITHM_UNKNOWN,
            rs.Signed.DIGEST_ERROR,
            rs.Signed.CLEAN,
        )

    def test_validity_is_answered_only_with_both_bounds(self) -> None:
        assert rs.Signatures._validity_call(None, 5)(3) is None
        assert rs.Signatures._validity_call(1, 5)(3) == 1
        assert rs.Signatures._validity_call(1, 5)(9) == 0


class TestNamesAsOpenSslReadsThem:
    """`X500`: each value type a name may hold, folded for comparison and printed one line long."""

    CN = bytes.fromhex("0603550403")  # commonName
    ORG = bytes.fromhex("060355040a")  # organizationName

    @staticmethod
    def name(*entries: tuple[bytes, int, bytes]) -> Any:
        from cordon_scanner.detect.binary.modules.der import Tlv
        from cordon_scanner.detect.binary.modules.x509 import X500

        rdns = b"".join(
            Der.seal(0x31, Der.seal(0x30, oid + Der.seal(tag, value)))
            for oid, tag, value in entries
        )
        return X500.parse(Tlv.decode(Der.seal(0x30, rdns)))

    def test_a_sequence_value_is_kept_whole_and_a_bit_string_loses_its_pad_byte(self) -> None:
        name = self.name((self.CN, 0x30, Der.seal(0x02, b"\x01")), (self.ORG, 0x03, b"\x00ab"))
        assert name.rdns[0][0][2] == Der.seal(0x30, Der.seal(0x02, b"\x01"))
        assert name.rdns[1][0][2] == b"ab"
        empty = self.name((self.ORG, 0x03, b""))
        assert empty.rdns[0][0][2] == b""

    def test_a_value_type_openssl_refuses_is_refused(self) -> None:
        from cordon_scanner.detect.binary.modules.der import BadDer

        with pytest.raises(BadDer, match="does not allow"):
            self.name((self.CN, 0x01, b"\x00"))

    @pytest.mark.parametrize(
        ("tag", "data", "folded"),
        [
            (12, b"  Acme\t\tCorp ", b"acme corp"),
            (30, "Acme".encode("utf-16-be"), b"acme"),
            (28, "Acme".encode("utf-32-be"), b"acme"),
            (19, b"ACME  Ltd", b"acme ltd"),
            (12, "Café".encode(), "café".encode()),
        ],
    )
    def test_folding_lowers_ascii_and_squeezes_blanks_in_every_encoding(
        self, tag: int, data: bytes, folded: bytes
    ) -> None:
        from cordon_scanner.detect.binary.modules.x509 import X500

        assert X500._fold(("2.5.4.3", tag, data)) == ("2.5.4.3", 12, folded)

    @pytest.mark.parametrize(
        ("tag", "data", "why"),
        [
            (30, b"\x00A\x00", "BMPString of odd length"),
            (28, b"\x00\x00\x00", "UniversalString of the wrong length"),
            (12, b"\xff\xfe", "not in its encoding"),
        ],
    )
    def test_a_value_not_in_its_encoding_is_refused(self, tag: int, data: bytes, why: str) -> None:
        from cordon_scanner.detect.binary.modules.der import BadDer
        from cordon_scanner.detect.binary.modules.x509 import X500

        with pytest.raises(BadDer, match=why):
            X500._fold(("2.5.4.3", tag, data))

    def test_a_universal_string_prints_its_low_bytes_and_a_long_line_stops_whole(self) -> None:
        from cordon_scanner.detect.binary.modules.x509 import X500

        wide = X500(b"", [[("2.5.4.3", 27, "AB".encode("utf-32-be"))]])
        assert wide.one_line() == b"/CN=AB"
        long = X500(b"", [[("2.5.4.3", 12, b"x" * 200)], [("2.5.4.10", 12, b"y" * 200)]])
        assert long.one_line() == b"/CN=" + b"x" * 200


class TestCertificatesBuiltHere:
    """`Certificate.parse` on hand-built certificates: each field out of shape is refused, and an
    extension read wrong marks the certificate broken rather than failing the file."""

    ALG = Der.seal(0x30, bytes.fromhex("06092a864886f70d01010b") + b"\x05\x00")  # sha256WithRSA
    NAME = Der.seal(
        0x30, Der.seal(0x31, Der.seal(0x30, bytes.fromhex("0603550403") + Der.seal(12, b"a")))
    )
    TIMES = Der.seal(0x30, Der.seal(23, b"240101000000Z") + Der.seal(23, b"340101000000Z"))
    KEY = Der.seal(
        0x30,
        Der.seal(0x30, bytes.fromhex("06092a864886f70d010101") + b"\x05\x00")
        + Der.seal(0x03, b"\x00\x01"),
    )

    @classmethod
    def cert(
        cls,
        *,
        times: bytes | None = None,
        key: bytes | None = None,
        tail: bytes = b"",
        fields: bytes | None = None,
    ) -> Any:
        from cordon_scanner.detect.binary.modules.der import Tlv
        from cordon_scanner.detect.binary.modules.x509 import Certificate

        seal = Der.seal
        tbs = fields if fields is not None else (
            seal(0xA0, seal(0x02, b"\x02")) + seal(0x02, b"\x05") + cls.ALG + cls.NAME
            + (times if times is not None else cls.TIMES) + cls.NAME + (key if key is not None else cls.KEY) + tail
        )  # fmt: skip
        whole = seal(0x30, seal(0x30, tbs) + cls.ALG + seal(0x03, b"\x00\x01"))
        return Certificate.parse(Tlv.decode(whole))

    @staticmethod
    def extension(oid: bytes, value: bytes, critical: bytes | None = None) -> bytes:
        return Der.seal(0x30, oid + (critical or b"") + Der.seal(0x04, value))

    @classmethod
    def with_extensions(cls, *extensions: bytes) -> Any:
        return cls.cert(tail=Der.seal(0xA3, Der.seal(0x30, b"".join(extensions))))

    SKID = bytes.fromhex("0603551d0e")
    AKID = bytes.fromhex("0603551d23")
    USAGE = bytes.fromhex("0603551d0f")
    BASIC = bytes.fromhex("0603551d13")

    def test_a_signature_that_is_not_a_bit_string_is_refused(self) -> None:
        from cordon_scanner.detect.binary.modules.der import BadDer, Tlv
        from cordon_scanner.detect.binary.modules.x509 import Certificate

        whole = Der.seal(0x30, Der.seal(0x30, b"") + self.ALG + Der.seal(0x04, b"sig"))
        with pytest.raises(BadDer, match="signature that is not a BIT STRING"):
            Certificate.parse(Tlv.decode(whole))

    def test_a_certificate_short_of_a_field_is_refused(self) -> None:
        from cordon_scanner.detect.binary.modules.der import BadDer

        with pytest.raises(BadDer, match="missing a field"):
            self.cert(fields=Der.seal(0x02, b"\x05") + self.ALG)

    def test_a_validity_that_is_not_a_time_is_refused(self) -> None:
        from cordon_scanner.detect.binary.modules.der import BadDer

        with pytest.raises(BadDer, match="validity that is not a time"):
            self.cert(
                times=Der.seal(0x30, Der.seal(0x02, b"\x01") + Der.seal(23, b"340101000000Z"))
            )

    def test_a_public_key_that_is_not_a_bit_string_is_refused(self) -> None:
        from cordon_scanner.detect.binary.modules.der import BadDer

        key = Der.seal(
            0x30, Der.seal(0x30, bytes.fromhex("06092a864886f70d010101")) + Der.seal(0x04, b"k")
        )
        with pytest.raises(BadDer, match="not a BIT STRING"):
            self.cert(key=key)

    def test_unique_ids_are_passed_over_and_a_field_after_the_extensions_is_refused(self) -> None:
        from cordon_scanner.detect.binary.modules.der import BadDer

        assert self.cert(tail=Der.seal(0x81, b"\x00\x01") + Der.seal(0x82, b"\x00\x02")).serial == 5
        with pytest.raises(BadDer, match="out of place"):
            self.cert(tail=Der.seal(0x02, b"\x01"))

    def test_a_critical_flag_that_is_not_a_boolean_is_refused(self) -> None:
        from cordon_scanner.detect.binary.modules.der import BadDer

        with pytest.raises(BadDer, match="critical flag"):
            self.with_extensions(
                self.extension(self.SKID, Der.seal(0x04, b"id"), Der.seal(0x02, b"\x01"))
            )

    def test_an_extension_given_twice_marks_the_certificate_broken(self) -> None:
        skid = self.extension(self.SKID, Der.seal(0x04, b"id"))
        assert self.with_extensions(skid, skid).broken
        basic = self.extension(self.BASIC, Der.seal(0x30, b""))
        assert self.with_extensions(basic, basic).broken
        assert not self.with_extensions(basic).broken
        assert self.with_extensions(self.extension(self.BASIC, b"\x30")).broken

    def test_an_authority_key_id_names_its_issuer_and_serial(self) -> None:
        general = Der.seal(0xA1, Der.seal(0xA4, self.NAME))
        akid = Der.seal(0x30, Der.seal(0x80, b"kid") + general + Der.seal(0x82, b"\x07"))
        cert = self.with_extensions(self.extension(self.AKID, akid))
        keyid, issuer, serial = cert.authority_key_id
        assert keyid == b"kid" and serial == 7 and issuer is not None

    def test_a_key_usage_that_is_not_a_bit_string_marks_it_broken(self) -> None:
        assert self.with_extensions(self.extension(self.USAGE, Der.seal(0x04, b"\x05"))).broken
        assert not self.with_extensions(
            self.extension(self.USAGE, Der.seal(0x03, b"\x07\x80"))
        ).broken


class TestDerEdges:
    """Times that are not times or run out mid-field, and a digest with no DigestInfo identifier."""

    def test_a_time_node_of_another_kind_or_cut_mid_field_reads_as_none(self) -> None:
        from cordon_scanner.detect.binary.modules.der import Clock, Tlv

        assert Clock.seconds(None) is None
        assert Clock.seconds(Tlv.decode(Der.seal(0x02, b"\x01"))) is None
        assert Clock.seconds(Tlv.decode(Der.seal(23, b"240101000000"))) is None

    def test_a_digest_with_no_identifier_has_no_wrapping(self) -> None:
        from cordon_scanner.detect.binary.modules.der import Encode

        assert Encode.pkcs1_wrap("no-such-digest", b"\x00" * 32) is None


class KeyDer:
    """Public keys and signatures built by hand from DER, for the paths a real certificate rarely takes."""

    RSA_OID = bytes.fromhex("06092a864886f70d010101")
    EC_OID = bytes.fromhex("06072a8648ce3d0201")
    P256_OID = bytes.fromhex("06082a8648ce3d030107")
    DSA_OID = bytes.fromhex("06072a8648ce380401")
    ED25519_OID = bytes.fromhex("06032b6570")
    # The two Mersenne primes 2^89 - 1 and 2^107 - 1: a 196-bit modulus, wide enough for PKCS #1 type-1 padding.
    P, Q, E = (1 << 89) - 1, (1 << 107) - 1, 65537
    N = P * Q
    WIDTH = (N.bit_length() + 7) // 8
    # The P-256 generator, a point on the curve.
    GX = int("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16)
    GY = int("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16)

    @staticmethod
    def integer(value: int) -> bytes:
        from cordon_scanner.detect.binary.modules.der import Encode

        body = value.to_bytes((value.bit_length() + 8) // 8 or 1, "big")
        return Encode.wrap(0x02, body)

    @staticmethod
    def spki(algorithm: bytes, key: bytes) -> Tlv:
        from cordon_scanner.detect.binary.modules.der import Encode

        return Tlv.decode(
            Encode.wrap(0x30, Encode.wrap(0x30, algorithm) + Encode.wrap(0x03, b"\x00" + key))
        )

    @classmethod
    def rsa(cls, n: int | None = None, e: int | None = None) -> Tlv:
        from cordon_scanner.detect.binary.modules.der import Encode

        key = Encode.wrap(
            0x30, cls.integer(cls.N if n is None else n) + cls.integer(cls.E if e is None else e)
        )
        return cls.spki(cls.RSA_OID + b"\x05\x00", key)

    @classmethod
    def signed(cls, block: bytes) -> bytes:
        """`block` raised to the private exponent: what a signer with this key would send."""
        d = pow(cls.E, -1, (cls.P - 1) * (cls.Q - 1))
        return pow(int.from_bytes(block, "big"), d, cls.N).to_bytes(cls.WIDTH, "big")


class TestPublicKeysAtTheirEdges:
    def test_a_key_that_is_not_rsa_has_no_rsa_numbers(self) -> None:
        from cordon_scanner.detect.binary.modules.x509 import PublicKey

        other = KeyDer.spki(KeyDer.ED25519_OID, b"\x01" * 32)
        assert PublicKey._rsa_params(other) is None
        assert PublicKey.rsa_recover(other, b"\x01", exact=False) is None

    def test_rsa_numbers_that_openssl_refuses_are_refused(self) -> None:
        from cordon_scanner.detect.binary.modules.der import Encode
        from cordon_scanner.detect.binary.modules.x509 import PublicKey

        unused_bits = Tlv.decode(
            Encode.wrap(
                0x30,
                Encode.wrap(0x30, KeyDer.RSA_OID + b"\x05\x00")
                + Encode.wrap(0x03, b"\x01\x30\x00"),
            )
        )
        assert PublicKey._rsa_params(unused_bits) is None
        assert (
            PublicKey._rsa_params(KeyDer.rsa(n=3, e=5)) is None
        )  # the modulus no larger than the exponent
        assert PublicKey._rsa_params(KeyDer.rsa(n=(1 << 3100) + 1, e=(1 << 70) + 1)) is None
        assert PublicKey._rsa_params(KeyDer.rsa()) == (KeyDer.N, KeyDer.E)

    def test_a_malformed_rsa_key_recovers_nothing(self) -> None:
        from cordon_scanner.detect.binary.modules.der import Encode
        from cordon_scanner.detect.binary.modules.x509 import PublicKey

        truncated = Tlv.decode(
            Encode.wrap(
                0x30,
                Encode.wrap(0x30, KeyDer.RSA_OID + b"\x05\x00")
                + Encode.wrap(0x03, b"\x00\x30\x05\x02"),
            )
        )
        assert PublicKey.rsa_recover(truncated, b"\x01", exact=False) is None

    def test_rsa_recovery_refuses_what_openssl_refuses(self) -> None:
        from cordon_scanner.detect.binary.modules.x509 import PublicKey

        key, width = KeyDer.rsa(), KeyDer.WIDTH
        payload = b"\xab" * 4
        good = b"\x00\x01" + b"\xff" * (width - 3 - len(payload)) + b"\x00" + payload
        assert PublicKey.rsa_recover(key, KeyDer.signed(good), exact=True) == payload
        assert (
            PublicKey.rsa_recover(key, b"\x01" * (width + 1), exact=False) is None
        )  # longer than the modulus
        assert (
            PublicKey.rsa_recover(key, b"\x01" * (width - 1), exact=True) is None
        )  # not as long as it
        assert (
            PublicKey.rsa_recover(key, KeyDer.N.to_bytes(width, "big"), exact=True) is None
        )  # not below it
        wrong_type = b"\x00\x02" + good[2:]
        assert PublicKey.rsa_recover(key, KeyDer.signed(wrong_type), exact=True) is None
        all_padding = b"\x00\x01" + b"\xff" * (width - 2)
        assert PublicKey.rsa_recover(key, KeyDer.signed(all_padding), exact=True) is None
        short_padding = b"\x00\x01" + b"\xff" * 7 + b"\x00" + b"\xab" * (width - 10)
        assert PublicKey.rsa_recover(key, KeyDer.signed(short_padding), exact=True) is None

    def test_a_digest_rsa_cannot_sign_with_is_refused(self) -> None:
        from cordon_scanner.detect.binary.modules.x509 import PublicKey

        assert not PublicKey.verifies(KeyDer.rsa(), "no-such-digest", b"\x00" * 32, b"\x01")

    def test_an_ecdsa_signature_not_in_its_one_encoding_is_refused(self) -> None:
        from cordon_scanner.detect.binary.modules.der import Encode
        from cordon_scanner.detect.binary.modules.x509 import PublicKey

        point = b"\x04" + KeyDer.GX.to_bytes(32, "big") + KeyDer.GY.to_bytes(32, "big")
        key = KeyDer.spki(KeyDer.EC_OID + KeyDer.P256_OID, point)
        minimal = Encode.wrap(0x30, KeyDer.integer(5) + KeyDer.integer(7))
        assert not PublicKey.verifies(
            key, "sha256", b"\x00" * 32, minimal + b"\x00"
        )  # bytes after it
        body = KeyDer.integer(5) + KeyDer.integer(7)
        long_form = b"\x30\x81" + bytes([len(body)]) + body
        assert not PublicKey.verifies(
            key, "sha256", b"\x00" * 32, long_form
        )  # a length not in its shortest form

    def test_a_dsa_key_that_does_not_check_is_refused(self) -> None:
        from cordon_scanner.detect.binary.modules.der import Encode
        from cordon_scanner.detect.binary.modules.x509 import PublicKey

        params = Encode.wrap(0x30, KeyDer.integer(23) + KeyDer.integer(11) + KeyDer.integer(4))
        key = KeyDer.spki(KeyDer.DSA_OID + params, KeyDer.integer(8))
        signature = Encode.wrap(0x30, KeyDer.integer(3) + KeyDer.integer(5))
        assert not PublicKey.verifies(key, "sha256", b"\x00" * 32, signature)

    def test_a_key_of_an_unknown_algorithm_verifies_nothing(self) -> None:
        from cordon_scanner.detect.binary.modules.x509 import PublicKey

        other = KeyDer.spki(KeyDer.ED25519_OID, b"\x01" * 32)
        assert not PublicKey.verifies(other, "sha256", b"\x00" * 32, b"\x01")


class TestIssuerEdges:
    def test_an_issuer_whose_key_cannot_be_read_ends_the_chain(self) -> None:
        from cordon_scanner.detect.binary.modules.x509 import Certificate

        broken = object.__new__(Certificate)
        broken.spki = Tlv.decode(b"\x30\x00")
        assert not broken._key_loadable()
        unknown = object.__new__(Certificate)
        unknown.spki = KeyDer.spki(KeyDer.ED25519_OID, b"\x01" * 32)
        assert not unknown._key_loadable()

    def test_an_authority_serial_that_is_not_the_issuers_is_no_match(self) -> None:
        from cordon_scanner.detect.binary.modules.x509 import Certificate

        subject, issuer = object.__new__(Certificate), object.__new__(Certificate)
        subject.authority_key_id = (None, None, 5)
        issuer.subject_key_id, issuer.serial = None, 6
        assert not subject.authority_matches_of(issuer)
        issuer.serial = 5
        assert subject.authority_matches_of(issuer)
