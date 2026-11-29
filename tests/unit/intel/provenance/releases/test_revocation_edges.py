"""Revocation lists the reader refuses, and the reads around them (`intel/provenance/releases/revocation`).

Each list is hand-built DER: only the shape each refusal reads is spelled out."""

from __future__ import annotations

import io
import urllib.request
from types import SimpleNamespace
from typing import Any

import pytest

from cordon_scanner.intel.provenance.releases.revocation import Crl, Revocation, RevocationError


class Built:
    @staticmethod
    def tlv(tag: int, body: bytes) -> bytes:
        n = len(body)
        size = (
            bytes([n])
            if n < 0x80
            else bytes([0x81, n])
            if n < 0x100
            else bytes([0x82]) + n.to_bytes(2, "big")
        )
        return bytes([tag]) + size + body

    @classmethod
    def seq(cls, *parts: bytes) -> bytes:
        return cls.tlv(0x30, b"".join(parts))

    @classmethod
    def oid(cls, *last: int) -> bytes:
        return cls.tlv(0x06, bytes([0x55, 0x1D, *last]))

    @classmethod
    def crl(cls, *rest: bytes) -> bytes:
        algorithm = cls.seq(cls.tlv(0x06, bytes.fromhex("2a864886f70d01010b")))
        tbs = cls.seq(algorithm, cls.seq(), cls.tlv(0x17, b"260101000000Z"), *rest)
        return cls.seq(tbs, algorithm, cls.tlv(0x03, b"\x00sig"))

    @classmethod
    def extensions(cls, *extensions: bytes) -> bytes:
        return cls.tlv(0xA0, cls.seq(*extensions))


class TestListsThatAreRefused:
    def test_a_list_past_any_real_size(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(Crl, "MAX_ENTRIES", 0)
        entry = Built.seq(Built.tlv(0x02, b"\x01"), Built.tlv(0x17, b"260101000000Z"))
        with pytest.raises(RevocationError, match="past any real size"):
            Crl.parse(Built.crl(Built.seq(entry)))

    def test_a_delta_list(self) -> None:
        delta = Built.seq(Built.oid(0x1B), Built.tlv(0x04, Built.tlv(0x02, b"\x01")))
        with pytest.raises(RevocationError, match="delta"):
            Crl.parse(Built.crl(Built.extensions(delta)))

    def test_a_list_limited_to_some_certificates(self) -> None:
        scope = Built.seq(Built.tlv(0x81, b"\xff"))  # onlyContainsUserCerts
        point = Built.seq(Built.oid(0x1C), Built.tlv(0x01, b"\xff"), Built.tlv(0x04, scope))
        with pytest.raises(RevocationError, match="partial list"):
            Crl.parse(Built.crl(Built.extensions(point)))

    def test_a_critical_extension_not_understood(self) -> None:
        unknown = Built.seq(Built.oid(0x63), Built.tlv(0x01, b"\xff"), Built.tlv(0x04, b""))
        with pytest.raises(RevocationError, match="critical extension"):
            Crl.parse(Built.crl(Built.extensions(unknown)))


class TestDistributionPoints:
    @staticmethod
    def certificate(value: bytes | None) -> Any:
        held = (
            {}
            if value is None
            else {Revocation.CRL_DISTRIBUTION_POINTS: SimpleNamespace(value=value)}
        )
        return SimpleNamespace(extensions=held, serial=1)

    def test_a_certificate_without_them_names_none(self) -> None:
        assert Revocation.urls(self.certificate(None)) == []

    def test_a_point_named_only_by_its_issuer_is_passed_over(self) -> None:
        url = Built.tlv(0x86, b"http://crl.test/a.crl")
        named = Built.seq(Built.tlv(0xA0, Built.tlv(0xA0, url)))
        by_issuer = Built.seq(Built.tlv(0xA2, b""))
        assert Revocation.urls(self.certificate(Built.seq(by_issuer, named))) == [
            "http://crl.test/a.crl"
        ]

    def test_unreadable_points_make_the_status_unavailable(self) -> None:
        status = Revocation.status(self.certificate(b"\x01"), Any, lambda url: b"", None)  # type: ignore[arg-type]
        assert status == "unavailable: the certificate's distribution points are unreadable"


class TestTheFetch:
    def test_a_list_past_the_size_cap_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        class Opener:
            def __init__(self, *handlers: Any) -> None:
                pass

            def open(self, request: Any, timeout: float) -> Any:
                return io.BytesIO(b"abcd")

        monkeypatch.setattr(urllib.request, "build_opener", Opener)
        monkeypatch.setattr(Revocation, "MAX_BYTES", 4)
        assert Revocation.fetch("http://crl.test/a.crl") == b"abcd"
        monkeypatch.setattr(Revocation, "MAX_BYTES", 3)
        with pytest.raises(RevocationError, match="size cap"):
            Revocation.fetch("http://crl.test/a.crl")

    def test_a_certificate_naming_no_list_is_unavailable(self) -> None:
        status = Revocation.status(
            TestDistributionPoints.certificate(None), Any, lambda url: b"", None
        )  # type: ignore[arg-type]
        assert status == "unavailable: the certificate names no revocation list"
