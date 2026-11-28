"""What the strict DER reader and the ECDSA and DSA verifiers refuse, and how they hold their caches."""

from __future__ import annotations

import hashlib

import pytest

from cordon_scanner.cloud._p256 import P256Signer
from cordon_scanner.foundation.signatures.der import Der, DerError
from cordon_scanner.foundation.signatures.dsa import Dsa
from cordon_scanner.foundation.signatures.ecdsa import Ecdsa


class Build:
    @staticmethod
    def tlv(tag: int, body: bytes) -> bytes:
        assert len(body) < 0x80
        return bytes([tag, len(body)]) + body

    @staticmethod
    def oid(body_hex: str) -> bytes:
        return Build.tlv(Der.OID, bytes.fromhex(body_hex))

    @staticmethod
    def spki(algorithm: bytes, point: bytes) -> bytes:
        bits = Build.tlv(Der.BIT_STRING, b"\x00" + point)
        body = algorithm + bits
        return Build.tlv(0x30, body)

    P256_OID = "2a8648ce3d030107"
    EC_OID = "2a8648ce3d0201"

    @staticmethod
    def p256_algorithm() -> bytes:
        return Build.tlv(0x30, Build.oid(Build.EC_OID) + Build.oid(Build.P256_OID))


class TestDerValues:
    def test_a_primitive_value_has_no_children(self) -> None:
        with pytest.raises(DerError, match="not a constructed value"):
            value = Der.parse(b"\x02\x01\x05")
            value.children()

    def test_a_bit_string_with_unused_bits_is_refused(self) -> None:
        with pytest.raises(DerError, match="unused bits"):
            Der.parse(b"\x03\x02\x01\xff").bit_string()

    def test_an_empty_bit_string_is_refused(self) -> None:
        with pytest.raises(DerError, match="unused bits"):
            Der.parse(b"\x03\x00").bit_string()

    def test_a_whole_byte_bit_string_gives_its_bytes(self) -> None:
        assert Der.parse(b"\x03\x03\x00\xab\xcd").bit_string() == b"\xab\xcd"

    @pytest.mark.parametrize("body", ["", "2a86", "2a8648ce3d0201ff80"])
    def test_a_malformed_object_identifier_is_refused(self, body: str) -> None:
        with pytest.raises(DerError, match="malformed object identifier"):
            Der.parse(Build.oid(body)).oid()

    def test_an_arc_with_a_leading_zero_is_refused(self) -> None:
        with pytest.raises(DerError, match="leading zero"):
            Der.parse(Build.oid("2a80 01".replace(" ", ""))).oid()

    def test_an_identifier_reads_as_dotted_arcs(self) -> None:
        assert Der.parse(Build.oid(Build.EC_OID)).oid() == "1.2.840.10045.2.1"

    def test_a_boolean_is_only_00_or_ff(self) -> None:
        assert Der.parse(b"\x01\x01\xff").boolean() is True
        assert Der.parse(b"\x01\x01\x00").boolean() is False
        with pytest.raises(DerError, match="not 00 or FF"):
            Der.parse(b"\x01\x01\x01").boolean()

    def test_text_reads_in_the_encoding_its_tag_names(self) -> None:
        assert Der.parse(Build.tlv(Der.UTF8_STRING, "é".encode())).text() == "é"
        assert Der.parse(Build.tlv(Der.PRINTABLE_STRING, b"abc")).text() == "abc"

    def test_a_number_is_not_text(self) -> None:
        with pytest.raises(DerError, match="not a string"):
            Der.parse(b"\x02\x01\x05").text()

    def test_ascii_text_with_a_high_byte_is_refused(self) -> None:
        with pytest.raises(DerError, match="not in its encoding"):
            Der.parse(Build.tlv(Der.IA5_STRING, b"\xc3\xa9")).text()


class TestEcdsaKeys:
    def test_a_key_info_of_one_part_is_refused(self) -> None:
        with pytest.raises(DerError, match="wrong shape"):
            Ecdsa.public_key(Build.tlv(0x30, Build.p256_algorithm()))

    def test_a_key_that_is_not_elliptic_curve_is_refused(self) -> None:
        rsa = Build.tlv(0x30, Build.oid("2a864886f70d010101") + Build.oid(Build.P256_OID))
        with pytest.raises(DerError, match="not an elliptic-curve key"):
            Ecdsa.public_key(Build.spki(rsa, b"\x04" + bytes(64)))

    def test_a_curve_that_is_not_supported_is_refused(self) -> None:
        other = Build.tlv(0x30, Build.oid(Build.EC_OID) + Build.oid("2b8104000a"))
        with pytest.raises(DerError, match="curve not supported"):
            Ecdsa.public_key(Build.spki(other, b"\x04" + bytes(64)))

    def test_an_uncompressed_generator_reads_as_itself(self) -> None:
        c = Ecdsa.P256
        point = b"\x04" + c.gx.to_bytes(32, "big") + c.gy.to_bytes(32, "big")
        curve, xy = Ecdsa.public_key(Build.spki(Build.p256_algorithm(), point))
        assert curve is c
        assert xy == (c.gx, c.gy)

    @pytest.mark.parametrize("curve_name", ["P256", "P384", "P521"])
    def test_a_compressed_point_gives_the_generator_whichever_parity(self, curve_name: str) -> None:
        c = getattr(Ecdsa, curve_name)
        parity = 2 + (c.gy & 1)
        assert Ecdsa.point(c, bytes([parity]) + c.gx.to_bytes(c.size, "big")) == (c.gx, c.gy)
        flipped = 2 + (1 - (c.gy & 1))
        assert Ecdsa.point(c, bytes([flipped]) + c.gx.to_bytes(c.size, "big")) == (
            c.gx,
            c.p - c.gy,
        )

    def test_a_compressed_coordinate_at_or_above_the_prime_is_refused(self) -> None:
        c = Ecdsa.P256
        with pytest.raises(DerError, match="coordinate out of range"):
            Ecdsa.point(c, b"\x02" + c.p.to_bytes(32, "big"))

    def test_a_compressed_x_with_no_point_above_it_is_refused(self) -> None:
        c = Ecdsa.P256
        x = 1
        while pow((x**3 + c.a * x + c.b) % c.p, (c.p - 1) // 2, c.p) == 1:
            x += 1
        with pytest.raises(DerError, match="not a point on the curve"):
            Ecdsa.point(c, b"\x02" + x.to_bytes(32, "big"))

    def test_an_uncompressed_point_off_the_curve_is_refused(self) -> None:
        c = Ecdsa.P256
        off = b"\x04" + c.gx.to_bytes(32, "big") + (c.gy + 1).to_bytes(32, "big")
        with pytest.raises(DerError, match="not a point on the curve"):
            Ecdsa.point(c, off)

    def test_an_unknown_point_encoding_is_refused(self) -> None:
        with pytest.raises(DerError, match="unknown encoding"):
            Ecdsa.point(Ecdsa.P256, b"\x05" + bytes(32))

    def test_a_coordinate_beyond_the_prime_is_not_on_the_curve(self) -> None:
        c = Ecdsa.P256
        assert Ecdsa.on_curve(c, c.gx, c.gy)
        assert not Ecdsa.on_curve(c, c.gx + c.p, c.gy)
        assert not Ecdsa.on_curve(c, c.gx, c.p + c.gy)
        assert not Ecdsa.on_curve(c, -1, c.gy)


class TestEcdsaVerify:
    @staticmethod
    def sign(curve, d: int, digest: bytes, k: int) -> tuple[int, int]:  # type: ignore[no-untyped-def]
        n = curve.n
        point = Ecdsa._affine(
            curve, Ecdsa._fixed(curve, k, Ecdsa._base_table(curve))  # type: ignore[arg-type]
        )
        r = point[0] % n
        e = int.from_bytes(digest, "big")
        excess = len(digest) * 8 - n.bit_length()
        if excess > 0:
            e >>= excess
        return r, pow(k, -1, n) * (e + r * d) % n

    def test_a_digest_longer_than_the_order_is_cut_to_its_leftmost_bits(self) -> None:
        c = Ecdsa.P256
        d, k = 0x1234567890ABCDEF, 0xFEDCBA987654321
        q = Ecdsa._affine(c, Ecdsa._fixed(c, d, Ecdsa._base_table(c)))  # type: ignore[arg-type]
        digest = hashlib.sha384(b"cut to the order").digest()
        r, s = self.sign(c, d, digest, k)
        assert Ecdsa.verify_digest((c, (q[0], q[1])), digest, r, s)
        assert not Ecdsa.verify_digest((c, (q[0], q[1])), hashlib.sha384(b"other").digest(), r, s)

    def test_a_key_off_the_curve_verifies_nothing(self) -> None:
        c = Ecdsa.P256
        assert not Ecdsa.verify_digest((c, (c.gx, c.gy + 1)), bytes(32), 1, 1)

    def test_the_sum_of_a_point_and_infinity_is_the_point(self) -> None:
        c = Ecdsa.P256
        g = (c.gx, c.gy, 1)
        assert Ecdsa._add(c, g, (0, 1, 0)) == g
        assert Ecdsa._add(c, (0, 1, 0), g) == g

    def test_infinity_has_no_affine_form_to_change(self) -> None:
        assert Ecdsa._affine(Ecdsa.P256, (0, 1, 0)) == (0, 1, 0)


class TestEcdsaTables:
    @pytest.fixture(autouse=True)
    def own_caches(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(Ecdsa, "BASE_TABLES", {})
        monkeypatch.setattr(Ecdsa, "SEEN", {})

    def test_a_key_seen_once_gets_no_table_and_twice_gets_one(self) -> None:
        c = Ecdsa.P256
        point = (c.gx, c.gy)
        assert Ecdsa._base_table(c, point) is None
        assert Ecdsa._base_table(c, point) is not None
        assert (c.oid, c.gx, c.gy) in Ecdsa.BASE_TABLES

    def test_the_record_of_keys_seen_is_emptied_when_it_outgrows_its_bound(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        c = Ecdsa.P256
        monkeypatch.setattr(Ecdsa, "KEY_TABLES", 1)
        for i in range(5):
            Ecdsa.SEEN[("x", i, i)] = 1
        assert Ecdsa._base_table(c, (c.gx, c.gy)) is None
        assert Ecdsa.SEEN == {}

    def test_the_kept_tables_are_dropped_when_they_outgrow_their_bound(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        c = Ecdsa.P256
        monkeypatch.setattr(Ecdsa, "KEY_TABLES", 1)
        Ecdsa.BASE_TABLES[("a", 1, 1)] = []
        Ecdsa.BASE_TABLES[("b", 2, 2)] = []
        Ecdsa.SEEN[(c.oid, c.gx, c.gy)] = 1
        assert Ecdsa._base_table(c, (c.gx, c.gy)) is not None
        assert list(Ecdsa.BASE_TABLES) == [(c.oid, c.gx, c.gy)]


class TestDsaGroup:
    @staticmethod
    def group() -> tuple[int, int, int, int]:
        import json

        from support import ROOT

        path = ROOT / "tests" / "unit" / "data" / "wycheproof" / "dsa_2048_224_sha256_test.json"
        k = json.loads(path.read_text(encoding="utf-8"))["testGroups"][0]["publicKey"]
        return tuple(int(k[part], 16) for part in ("p", "q", "g", "y"))  # type: ignore[return-value]

    def test_a_prime_or_order_of_the_wrong_size_is_refused(self) -> None:
        p, q, g, y = self.group()
        with pytest.raises(ValueError, match="parameters out of range"):
            Dsa.checked(p >> 1025, q, g, y)
        with pytest.raises(ValueError, match="parameters out of range"):
            Dsa.checked(p, q >> 1, g, y)

    def test_a_generator_outside_the_subgroup_is_refused(self) -> None:
        p, q, g, y = self.group()
        with pytest.raises(ValueError, match="outside the subgroup"):
            Dsa.checked(p, q, p - 1, y)
        with pytest.raises(ValueError, match="outside the subgroup"):
            Dsa.checked(p, q, g, p - 1)

    def test_a_trivial_generator_is_refused(self) -> None:
        p, q, g, y = self.group()
        with pytest.raises(ValueError, match="not a DSA group"):
            Dsa.checked(p, q, 1, y)
