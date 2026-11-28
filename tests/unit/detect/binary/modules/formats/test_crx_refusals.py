"""What the CRX reader refuses, piece by piece: a CRX3 header's protobuf truncated or impossible at each wire
type and in a group, a bytes field of the wrong wire type, manifest and locale JSON a typed reader would not
read (a byte-order mark, NaN, a duplicated field, a wrong type), a zip member the reader cannot trust, and a
CRX whose header claims more than the file holds. Each is no value, never a guess."""

from __future__ import annotations

import io
import zipfile

import pytest

from cordon_scanner.detect.binary.modules.formats.crx import (
    Crx,
    Members,
    NotCrx,
    Protobuf,
    StrictJson,
)
from cordon_scanner.detect.binary.modules.layout import Cursor


class Pieces:
    """Helpers for test_crx_refusals.py: protobuf keys and zips built in memory."""

    @staticmethod
    def key(number: int, wire: int) -> bytes:
        return bytes([number << 3 | wire])

    @staticmethod
    def zip(members: dict[str, bytes], method: int = zipfile.ZIP_STORED) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", method) as archive:
            for name, body in members.items():
                archive.writestr(name, body)
        return buffer.getvalue()


class TestTheHeadersProtobuf:
    @pytest.mark.parametrize(
        "data",
        [
            Pieces.key(0, 0) + b"\x00",  # field number zero
            Pieces.key(1, 1) + b"\x00" * 7,  # a fixed64 cut short
            Pieces.key(1, 2) + b"\x05ab",  # a length past the end
            Pieces.key(1, 5) + b"\x00" * 3,  # a fixed32 cut short
            Pieces.key(1, 6),  # no such wire type
            b"\x80",  # a varint cut short
            b"\xff" * 11,  # a varint over ten bytes
            Pieces.key(1, 3) + Pieces.key(2, 4),  # a group closed by another field's end
            Pieces.key(1, 3) + Pieces.key(2, 6),  # a group holding an impossible wire type
            Pieces.key(1, 3) + Pieces.key(2, 2) + b"\x09",  # a group member past the end
        ],
    )
    def test_a_truncated_or_impossible_record_is_refused(self, data: bytes) -> None:
        with pytest.raises(NotCrx):
            Protobuf.fields(data)

    def test_a_group_of_every_wire_type_is_skipped(self) -> None:
        group = (
            Pieces.key(1, 3)
            + Pieces.key(2, 3) + Pieces.key(2, 4)
            + Pieces.key(3, 0) + b"\x01"
            + Pieces.key(4, 1) + b"\x00" * 8
            + Pieces.key(5, 2) + b"\x01x"
            + Pieces.key(6, 5) + b"\x00" * 4
            + Pieces.key(1, 4)
        )  # fmt: skip
        assert Protobuf.fields(group + Pieces.key(7, 0) + b"\x02") == [(7, 0, 2)]

    def test_a_bytes_field_of_another_wire_type_is_refused(self) -> None:
        with pytest.raises(NotCrx):
            Protobuf.bytes_field([(1, 0, 5)], 1)


class TestTheManifestJson:
    @pytest.mark.parametrize(
        "raw",
        [
            b"\xef\xbb\xbf{}",
            b'{"version": NaN}',
            b"[1]",
            b'{"name": "a", "name": "b"}',
            b'{"name": 1}',
            b'{"permissions": "tabs"}',
            b'{"permissions": [1]}',
        ],
    )
    def test_a_manifest_a_typed_reader_refuses_is_none(self, raw: bytes) -> None:
        assert StrictJson.manifest(raw) is None

    @pytest.mark.parametrize(
        "raw",
        [
            b"\xff",
            b"[1]",
            b'{"a": 1}',
            b'{"a": {"message": 1}}',
            b'{"a": {"message": "x", "message": "y"}}',
        ],
    )
    def test_a_locale_a_typed_reader_refuses_is_none(self, raw: bytes) -> None:
        assert StrictJson.locale(raw) is None


class TestAZipMember:
    def test_a_member_that_is_not_there_or_not_read_is_none(self) -> None:
        members = Members(Pieces.zip({"a.txt": b"hello"}))
        assert members.read("missing.json") is None
        assert members.read("a.txt") == b"hello"

    def test_a_deflated_member_is_inflated_and_a_damaged_one_refused(self) -> None:
        data = bytearray(Pieces.zip({"a.txt": b"hello" * 20}, zipfile.ZIP_DEFLATED))
        assert Members(bytes(data)).read("a.txt") == b"hello" * 20
        body_at = data.find(b"a.txt") + 5
        data[body_at : body_at + 4] = b"\xff\xff\xff\xff"
        assert Members(bytes(data)).read("a.txt") is None

    def test_a_member_in_an_unknown_method_is_none(self) -> None:
        data = bytearray(Pieces.zip({"a.txt": b"hello"}))
        central = data.find(b"PK\x01\x02")
        data[central + 10 : central + 12] = (99).to_bytes(2, "little")
        assert Members(bytes(data)).read("a.txt") is None

    def test_a_member_whose_local_header_is_gone_is_none(self) -> None:
        data = bytearray(Pieces.zip({"a.txt": b"hello"}))
        data[0:4] = b"XXXX"
        assert Members(bytes(data)).read("a.txt") is None

    def test_data_that_is_not_a_zip_is_not_a_crx(self) -> None:
        with pytest.raises(NotCrx):
            Members(b"not a zip")


class TestACrxHeader:
    def test_a_crx2_claiming_more_than_the_file_is_refused(self) -> None:
        file = (
            b"Cr24"
            + (2).to_bytes(4, "little")
            + (99).to_bytes(4, "little")
            + (1).to_bytes(4, "little")
        )
        with pytest.raises(NotCrx):
            Crx._v2(Cursor(file), file)

    def test_a_crx3_without_its_signed_data_is_refused(self) -> None:
        header = Pieces.key(1, 0) + b"\x01"
        file = b"Cr24" + (3).to_bytes(4, "little") + len(header).to_bytes(4, "little") + header
        with pytest.raises(NotCrx):
            Crx._v3(Cursor(file), file)
        long = b"Cr24" + (3).to_bytes(4, "little") + (999).to_bytes(4, "little")
        with pytest.raises(NotCrx):
            Crx._v3(Cursor(long), long)

    def test_keys_that_are_not_rsa_or_p256_do_not_verify(self) -> None:
        assert not Crx._rsa(b"not der", b"d", Crx.SHA256_RSA, b"s")
        assert not Crx._ecdsa(b"not der", b"d", b"s")
