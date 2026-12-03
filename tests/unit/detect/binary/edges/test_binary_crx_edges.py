"""Chrome extension archives built by hand: a zip whose directory points at a header that is not whole, a body shorter than its entry says,
and a signed header whose proofs are malformed."""

from __future__ import annotations

import io
import struct
import zipfile

import pytest

from cordon_scanner.detect.binary.modules.formats.crx import Crx, Members, NotCrx
from cordon_scanner.detect.binary.modules.layout import Cursor


class Built:
    @staticmethod
    def zipped(comment: bytes = b"") -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
            archive.writestr("a.txt", b"hello")
            archive.comment = comment
        return buffer.getvalue()

    @staticmethod
    def patched(data: bytes, offset_in_directory: int, value: int) -> bytes:
        directory = data.rfind(b"PK\x01\x02")
        out = bytearray(data)
        out[directory + offset_in_directory : directory + offset_in_directory + 4] = struct.pack(
            "<I", value
        )
        return bytes(out)

    @staticmethod
    def varint(number: int) -> bytes:
        out = bytearray()
        while True:
            low = number & 0x7F
            number >>= 7
            out.append(low | (0x80 if number else 0))
            if not number:
                return bytes(out)

    @staticmethod
    def field(number: int, wire: int, body: bytes | int) -> bytes:
        tag = Built.varint((number << 3) | wire)
        if wire == 0:
            return tag + Built.varint(int(body))
        assert isinstance(body, bytes)
        return tag + Built.varint(len(body)) + body

    @staticmethod
    def crx3(header: bytes, zip_data: bytes) -> bytes:
        return b"Cr24" + struct.pack("<II", 3, len(header)) + header + zip_data


class TestMembers:
    def test_a_directory_pointing_at_a_header_cut_short_has_no_member(self) -> None:
        data = Built.zipped(comment=b"\x00" * 10 + b"PK\x03\x04")
        pointing = Built.patched(data, 42, len(data) - 4)
        assert Members(pointing).read("a.txt") is None

    def test_a_body_shorter_than_the_entry_says_is_no_member(self) -> None:
        data = Built.zipped()
        assert Members(Built.patched(data, 20, 0x00FFFFFF)).read("a.txt") is None

    def test_a_whole_member_is_read(self) -> None:
        assert Members(Built.zipped()).read("a.txt") == b"hello"


class TestCrx3Proofs:
    def signed(self, *proofs: bytes) -> bytes:
        header = Built.field(10000, 2, Built.field(1, 2, b"\x01" * 16)) + b"".join(proofs)
        return Built.crx3(header, Built.zipped())

    def test_a_proof_that_is_not_a_message_is_not_a_crx(self) -> None:
        data = self.signed(Built.field(2, 0, 1))
        with pytest.raises(NotCrx):
            Crx._v3(Cursor(data), data)

    def test_a_proof_missing_its_signature_is_left_out(self) -> None:
        data = self.signed(Built.field(2, 2, Built.field(1, 2, b"\x02" * 8)))
        _, _, _, signatures = Crx._v3(Cursor(data), data)
        assert signatures == []
