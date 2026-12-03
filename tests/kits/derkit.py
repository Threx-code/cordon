"""Just enough DER to write test structures byte by byte: every length and integer in its fewest bytes, so a reader that is strict about
encoding accepts them and a refusal is the one change a test makes."""

from __future__ import annotations

import base64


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
