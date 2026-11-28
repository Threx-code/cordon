"""OpenPGP keys and signatures written to the standard, byte by byte, for the tests of `pgp`.

Ed25519 keys (the legacy EdDSA form, algorithm 22, in version 4; algorithm 27 in version 6) are
the ones made here, because Cordon's own signer can sign with them and so every packet is real:
the fingerprints, the digests and the packet framing follow RFC 9580, written out again here
rather than taken from the code under test.
"""

from __future__ import annotations

import datetime as dt
import hashlib
from dataclasses import dataclass

from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer

ED25519_OID = bytes.fromhex("2b06010401da470f01")
HASH_NAMES = {1: "md5", 2: "sha1", 8: "sha256", 10: "sha512"}
BASE = dt.datetime(2024, 1, 1, tzinfo=dt.UTC)


class Wire:
    """Packet and field encodings."""

    @staticmethod
    def stamp(when: dt.datetime) -> bytes:
        return int(when.timestamp()).to_bytes(4, "big")

    @staticmethod
    def mpi(value: int) -> bytes:
        bits = value.bit_length()
        return bits.to_bytes(2, "big") + value.to_bytes((bits + 7) // 8, "big")

    @staticmethod
    def frame(tag: int, body: bytes) -> bytes:
        """A new-format packet with the shortest length that holds the body."""
        size = len(body)
        if size < 192:
            length = bytes([size])
        elif size < 8384:
            length = bytes([((size - 192) >> 8) + 192, (size - 192) & 0xFF])
        else:
            length = b"\xff" + size.to_bytes(4, "big")
        return bytes([0xC0 | tag]) + length + body

    @staticmethod
    def subpacket(kind: int, value: bytes, *, critical: bool = False, wide: bool = False) -> bytes:
        """One subpacket; `wide` writes its length in the five-octet form."""
        content = bytes([kind | (0x80 if critical else 0)]) + value
        if wide:
            return b"\xff" + len(content).to_bytes(4, "big") + content
        if len(content) < 192:
            return bytes([len(content)]) + content
        size = len(content) - 192
        return bytes([(size >> 8) + 192, size & 0xFF]) + content


@dataclass
class Identity:
    """An Ed25519 key: its seed, its version and when it was made."""

    seed: bytes
    version: int = 4
    created: dt.datetime = BASE

    @property
    def signer(self) -> Ed25519Signer:
        return Ed25519Signer(self.seed)

    @property
    def body(self) -> bytes:
        public = self.signer.public
        head = bytes([self.version]) + Wire.stamp(self.created)
        if self.version == 6:
            return head + bytes([27]) + (32).to_bytes(4, "big") + public
        return (
            head
            + bytes([22, len(ED25519_OID)])
            + ED25519_OID
            + Wire.mpi(int.from_bytes(b"\x40" + public, "big"))
        )

    @property
    def framed(self) -> bytes:
        prefix, width = (b"\x99", 2) if self.version == 4 else (b"\x9b", 4)
        return prefix + len(self.body).to_bytes(width, "big") + self.body

    @property
    def fingerprint(self) -> bytes:
        if self.version == 4:
            return hashlib.sha1(self.framed).digest()  # noqa: S324 - the v4 fingerprint
        return hashlib.sha256(self.framed).digest()

    def packet(self, tag: int = 6) -> bytes:
        return Wire.frame(tag, self.body)


class Forge:
    """Signatures by an `Identity`."""

    @staticmethod
    def digest(
        hash_id: int, signed: bytes, hashed: bytes, version: int, salt: bytes = b""
    ) -> bytes:
        h = hashlib.new(HASH_NAMES[hash_id])
        if version == 6:
            h.update(salt)
        h.update(signed)
        h.update(hashed)
        h.update(bytes([version, 0xFF]) + len(hashed).to_bytes(4, "big"))
        return h.digest()

    @staticmethod
    def signature(
        issuer: Identity,
        signed: bytes,
        kind: int,
        *,
        hash_id: int = 8,
        created: dt.datetime | None = None,
        extra: bytes = b"",
        unhashed: bytes = b"",
        version: int | None = None,
        salt: bytes = b"\x07" * 16,
        trailing: bytes = b"",
        stated_fingerprint: bool = True,
    ) -> bytes:
        """A signature packet body over `signed`, made by `issuer`; `extra` is more hashed
        subpackets, `unhashed` the unhashed area."""
        version = version or issuer.version
        when = created or BASE + dt.timedelta(days=1)
        hashed_area = Wire.subpacket(2, Wire.stamp(when)) + extra
        if stated_fingerprint:
            hashed_area += Wire.subpacket(33, bytes([issuer.version]) + issuer.fingerprint)
        algorithm = 27 if issuer.version == 6 else 22
        width = 4 if version == 6 else 2
        hashed = (
            bytes([version, kind, algorithm, hash_id])
            + len(hashed_area).to_bytes(width, "big")
            + hashed_area
        )
        digest = Forge.digest(hash_id, signed, hashed, version, salt)
        raw = issuer.signer.sign(digest)
        if algorithm == 27:
            values = raw
        else:
            values = Wire.mpi(int.from_bytes(raw[:32], "big")) + Wire.mpi(
                int.from_bytes(raw[32:], "big")
            )
        body = hashed + len(unhashed).to_bytes(width, "big") + unhashed + digest[:2]
        if version == 6:
            body += bytes([len(salt)]) + salt
        return body + values + trailing

    @staticmethod
    def certification(issuer: Identity, uid: bytes, **kwargs: object) -> bytes:
        signed = issuer.framed + b"\xb4" + len(uid).to_bytes(4, "big") + uid
        return Forge.signature(issuer, signed, kwargs.pop("kind", 0x13), **kwargs)  # type: ignore[arg-type]

    @staticmethod
    def binding(primary: Identity, sub: Identity, **kwargs: object) -> bytes:
        return Forge.signature(
            primary,
            primary.framed + sub.framed,
            kwargs.pop("kind", 0x18),
            **kwargs,  # type: ignore[arg-type]
        )

    @staticmethod
    def back_signature(primary: Identity, sub: Identity, **kwargs: object) -> bytes:
        return Forge.signature(sub, primary.framed + sub.framed, 0x19, **kwargs)  # type: ignore[arg-type]

    @staticmethod
    def direct(primary: Identity, **kwargs: object) -> bytes:
        return Forge.signature(primary, primary.framed, kwargs.pop("kind", 0x1F), **kwargs)  # type: ignore[arg-type]
