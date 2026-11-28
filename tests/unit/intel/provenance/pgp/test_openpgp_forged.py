"""`intel/provenance/openpgp`: armor, keyboxes, keyring loading and the verdict on a signature,
checked on keys and signatures made to the standard in `pgp_forge`.

Each refusal is its own case: a keybox cut short, a keyring larger than any, a signature by a
revoked key, a signature whose hash proves nothing, a signature of the wrong type."""

from __future__ import annotations

import base64
import datetime as dt
from pathlib import Path

import pytest
from pgp_forge import BASE, Forge, Identity, Wire

from cordon_scanner.intel.provenance import openpgp
from cordon_scanner.intel.provenance.openpgp import Canonical, Keybox, OpenPgp, Outcome

ALICE = Identity(b"\x01" * 32)
MALLORY = Identity(b"\x05" * 32)
TEXT = b"hello\nworld"


class Kit:
    """Helpers the tests below share."""

    @staticmethod
    def day(n: int) -> dt.datetime:
        return BASE + dt.timedelta(days=n)

    @staticmethod
    def cert_packets(who: Identity = ALICE, *, extra: bytes = b"", uid: bytes = b"alice") -> bytes:
        return (
            who.packet()
            + Wire.frame(13, uid)
            + Wire.frame(2, Forge.certification(who, uid, extra=extra))
        )

    @staticmethod
    def armored_signature(body: bytes) -> bytes:
        return Canonical.armor(Wire.frame(2, body))

    @staticmethod
    def keyring(data: bytes | None = None):
        return OpenPgp.from_bytes(data or Kit.cert_packets(), "memory")


class TestArmor:
    BLOCK = Canonical.armor(b"some packets", b"PUBLIC KEY BLOCK")

    def test_a_block_reads_back(self) -> None:
        assert Canonical.dearmor(self.BLOCK, b"PUBLIC KEY BLOCK") == b"some packets"

    def test_crlf_line_ends_and_armor_headers_are_read(self) -> None:
        block = self.BLOCK.replace(b"\n\n", b"\nVersion: test\nComment: x y\n\n", 1).replace(
            b"\n", b"\r\n"
        )
        assert Canonical.dearmor(block, b"PUBLIC KEY BLOCK") == b"some packets"

    def test_a_blank_line_inside_the_body_is_passed_over(self) -> None:
        lines = self.BLOCK.split(b"\n")
        padded = b"\n".join([*lines[:3], b"", *lines[3:]])
        assert Canonical.dearmor(padded, b"PUBLIC KEY BLOCK") == b"some packets"

    @pytest.mark.parametrize(
        "block",
        [
            b"",
            b"not armor",
            Canonical.armor(b"x", b"SIGNATURE"),
            BLOCK.replace(b"\n\n", b"\nno colon here\n\n", 1),
            BLOCK[: BLOCK.index(b"-----END")],
            BLOCK.replace(b"c29tZSBwYWNrZXRz", b"c29t*SBwYWNrZXRz"),
            BLOCK.replace(b"=", b"==", 1),
        ],
    )
    def test_what_is_not_a_block_of_the_kind_is_none(self, block: bytes) -> None:
        assert Canonical.dearmor(block, b"PUBLIC KEY BLOCK") is None

    def test_a_wrong_checksum_is_none_and_a_missing_one_is_accepted(self) -> None:
        crc = Canonical.armor(b"some packets", b"PUBLIC KEY BLOCK").split(b"\n")[-3]
        assert Canonical.dearmor(self.BLOCK.replace(crc, b"=AAAA"), b"PUBLIC KEY BLOCK") is None
        assert Canonical.dearmor(self.BLOCK.replace(crc + b"\n", b""), b"PUBLIC KEY BLOCK") == (
            b"some packets"
        )

    def test_blocks_finds_each_block_and_none_in_binary(self) -> None:
        two = self.BLOCK + b"text between\n" + Canonical.armor(b"other", b"PUBLIC KEY BLOCK")
        assert Canonical.blocks(two, b"PUBLIC KEY BLOCK") == [b"some packets", b"other"]
        assert Canonical.blocks(b"\x00\x01binary", b"PUBLIC KEY BLOCK") == []

    def test_a_block_that_never_ends_or_is_malformed_makes_the_whole_none(self) -> None:
        cut = self.BLOCK[: self.BLOCK.index(b"-----END")]
        assert Canonical.blocks(cut, b"PUBLIC KEY BLOCK") is None
        bad = self.BLOCK.replace(b"=", b"==", 1)
        assert Canonical.blocks(self.BLOCK + bad, b"PUBLIC KEY BLOCK") is None


class Blobs:
    """GnuPG 2.1 keybox blobs."""

    HEADER = (20).to_bytes(4, "big") + bytes([1, 1]) + bytes(2) + b"KBXf" + bytes(8)

    @staticmethod
    def openpgp(keyblock: bytes, *, flags: int = 0, start: int | None = None) -> bytes:
        at = 16 if start is None else start
        head = bytes([2, 1]) + flags.to_bytes(2, "big")
        head += at.to_bytes(4, "big") + len(keyblock).to_bytes(4, "big")
        body = head + keyblock
        return (len(body) + 4).to_bytes(4, "big") + body


class TestKeybox:
    def test_it_is_told_by_its_header(self) -> None:
        assert Keybox.detect(Blobs.HEADER) is True
        assert Keybox.detect(Blobs.HEADER[:11]) is False
        assert Keybox.detect(b"\x00" * 20) is False

    def test_each_openpgp_blob_gives_its_keyblock_and_an_ephemeral_one_is_skipped(self) -> None:
        data = (
            Blobs.HEADER
            + Blobs.openpgp(b"first")
            + Blobs.openpgp(b"hidden", flags=2)
            + Blobs.openpgp(b"second")
        )
        assert Keybox.keyblocks(data) == b"firstsecond"

    @pytest.mark.parametrize(
        ("data", "message"),
        [
            (Blobs.HEADER + b"\x00\x00\x00", "truncated blob header at offset 20"),
            (Blobs.HEADER + (4).to_bytes(4, "big") + b"\x02", "invalid blob length 4 at offset 20"),
            (Blobs.HEADER + (99).to_bytes(4, "big") + b"\x02\x01", "runs past the end"),
            (Blobs.HEADER + (9).to_bytes(4, "big") + b"\x02\x01\x00\x00\x00", "is too short"),
            (Blobs.HEADER + Blobs.openpgp(b"abc", start=99), "out-of-range keyblock"),
            (Blobs.HEADER, "the keybox holds no OpenPGP keys"),
            (Blobs.HEADER + Blobs.openpgp(b"x", flags=2), "the keybox holds no OpenPGP keys"),
        ],
    )
    def test_a_malformed_keybox_is_refused_with_its_reason(self, data: bytes, message: str) -> None:
        with pytest.raises(ValueError, match=message):
            Keybox.keyblocks(data)


class TestLoading:
    def test_openpgp_verification_is_always_available(self) -> None:
        assert OpenPgp.available() is True

    def test_a_keyring_larger_than_any_is_a_problem_and_is_not_read(self, monkeypatch) -> None:
        monkeypatch.setattr(openpgp, "MAX_KEYRING_BYTES", 10)
        ring = OpenPgp.from_bytes(b"x" * 11, "big.gpg")
        assert ring.keys == ()
        assert ring.problems == ("big.gpg: larger than a keyring",)
        monkeypatch.setattr(openpgp, "MAX_KEYRING_BYTES", len(Kit.cert_packets()))
        assert len(OpenPgp.from_bytes(Kit.cert_packets(), "exact.gpg").keys) == 1

    def test_a_keybox_that_is_malformed_is_a_problem(self) -> None:
        ring = OpenPgp.from_bytes(Blobs.HEADER, "pubring.kbx")
        assert ring.keys == ()
        assert ring.problems == (
            "pubring.kbx: not a keybox this reads (the keybox holds no OpenPGP keys)",
        )

    def test_the_certificates_of_a_keybox_are_loaded(self) -> None:
        ring = OpenPgp.from_bytes(Blobs.HEADER + Blobs.openpgp(Kit.cert_packets()), "pubring.kbx")
        assert [k.fingerprint for k in ring.keys] == [ALICE.fingerprint.hex().upper()]

    def test_a_malformed_armored_block_is_a_problem(self) -> None:
        block = Canonical.armor(Kit.cert_packets(), b"PUBLIC KEY BLOCK")
        ring = OpenPgp.from_bytes(block[: block.index(b"-----END")], "k.asc")
        assert ring.keys == ()
        assert ring.problems == ("k.asc: not an OpenPGP keyring (a malformed armored block)",)

    def test_bytes_that_are_not_packets_are_a_problem(self) -> None:
        ring = OpenPgp.from_bytes(Wire.frame(1, b"not a key"), "k.gpg")
        assert ring.keys == ()
        assert ring.problems == ("k.gpg: not an OpenPGP keyring (a packet of type 1 in a keyring)",)

    def test_a_version_4_key_with_no_user_id_is_left_out_and_said_so(self) -> None:
        ring = OpenPgp.from_bytes(ALICE.packet(), "k.gpg")
        assert ring.keys == ()
        assert ring.problems == (
            f"k.gpg: key {ALICE.fingerprint.hex().upper()} has no user ID, so it is left out, "
            "as Helm leaves it out",
        )

    def test_a_certificates_own_problems_are_named_with_its_key(self) -> None:
        data = Kit.cert_packets() + Wire.frame(14, b"\x03junk")
        ring = OpenPgp.from_bytes(data, "k.gpg")
        assert len(ring.keys) == 1
        (problem,) = ring.problems
        assert problem.startswith(f"k.gpg: key {ALICE.fingerprint.hex().upper()}: a subkey")

    def test_armored_exports_are_one_keyring(self) -> None:
        both = Canonical.armor(Kit.cert_packets(), b"PUBLIC KEY BLOCK") + Canonical.armor(
            Kit.cert_packets(MALLORY, uid=b"mallory"), b"PUBLIC KEY BLOCK"
        )
        assert len(OpenPgp.from_bytes(both, "k.asc").keys) == 2

    def test_files_that_cannot_be_read_are_problems_beside_the_keys_that_can(
        self, tmp_path: Path
    ) -> None:
        good = tmp_path / "good.gpg"
        good.write_bytes(Kit.cert_packets())
        missing = tmp_path / "missing.gpg"
        ring = OpenPgp.load((str(good), str(missing)))
        assert len(ring.keys) == 1
        assert ring.paths == (str(good), str(missing))
        assert ring.problems == (f"{missing}: No such file or directory",)
        assert OpenPgp.load(()).keys == ()


class TestVerdicts:
    @staticmethod
    def detached(data: bytes, *, kind: int = 0, who: Identity = ALICE, **kw: object) -> bytes:
        return Kit.armored_signature(Forge.signature(who, data, kind, **kw))  # type: ignore[arg-type]

    @staticmethod
    def cleartext(text: bytes, *, kind: int = 1, **kw: object) -> bytes:
        covered = b"\r\n".join(line.rstrip(b" \t") for line in text.split(b"\n"))
        sig = Forge.signature(ALICE, covered, kind, **kw)  # type: ignore[arg-type]
        return (
            b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n" + text + b"\n"
        ) + Kit.armored_signature(sig)

    def test_a_detached_signature_verifies_and_names_the_signer(self) -> None:
        result = OpenPgp.verify(b"payload", Kit.keyring(), signature=self.detached(b"payload"))
        assert result.outcome is Outcome.VERIFIED
        assert result.signer == ALICE.fingerprint.hex().upper()
        assert result.detail == f"signed by {ALICE.fingerprint.hex().upper()}"
        assert result.signed == b"payload"

    def test_a_cleartext_message_verifies_and_gives_the_text_inside_it(self) -> None:
        result = OpenPgp.verify(self.cleartext(TEXT), Kit.keyring())
        assert result.outcome is Outcome.VERIFIED
        assert result.signed == TEXT + b"\n"

    def test_a_text_signature_covers_the_data_with_crlf_line_ends(self) -> None:
        signature = self.detached(b"line one\r\nline two", kind=1)
        for data in (b"line one\nline two", b"line one\r\nline two"):
            result = OpenPgp.verify(data, Kit.keyring(), signature=signature)
            assert result.outcome is Outcome.VERIFIED
        changed = OpenPgp.verify(b"line one\nline 2", Kit.keyring(), signature=signature)
        assert changed.outcome is Outcome.INVALID

    def test_a_detached_signature_of_another_type_is_unreadable(self) -> None:
        result = OpenPgp.verify(b"x", Kit.keyring(), signature=self.detached(b"x", kind=0x10))
        assert result == openpgp.Result(Outcome.UNVERIFIABLE, "the signature could not be read")

    def test_a_cleartext_message_signed_as_binary_is_unreadable(self) -> None:
        result = OpenPgp.verify(self.cleartext(TEXT, kind=0), Kit.keyring())
        assert result.outcome is Outcome.UNVERIFIABLE
        assert result.detail == "the signature could not be read"

    def test_data_that_is_not_a_cleartext_message_is_unreadable(self) -> None:
        result = OpenPgp.verify(b"just text", Kit.keyring())
        assert result.outcome is Outcome.UNVERIFIABLE
        assert result.detail == "the signature could not be read"

    def test_a_cleartext_signature_block_that_does_not_decode_is_unreadable(self) -> None:
        message = self.cleartext(TEXT)
        broken = message.replace(b"=", b"==", 1)
        assert OpenPgp.verify(broken, Kit.keyring()).detail == "the signature could not be read"

    @pytest.mark.parametrize(
        "signature",
        [b"-----BEGIN PGP SIGNATURE-----\nno end", Canonical.armor(Wire.frame(13, b"alice"))],
    )
    def test_a_signature_block_with_no_signature_packet_is_unreadable(self, signature) -> None:
        result = OpenPgp.verify(b"x", Kit.keyring(), signature=signature)
        assert result.detail == "the signature could not be read"

    def test_binary_signature_packets_are_read(self) -> None:
        raw = Wire.frame(2, Forge.signature(ALICE, b"x", 0))
        assert OpenPgp.verify(b"x", Kit.keyring(), signature=raw).outcome is Outcome.VERIFIED

    def test_a_signer_the_keyring_does_not_hold_is_invalid_and_named(self) -> None:
        result = OpenPgp.verify(b"x", Kit.keyring(), signature=self.detached(b"x", who=MALLORY))
        assert result.outcome is Outcome.INVALID
        assert result.signer == MALLORY.fingerprint.hex().upper()
        assert "which the configured keyring does not hold" in result.detail

    def test_a_signature_naming_no_issuer_is_invalid_as_unnamed(self) -> None:
        raw = Forge.signature(ALICE, b"x", 0, stated_fingerprint=False)
        result = OpenPgp.verify(b"x", Kit.keyring(), signature=Kit.armored_signature(raw))
        assert result.outcome is Outcome.INVALID
        assert result.detail == "signed by key unnamed, which the configured keyring does not hold"
        assert result.signer == ""

    def test_a_signature_naming_only_a_key_id_finds_the_key(self) -> None:
        extra = Wire.subpacket(16, ALICE.fingerprint[-8:])
        raw = Forge.signature(ALICE, b"x", 0, stated_fingerprint=False, extra=extra)
        result = OpenPgp.verify(b"x", Kit.keyring(), signature=Kit.armored_signature(raw))
        assert result.outcome is Outcome.VERIFIED
        assert result.signer == ALICE.fingerprint.hex().upper()

    def test_altered_content_is_invalid(self) -> None:
        result = OpenPgp.verify(b"payload!", Kit.keyring(), signature=self.detached(b"payload"))
        assert result.outcome is Outcome.INVALID
        assert "does not verify" in result.detail

    @pytest.mark.parametrize(("hash_id", "name"), [(2, "sha1"), (1, "md5")])
    def test_a_weak_hash_proves_nothing(self, hash_id: int, name: str) -> None:
        signature = self.detached(b"x", hash_id=hash_id)
        result = OpenPgp.verify(b"x", Kit.keyring(), signature=signature)
        assert result.outcome is Outcome.UNVERIFIABLE
        assert f"uses {name}, which no longer proves who signed" in result.detail
        assert result.signer == ALICE.fingerprint.hex().upper()

    def test_a_key_with_no_valid_self_signature_is_unverifiable(self) -> None:
        raw = bytearray(Forge.certification(ALICE, b"alice"))
        raw[-1] ^= 1
        data = ALICE.packet() + Wire.frame(13, b"alice") + Wire.frame(2, bytes(raw))
        result = OpenPgp.verify(b"x", Kit.keyring(data), signature=self.detached(b"x"))
        assert result.outcome is Outcome.UNVERIFIABLE
        assert "has no valid self-signature binding it" in result.detail

    def test_a_revoked_key_is_invalid(self) -> None:
        revocation = Wire.frame(2, Forge.direct(ALICE, kind=0x20))
        data = ALICE.packet() + revocation + Kit.cert_packets()[len(ALICE.packet()) :]
        result = OpenPgp.verify(b"x", Kit.keyring(data), signature=self.detached(b"x"))
        assert result.outcome is Outcome.INVALID
        assert result.detail == f"key {ALICE.fingerprint.hex().upper()} is revoked"

    def test_a_key_that_expired_before_it_signed_is_invalid_and_gives_when(self) -> None:
        extra = Wire.subpacket(9, (86400 * 10).to_bytes(4, "big"))
        data = Kit.cert_packets(extra=extra)
        late = self.detached(b"x", created=Kit.day(40))
        result = OpenPgp.verify(b"x", Kit.keyring(data), signature=late)
        assert result.outcome is Outcome.INVALID
        assert result.expires == BASE + dt.timedelta(days=10)
        assert "expired on 2024-01-11, before it made this signature on 2024-02-10" in result.detail
        early = self.detached(b"x", created=Kit.day(5))
        assert OpenPgp.verify(b"x", Kit.keyring(data), signature=early).outcome is Outcome.VERIFIED

    def test_a_signature_that_has_itself_expired_is_invalid(self) -> None:
        expiry = Wire.subpacket(3, (3600).to_bytes(4, "big"))
        signature = self.detached(b"x", created=Kit.day(2), extra=expiry)
        result = OpenPgp.verify(b"x", Kit.keyring(), signature=signature)
        assert result.outcome is Outcome.INVALID
        assert result.detail == (
            f"the signature by key {ALICE.fingerprint.hex().upper()} has expired"
        )

    def test_no_keyring_is_unverifiable_and_says_which_kind_of_none(self, tmp_path: Path) -> None:
        none = OpenPgp.verify(b"x", openpgp.Keyring(), signature=self.detached(b"x"))
        assert none.outcome is Outcome.UNVERIFIABLE
        assert none.detail.startswith("no keyring is configured (--keyring)")
        empty = tmp_path / "empty.gpg"
        empty.write_bytes(b"")
        ring = OpenPgp.load((str(empty),))
        said = OpenPgp.verify(b"x", ring, signature=self.detached(b"x"))
        assert said.detail.startswith("the configured keyring holds no usable key")

    def test_a_signature_by_a_subkey_verifies_under_the_primary_certificate(self) -> None:
        sub = Identity(b"\x02" * 32, created=BASE + dt.timedelta(hours=1))
        extra = Wire.subpacket(27, b"\x02") + Wire.subpacket(32, Forge.back_signature(ALICE, sub))
        data = (
            Kit.cert_packets()
            + sub.packet(14)
            + Wire.frame(2, Forge.binding(ALICE, sub, extra=extra))
        )
        ring = Kit.keyring(data)
        raw = Forge.signature(sub, b"x", 0)
        result = OpenPgp.verify(b"x", ring, signature=Kit.armored_signature(raw))
        assert result.outcome is Outcome.VERIFIED
        assert result.signer == ALICE.fingerprint.hex().upper()
        unbound = Forge.signature(sub, b"x", 0)
        no_binding = Kit.keyring(Kit.cert_packets() + sub.packet(14))
        assert (
            OpenPgp.verify(b"x", no_binding, signature=Kit.armored_signature(unbound)).outcome
            is Outcome.INVALID
        )

    def test_the_crc_of_an_armored_signature_matches_a_known_value(self) -> None:
        assert Canonical.crc24(b"123456789") == 0x21CF02
        assert base64.b64encode((0x21CF02).to_bytes(3, "big")) == b"Ic8C"
