"""The Hex builder's reading of a registry answer: the protobuf's varints and lengths, the size limit (gzipped or not), and
which releases are offered. Answers are built here in the registry's wire format, so each refusal and each skipped release
has a case of its own."""

from __future__ import annotations

import gzip
from typing import Any

import pytest
from test_runner_builds import BASE, FakeRegistry

from cordon_scanner.cloud.fix_builders import BuildRefused
from cordon_scanner.cloud.fix_builders import hex as hex_module
from cordon_scanner.cloud.fix_builders.hex import HexBuilder
from cordon_scanner.intel.base import PrivateRegistry

INNER = bytes.fromhex("11" * 32)
OUTER = bytes.fromhex("22" * 32)


class Wire:
    """Protobuf encoding of the few shapes a Hex registry answer uses."""

    @staticmethod
    def varint(value: int) -> bytes:
        out = bytearray()
        while True:
            low = value & 0x7F
            value >>= 7
            out.append(low | (0x80 if value else 0))
            if not value:
                return bytes(out)

    @staticmethod
    def field(number: int, value: bytes) -> bytes:
        return Wire.varint(number << 3 | 2) + Wire.varint(len(value)) + value

    @staticmethod
    def number(number: int, value: int) -> bytes:
        return Wire.varint(number << 3) + Wire.varint(value)

    @staticmethod
    def release(
        version: bytes = b"1.0.0",
        inner: bytes = INNER,
        outer: bytes = OUTER,
        dependencies: tuple[bytes, ...] = (),
        retired: bool = False,
    ) -> bytes:
        body = Wire.field(1, version) + Wire.field(2, inner) + Wire.field(5, outer)
        for name in dependencies:
            body += Wire.field(3, Wire.field(1, name))
        if retired:
            body += Wire.field(4, b"\x08\x01")
        return body

    @staticmethod
    def package(*releases: bytes, extra: bytes = b"") -> bytes:
        return Wire.field(1, extra + b"".join(Wire.field(1, r) for r in releases))

    @staticmethod
    def signed(payload: bytes) -> bytes:
        return payload + Wire.field(2, b"signature")


class Reads:
    @staticmethod
    def of(monkeypatch: pytest.MonkeyPatch, body: bytes) -> FakeRegistry:
        return FakeRegistry(monkeypatch, {"/packages/jason": body})

    @staticmethod
    def versions() -> dict[str, Any]:
        return HexBuilder(PrivateRegistry(BASE, "ACME_TOKEN")).versions("jason")


class TestWhatIsOffered:
    def test_the_registry_is_asked_for_its_binary_document(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        registry = Reads.of(monkeypatch, Wire.signed(Wire.package(Wire.release())))
        assert set(Reads.versions()) == {"1.0.0"}
        assert registry.asked == [
            (f"{BASE}/packages/jason", "application/octet-stream")
        ]

    def test_a_retired_release_is_not_offered_and_the_others_are(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        body = Wire.package(
            Wire.release(b"1.0.0"),
            Wire.release(b"1.1.0", retired=True),
            Wire.release(b"1.2.0"),
        )
        Reads.of(monkeypatch, Wire.signed(body))
        assert set(Reads.versions()) == {"1.0.0", "1.2.0"}

    @pytest.mark.parametrize(
        "bad",
        [
            Wire.release(version=b"v1"),
            Wire.release(inner=b"\x11" * 31),
            Wire.release(outer=b"\x22" * 31),
            Wire.release(version=b"v1", inner=b"\x11" * 31),
        ],
        ids=["version", "inner", "outer", "version-and-inner"],
    )
    def test_a_release_with_a_version_or_a_checksum_that_is_not_one_is_left_out(
        self, monkeypatch: pytest.MonkeyPatch, bad: bytes
    ) -> None:
        Reads.of(monkeypatch, Wire.signed(Wire.package(bad, Wire.release(b"2.0.0"))))
        assert set(Reads.versions()) == {"2.0.0"}

    @pytest.mark.parametrize(
        "bad",
        [
            Wire.field(1, b"1.0.0") + Wire.field(2, INNER) + Wire.field(5, b"x"),
            Wire.field(1, b"x") + Wire.field(2, INNER) + Wire.field(5, OUTER),
            Wire.field(1, b"1.0.0") + Wire.field(2, b"x") + Wire.field(5, OUTER),
        ],
        ids=["outer-only-bad", "version-only-bad", "inner-only-bad"],
    )
    def test_each_of_the_three_parts_of_a_release_is_needed(
        self, monkeypatch: pytest.MonkeyPatch, bad: bytes
    ) -> None:
        Reads.of(monkeypatch, Wire.signed(Wire.package(bad)))
        assert Reads.versions() == {}

    def test_a_field_of_the_package_that_is_not_a_release_is_not_read_as_one(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        other = Wire.field(2, Wire.release(b"9.9.9")) + Wire.number(3, 7)
        Reads.of(
            monkeypatch, Wire.signed(Wire.package(Wire.release(b"1.0.0"), extra=other))
        )
        assert set(Reads.versions()) == {"1.0.0"}

    def test_the_payload_is_the_first_field_even_when_another_length_delimited_field_comes_before_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        body = Wire.field(2, b"signature") + Wire.package(Wire.release())
        Reads.of(monkeypatch, body)
        assert set(Reads.versions()) == {"1.0.0"}

    def test_a_version_that_is_not_utf8_is_left_out_not_a_crash(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Reads.of(
            monkeypatch,
            Wire.signed(Wire.package(Wire.release(b"1\xff"), Wire.release(b"2.0.0"))),
        )
        assert set(Reads.versions()) == {"2.0.0"}

    def test_a_dependency_name_that_is_not_utf8_is_kept_with_the_replacement_character(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Reads.of(
            monkeypatch,
            Wire.signed(Wire.package(Wire.release(dependencies=(b"ab\xff", b"plug")))),
        )
        assert Reads.versions()["1.0.0"]["dependencies"] == ["ab�", "plug"]


class TestWhatIsRefused:
    @pytest.mark.parametrize(
        ("body", "message"),
        [
            (
                Wire.varint(1 << 3 | 1) + b"\x00" * 8,
                "holds a field this reader does not know",
            ),
            (Wire.varint(1 << 3 | 2) + Wire.varint(50) + b"abc", "could not be read"),
            (Wire.varint(1 << 3 | 2), "could not be read"),
            (b"\x80" * 11 + b"\x01", "could not be read"),
            (b"\x80", "could not be read"),
        ],
        ids=[
            "fixed64",
            "length-past-the-end",
            "no-length",
            "varint-too-long",
            "varint-cut-short",
        ],
    )
    def test_an_answer_that_is_not_well_formed_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, body: bytes, message: str
    ) -> None:
        Reads.of(monkeypatch, body)
        with pytest.raises(BuildRefused, match=message):
            Reads.versions()

    def test_a_length_that_just_fits_is_read_and_one_more_is_not(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        exact = Wire.signed(Wire.package(Wire.release()))
        short = exact[:-1]
        Reads.of(monkeypatch, exact)
        assert set(Reads.versions()) == {"1.0.0"}
        Reads.of(monkeypatch, short)
        with pytest.raises(BuildRefused, match="could not be read"):
            Reads.versions()

    def test_a_ten_byte_varint_is_read(self, monkeypatch: pytest.MonkeyPatch) -> None:
        Reads.of(
            monkeypatch,
            Wire.signed(Wire.package(Wire.release())) + Wire.number(15, (1 << 64) - 1),
        )
        assert set(Reads.versions()) == {"1.0.0"}

    def test_a_package_name_that_is_not_hexs_is_refused(self) -> None:
        with pytest.raises(BuildRefused, match="not a Hex package name"):
            HexBuilder(PrivateRegistry(BASE, "ACME_TOKEN")).versions("Not-Hex")


class TestTheSizeLimit:
    @pytest.mark.parametrize("zipped", [False, True])
    def test_an_answer_of_exactly_the_limit_is_read_and_one_byte_more_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, zipped: bool
    ) -> None:
        base = Wire.signed(Wire.package(Wire.release()))
        padded = base + Wire.number(15, 1)
        exact = padded
        while len(exact) < 300:
            exact += Wire.number(14, 1)
        monkeypatch.setattr(hex_module, "MOST_BYTES", len(exact))
        pack = (lambda raw: gzip.compress(raw)) if zipped else (lambda raw: raw)
        Reads.of(monkeypatch, pack(exact))
        assert set(Reads.versions()) == {"1.0.0"}
        Reads.of(monkeypatch, pack(exact + Wire.number(14, 1)))
        with pytest.raises(BuildRefused, match="larger than the fix reads"):
            Reads.versions()

    def test_an_answer_that_only_looks_gzipped_by_its_first_byte_is_not_unzipped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        Reads.of(monkeypatch, b"\x1f" + Wire.signed(Wire.package(Wire.release())))
        with pytest.raises(BuildRefused):
            Reads.versions()
