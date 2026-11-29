"""A lone gzip stream whose expansion its own format explains (`sources/declared_size.py`): the three formats that state their total size,
each refusal that leaves a stream read as ordinary padding, and the check that the padding holds only what the format puts there.
Every stream is made here from zeros."""

from __future__ import annotations

import gzip
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from cordon_scanner.sources.declared_size import Declared, DeclaredSize

LIMITS = SimpleNamespace(max_stream_bytes=0)


class Formats:
    @staticmethod
    def card(text: str) -> bytes:
        return text.encode("ascii").ljust(80)

    @classmethod
    def fits_header(
        cls, bitpix: str = "8", naxis: str = "1", axes: tuple[str, ...] = ("10",), simple: str = "T"
    ) -> bytes:
        cards = [cls.card(f"SIMPLE  = {simple:>20}"), cls.card(f"BITPIX  = {bitpix:>20}")]
        cards.append(cls.card(f"NAXIS   = {naxis:>20}"))
        cards += [cls.card(f"NAXIS{i + 1:<3}= {axis:>20}") for i, axis in enumerate(axes)]
        return b"".join(cards) + cls.card("END")

    @classmethod
    def fits(cls, header: bytes | None = None, data: int = 10) -> bytes:
        header = header if header is not None else cls.fits_header(axes=(str(data),))
        padded = header.ljust(-(-len(header) // 2880) * 2880, b" ")
        return padded + bytes(-(-data // 2880) * 2880)

    @staticmethod
    def nifti(
        dims: tuple[int, ...] = (2, 4, 5),
        bitpix: int = 16,
        vox: float = 352.0,
        magic: bytes = b"n+1\x00",
    ) -> bytes:
        head = bytearray(352)
        struct.pack_into("<i", head, 0, 348)
        struct.pack_into("<8h", head, 40, *dims, *([1] * (8 - len(dims))))
        struct.pack_into("<h", head, 72, bitpix)
        struct.pack_into("<f", head, 108, vox)
        head[344:348] = magic
        size = bitpix // 8
        for d in dims[1 : 1 + dims[0]]:
            size *= max(d, 1)
        return bytes(head) + bytes(max(int(vox), 352) - 352 + size)

    @staticmethod
    def ntfs(
        per_sector: int = 512, total: int = 3, oem: bytes = b"NTFS    ", boot: bytes = b"\x55\xaa"
    ) -> bytes:
        sector = bytearray(512)
        sector[3:11] = oem
        struct.pack_into("<H", sector, 11, per_sector)
        struct.pack_into("<Q", sector, 0x28, total)
        sector[510:512] = boot
        return bytes(sector) + bytes((total) * 512)


class Spilled:
    """A payload held in a file: its path and size, and a length as a byte string has."""

    def __init__(self, path: str, size: int) -> None:
        self.path, self.size = path, size

    def __len__(self) -> int:
        return self.size


class Gz:
    @staticmethod
    def packed(payload: bytes) -> bytes:
        return gzip.compress(payload)


packed = Gz.packed


class TestAStreamThatDeclaresItsSize:
    def test_a_fits_image_declares_header_and_padded_data(self) -> None:
        found = DeclaredSize.of(packed(Formats.fits()), LIMITS)
        assert found == Declared("FITS", 5760, ((400, 2880, 0x20), (2890, 5760, 0)))

    def test_a_fits_image_of_several_axes_and_a_wider_pixel(self) -> None:
        header = Formats.fits_header(bitpix="-32", naxis="2", axes=("30", "40"))
        found = DeclaredSize.of(packed(Formats.fits(header, data=4 * 30 * 40)), LIMITS)
        assert found is not None and found.size == 2880 + 2880 * 2

    def test_a_nifti_volume_declares_its_voxel_offset_and_data(self) -> None:
        found = DeclaredSize.of(packed(Formats.nifti()), LIMITS)
        assert found == Declared("NIfTI-1", 352 + 2 * 4 * 5, ((348, 352, 0),))

    def test_a_nifti_volume_with_the_voxels_further_in(self) -> None:
        found = DeclaredSize.of(packed(Formats.nifti(vox=400.0)), LIMITS)
        assert (
            found is not None and found.size == 400 + 2 * 4 * 5 and found.slack == ((348, 400, 0),)
        )

    def test_an_ntfs_image_is_its_sectors_and_the_backup_boot_sector(self) -> None:
        found = DeclaredSize.of(packed(Formats.ntfs()), LIMITS)
        assert found == Declared("NTFS", 4 * 512, ())


class TestAStreamThatIsRefused:
    def test_data_that_is_not_gzip(self) -> None:
        assert DeclaredSize.of(b"\x00" * 100, LIMITS) is None
        assert DeclaredSize.of(b"\x1f\x8b" + b"\x00" * 5, LIMITS) is None

    def test_a_stream_that_does_not_decompress(self) -> None:
        assert DeclaredSize.of(b"\x1f\x8b\x08\x00" + b"\xff" * 40, LIMITS) is None

    def test_a_gzip_stream_of_no_recognised_format(self) -> None:
        assert DeclaredSize.of(packed(b"\x00" * 100_000), LIMITS) is None

    def test_a_stream_that_is_longer_or_shorter_than_it_declares(self) -> None:
        assert DeclaredSize.of(packed(Formats.fits() + b"\x00"), LIMITS) is None
        assert DeclaredSize.of(packed(Formats.ntfs()[:-1]), LIMITS) is None

    def test_a_declared_size_past_the_streams_own_ceiling(self) -> None:
        small = SimpleNamespace(max_stream_bytes=1000)
        assert DeclaredSize.of(packed(Formats.fits()), small) is None
        roomy = SimpleNamespace(max_stream_bytes=5760)
        assert DeclaredSize.of(packed(Formats.fits()), roomy) is not None

    @pytest.mark.parametrize(
        "header",
        [
            Formats.fits_header(simple="F"),
            Formats.fits_header(bitpix="7"),
            Formats.fits_header(naxis="0", axes=()),
            Formats.fits_header(naxis="1000", axes=("1",)),
            Formats.fits_header(axes=("-1",)),
            Formats.fits_header(axes=("many",)),
            Formats.fits_header(naxis="2", axes=("1",)),
            Formats.fits_header()[: 80 * 4],
        ],
    )
    def test_a_fits_header_that_is_not_a_plain_image(self, header: bytes) -> None:
        assert DeclaredSize.of(packed(Formats.fits(header)), LIMITS) is None

    @pytest.mark.parametrize(
        "fields",
        [
            {"dims": (0, 4, 5)},
            {"dims": (8, 1, 1, 1, 1, 1, 1, 1)},
            {"bitpix": 7},
            {"vox": 352.5},
            {"vox": 300.0},
            {"magic": b"ni1\x00"},
            {"dims": (2, 0, 5)},
        ],
    )
    def test_a_nifti_header_that_does_not_describe_one_volume(self, fields: dict[str, Any]) -> None:
        assert DeclaredSize.of(packed(Formats.nifti(**fields)), LIMITS) is None

    @pytest.mark.parametrize(
        "fields", [{"per_sector": 4096}, {"total": 0}, {"oem": b"MSDOS5.0"}, {"boot": b"\x00\x00"}]
    )
    def test_an_ntfs_header_that_is_not_a_boot_sector(self, fields: dict[str, Any]) -> None:
        assert DeclaredSize.of(packed(Formats.ntfs(**fields)), LIMITS) is None

    def test_a_stream_too_short_to_carry_a_volume_header(self) -> None:
        assert DeclaredSize.of(packed(b"n+1\x00" * 10), LIMITS) is None


class TestThePaddingTheFormatPutsThere:
    def test_a_stream_of_exactly_the_declared_size_with_clean_padding_passes(self) -> None:
        payload = Formats.fits()
        found = DeclaredSize.of(packed(payload), LIMITS)
        assert found is not None and DeclaredSize.slack_is_zero(payload, found) is True

    def test_a_payload_of_another_size_does_not(self) -> None:
        payload = Formats.fits()
        found = DeclaredSize.of(packed(payload), LIMITS)
        assert found is not None
        assert DeclaredSize.slack_is_zero(payload + b"\x00", found) is False

    def test_a_byte_hidden_in_the_blank_after_the_header_does_not(self) -> None:
        payload = bytearray(Formats.fits())
        found = DeclaredSize.of(packed(bytes(payload)), LIMITS)
        assert found is not None
        payload[2000] = 0x41
        assert DeclaredSize.slack_is_zero(bytes(payload), found) is False

    def test_a_byte_hidden_after_the_data_does_not(self) -> None:
        payload = bytearray(Formats.fits())
        found = DeclaredSize.of(packed(bytes(payload)), LIMITS)
        assert found is not None
        payload[-1] = 1
        assert DeclaredSize.slack_is_zero(bytes(payload), found) is False

    def test_a_format_with_no_padding_has_none_to_check(self) -> None:
        payload = Formats.ntfs()
        found = DeclaredSize.of(packed(payload), LIMITS)
        assert found is not None and DeclaredSize.slack_is_zero(payload, found) is True

    def test_a_payload_spilled_to_disk_is_read_from_its_file_at_each_range(
        self, tmp_path: Path
    ) -> None:
        payload = Formats.nifti(vox=400.0)
        found = DeclaredSize.of(packed(payload), LIMITS)
        assert found is not None
        path = tmp_path / "spilled"
        path.write_bytes(payload)
        spilled = Spilled(str(path), len(payload))
        assert DeclaredSize.slack_is_zero(spilled, found) is True  # type: ignore[arg-type]
        path.write_bytes(payload[:360] + b"\x01" + payload[361:])
        assert DeclaredSize.slack_is_zero(spilled, found) is False  # type: ignore[arg-type]

    def test_a_spilled_payload_cut_short_fails(self, tmp_path: Path) -> None:
        payload = Formats.nifti(vox=400.0)
        found = DeclaredSize.of(packed(payload), LIMITS)
        assert found is not None
        path = tmp_path / "short"
        path.write_bytes(payload[:380])
        assert DeclaredSize.slack_is_zero(Spilled(str(path), found.size), found) is False  # type: ignore[arg-type]

    def test_a_spilled_payload_of_another_size_fails_without_being_read(
        self, tmp_path: Path
    ) -> None:
        found = Declared("NIfTI-1", 10, ((0, 4, 0),))
        assert DeclaredSize.slack_is_zero(Spilled(str(tmp_path / "none"), 11), found) is False  # type: ignore[arg-type]


class TestEveryValueTheFormatsAllow:
    @pytest.mark.parametrize("bitpix", ["8", "16", "32", "64", "-32", "-64"])
    def test_each_fits_pixel_width_is_read(self, bitpix: str) -> None:
        header = Formats.fits_header(bitpix=bitpix, axes=("100",))
        found = DeclaredSize.of(
            packed(Formats.fits(header, data=abs(int(bitpix)) // 8 * 100)), LIMITS
        )
        assert found is not None and found.format == "FITS"

    def test_a_fits_image_with_many_axes_is_read_and_a_count_past_999_is_not(self) -> None:
        many = tuple("1" for _ in range(600))
        header = Formats.fits_header(naxis="600", axes=many)
        assert DeclaredSize.of(packed(Formats.fits(header, data=1)), LIMITS) is not None
        past = Formats.fits_header(naxis="1000", axes=("1", "1", "1"))
        assert DeclaredSize.of(packed(Formats.fits(past, data=1)), LIMITS) is None

    def test_a_fits_image_with_one_axis_is_read(self) -> None:
        assert DeclaredSize.of(packed(Formats.fits()), LIMITS) is not None

    def test_the_simple_flag_is_read_from_the_value_field_only(self) -> None:
        header = bytearray(Formats.fits_header())
        header[10:30] = b" " * 20
        header[40] = ord("T")
        assert DeclaredSize.of(packed(Formats.fits(bytes(header))), LIMITS) is None

    def test_a_fits_comment_after_a_value_is_ignored(self) -> None:
        cards = [
            Formats.card("SIMPLE  =                    T / conforms"),
            Formats.card("BITPIX  =                    8 / bytes"),
            Formats.card("NAXIS   =                    1"),
            Formats.card("NAXIS1  =                   10 / length"),
            Formats.card("END"),
        ]
        assert DeclaredSize.of(packed(Formats.fits(b"".join(cards))), LIMITS) is not None

    @pytest.mark.parametrize("bitpix", [8, 16, 32, 64, 128])
    def test_each_nifti_pixel_width_is_read(self, bitpix: int) -> None:
        found = DeclaredSize.of(packed(Formats.nifti(bitpix=bitpix)), LIMITS)
        assert found is not None and found.size == 352 + bitpix // 8 * 4 * 5

    @pytest.mark.parametrize("dims", [(1, 9), (7, 2, 2, 2, 1, 1, 1, 1)])
    def test_a_nifti_volume_of_the_fewest_and_the_most_dimensions_is_read(
        self, dims: tuple[int, ...]
    ) -> None:
        assert DeclaredSize.of(packed(Formats.nifti(dims=dims)), LIMITS) is not None

    def test_a_nifti_volume_with_a_dimension_of_one_is_a_volume(self) -> None:
        found = DeclaredSize.of(packed(Formats.nifti(dims=(2, 1, 1))), LIMITS)
        assert found is not None and found.size == 352 + 2

    def test_the_padding_is_checked_in_pieces_of_a_mebibyte(self, tmp_path: Path) -> None:
        declared = Declared("NIfTI-1", (3 << 20) + 10, ((0, 3 << 20, 0),))
        path = tmp_path / "spilled"
        path.write_bytes(bytes(declared.size))
        assert DeclaredSize.slack_is_zero(Spilled(str(path), declared.size), declared) is True  # type: ignore[arg-type]
        data = bytearray(declared.size)
        data[(2 << 20) + 5] = 1
        path.write_bytes(bytes(data))
        assert DeclaredSize.slack_is_zero(Spilled(str(path), declared.size), declared) is False  # type: ignore[arg-type]
