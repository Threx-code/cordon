"""Appended bytes after an image's end at the edges: what is no image, what the appended bytes look like, a ZIP end record far from
the end or cut short, and the JPEG and GIF streams that are broken or end early."""

from __future__ import annotations

import pytest

from cordon_scanner.analysis.formats import FormatError
from cordon_scanner.analysis.formats.media import ImageTrailers
from kits.formatkit import FormatKit

GIF_HEADER = b"GIF89a" + b"\x01\x00\x01\x00\x00\x00\x00"


class TestWhatIsNoImage:
    def test_bytes_that_are_no_known_image_have_no_trailer(self) -> None:
        assert ImageTrailers.image_format(b"plain bytes") is None
        assert ImageTrailers.trailer(b"plain bytes") is None


class TestWhatAppendedBytesLookLike:
    def test_script_words_make_script_text(self) -> None:
        assert ImageTrailers._looks_like(b"x" * 8 + b"powershell -enc AAAA") == "script text"

    def test_a_zip_header_further_in_makes_an_archive(self) -> None:
        assert ImageTrailers._looks_like(b"\x01" * 40 + b"PK\x03\x04") == "a zip archive"

    def test_nothing_recognisable_is_nothing(self) -> None:
        assert ImageTrailers._looks_like(b"\x01" * 40) is None

    def test_no_bytes_have_no_entropy(self) -> None:
        assert ImageTrailers.entropy(b"") == 0.0


class TestWhereAZipEnds:
    def test_a_cut_record_after_the_real_one_is_passed_over(self) -> None:
        raw = FormatKit.ooxml({"a.txt": b"x"})
        assert ImageTrailers._zip_end(raw + b"PK\x05\x06" + b"\x00" * 5) == len(raw)

    def test_a_record_further_back_than_the_last_64_kib_is_still_found(self) -> None:
        raw = FormatKit.ooxml({"a.txt": b"x"})
        assert ImageTrailers._zip_end(raw + b"\x00" * 70_000) == len(raw)

    def test_a_zip_with_no_end_record_is_refused(self) -> None:
        with pytest.raises(FormatError, match="no end-of-central-directory record"):
            ImageTrailers._zip_end(b"PK\x03\x04" + b"\x00" * 40)


class TestWhereAJpegEnds:
    def test_a_marker_stream_that_is_broken_is_refused(self) -> None:
        with pytest.raises(FormatError, match="marker stream is broken"):
            ImageTrailers._jpeg_end(b"\xff\xd8\x00\x00")

    def test_fill_bytes_before_a_marker_are_skipped(self) -> None:
        assert ImageTrailers._jpeg_end(b"\xff\xd8\xff\xff\xd9") == 5

    def test_a_restart_marker_has_no_length(self) -> None:
        assert ImageTrailers._jpeg_end(b"\xff\xd8\xff\xd0\xff\xd9") == 6

    def test_a_segment_cut_before_its_length_has_no_end(self) -> None:
        with pytest.raises(FormatError, match="no end-of-image marker"):
            ImageTrailers._jpeg_end(b"\xff\xd8\xff\xe0\xff")


class TestWhereAGifEnds:
    def test_a_file_shorter_than_its_header_is_refused(self) -> None:
        with pytest.raises(FormatError, match="shorter than its header"):
            ImageTrailers._gif_end(b"GIF89a")

    def test_a_block_that_is_none_of_the_three_is_refused(self) -> None:
        with pytest.raises(FormatError, match="block stream is broken"):
            ImageTrailers._gif_end(GIF_HEADER + b"\x05")

    def test_an_image_block_cut_before_its_descriptor_ends_has_no_trailer(self) -> None:
        with pytest.raises(FormatError, match="has no trailer"):
            ImageTrailers._gif_end(GIF_HEADER + b"\x2c\x00\x00")


class TestImagesThatEndBeforeTheirEnd:
    def test_a_jpeg_of_only_its_start_has_no_end(self) -> None:
        with pytest.raises(FormatError, match="no end-of-image marker"):
            ImageTrailers._jpeg_end(b"\xff\xd8")

    def test_a_scan_that_runs_to_the_end_of_the_file_has_no_end(self) -> None:
        with pytest.raises(FormatError, match="no end-of-image marker"):
            ImageTrailers._jpeg_end(b"\xff\xd8\xff\xda\x00\x02ab")

    def test_a_gif_extension_block_that_runs_off_the_file_has_no_trailer(self) -> None:
        with pytest.raises(FormatError, match="has no trailer"):
            ImageTrailers._gif_end(GIF_HEADER + b"\x21")
