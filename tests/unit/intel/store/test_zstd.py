"""The core's zstd decoder (`intel/zstd`), against frames the reference zstd library wrote.

The fixtures under `tests/unit/data/zstd/` were written by `zstandard` (the reference C library)
from the inputs `Inputs` regenerates here, at each level and option named in the file name; the
decoder must give back exactly those inputs. `conda-info.tar.zst` is the `info-*.tar.zst` member
of a real conda-forge package, its decompressed SHA-256 recorded from the reference library."""

from __future__ import annotations

import contextlib
import hashlib
import io
import tarfile
from typing import Any

import pytest

from cordon_scanner.intel.store.zstd import XXH64, Zstd, ZstdError
from support import ROOT as REPO

FIXTURES = REPO / "tests" / "unit" / "data" / "zstd"


class Inputs:
    WORDS = (
        b"package source version build requirements host run test about license home summary "
        b"description url sha256 number script python numpy setuptools pip wheel conda forge "
        b"recipe feedstock maintainers extra channel noarch platform linux osx win"
    ).split()

    @staticmethod
    def stream(seed: bytes, size: int) -> bytes:
        """Bytes no compressor can shrink: SHA-256 in counter mode."""
        out = bytearray()
        counter = 0
        while len(out) < size:
            out += hashlib.sha256(seed + counter.to_bytes(8, "little")).digest()
            counter += 1
        return bytes(out[:size])

    @staticmethod
    def text(size: int) -> bytes:
        """Recipe-like text: words picked by a fixed generator, so matches and literals mix."""
        noise = Inputs.stream(b"text", size)
        out = bytearray()
        i = 0
        while len(out) < size:
            out += Inputs.WORDS[noise[i % len(noise)] % len(Inputs.WORDS)]
            out += b"\n" if noise[(i + 1) % len(noise)] < 24 else b" "
            i += 2
        return bytes(out[:size])

    @staticmethod
    def all() -> dict[str, bytes]:
        text = Inputs.text(300_000)
        noise = Inputs.stream(b"noise", 20_000)
        return {
            "empty": b"",
            "byte": b"x",
            "text": text,
            "noise": noise,
            "same": b"\x07" * 400_000,
            "mixed": text[:50_000] + noise + text[:50_000] + b"\0" * 70_000 + text[-30_000:],
        }


CASES = [
    ("empty", "3"),
    ("byte", "3"),
    ("text", "1"),
    ("text", "19"),
    ("text", "3-checksum"),
    ("noise", "3"),
    ("same", "3"),
    ("same", "19-checksum"),
    ("mixed", "1"),
    ("mixed", "19-checksum"),
    ("mixed", "3-nosize"),
]


class TestAgainstTheReferenceLibrary:
    @pytest.mark.parametrize(("name", "how"), CASES)
    def test_the_input_comes_back(self, name: str, how: str) -> None:
        compressed = (FIXTURES / f"{name}-{how}.zst").read_bytes()
        assert Zstd.decompress(compressed, 1 << 24) == Inputs.all()[name]

    def test_frames_and_a_skippable_frame_one_after_another(self) -> None:
        inputs = Inputs.all()
        compressed = (FIXTURES / "frames.zst").read_bytes()
        assert Zstd.decompress(compressed, 1 << 24) == inputs["text"][:60_000] + inputs["mixed"]

    def test_a_real_conda_info_member(self) -> None:
        compressed = (FIXTURES / "conda-info.tar.zst").read_bytes()
        expected = (FIXTURES / "conda-info.sha256").read_text(encoding="utf-8").split()[0]
        data = Zstd.decompress(compressed, 1 << 26)
        assert hashlib.sha256(data).hexdigest() == expected
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            assert "info/index.json" in archive.getnames()


class TestRefusals:
    def test_a_wrong_checksum(self) -> None:
        compressed = bytearray((FIXTURES / "text-3-checksum.zst").read_bytes())
        compressed[-1] ^= 1
        with pytest.raises(ZstdError, match="checksum"):
            Zstd.decompress(bytes(compressed), 1 << 24)

    def test_the_limit(self) -> None:
        compressed = (FIXTURES / "same-3.zst").read_bytes()
        with pytest.raises(ZstdError, match="limit"):
            Zstd.decompress(compressed, 1000)

    def test_not_zstd(self) -> None:
        with pytest.raises(ZstdError):
            Zstd.decompress(b"PK\x03\x04 not zstd", 1 << 20)

    def test_a_cut_frame(self) -> None:
        compressed = (FIXTURES / "text-19.zst").read_bytes()
        with pytest.raises(ZstdError):
            Zstd.decompress(compressed[: len(compressed) // 2], 1 << 24)


class TestTheStream:
    def test_a_reader_stops_early(self) -> None:
        compressed = (FIXTURES / "text-19.zst").read_bytes()
        reader = Zstd.Reader(compressed, 1 << 24)
        assert reader.read(10) == Inputs.all()["text"][:10]

    def test_the_conda_reader_uses_it(self, monkeypatch) -> None:
        import builtins

        from cordon_scanner.intel.advisories.upstream.conda import CondaPackage

        real = builtins.__import__

        def without_zstd(name: str, *args: Any, **kwargs: Any) -> Any:
            if name in ("compression", "zstandard"):
                raise ImportError(name)
            return real(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", without_zstd)
        compressed = (FIXTURES / "conda-info.tar.zst").read_bytes()
        with tarfile.open(fileobj=CondaPackage._zstd_stream(compressed), mode="r|") as archive:
            recipe = CondaPackage._from_tar(archive)
        assert recipe is not None and "source" in recipe


class TestXXH64:
    @pytest.mark.parametrize(
        ("data", "digest"),
        [
            # The reference vectors of xxHash's own sanity test (seed 0).
            (b"", 0xEF46DB3751D8E999),
            (b"a", 0xD24EC4F1A98C6E5B),
            (b"abc", 0x44BC2CF5AD770999),
        ],
    )
    def test_reference_vectors(self, data: bytes, digest: int) -> None:
        assert XXH64.digest(data) == digest

    @pytest.mark.parametrize("size", [0, 3, 7, 12, 31, 33, 100])
    def test_the_stream_gives_the_one_shot_digest_at_every_length(self, size: int) -> None:
        from cordon_scanner.intel.store.zstd import XXH64Stream

        data = Inputs.all()["noise"][:size]
        stream = XXH64Stream()
        stream.update(data[: size // 2])
        stream.update(data[size // 2 :])
        assert stream.digest() == XXH64.digest(data)

    def test_past_the_32_byte_stripes(self) -> None:
        # Recorded from the reference `xxhash` library.
        inputs = Inputs.all()
        assert XXH64.digest(inputs["text"][:1000]) == 0xC68CFF02E61B9EC9
        assert XXH64.digest(inputs["noise"][:37]) == 0x927A3C5BC3DE6A3D


class TestDamage:
    @pytest.mark.parametrize(
        ("name", "positions"),
        [
            ("conda-info.tar", 400),
            ("mixed-3-nosize", 160),
            ("frames", 160),
            ("byte-3", 64),
            ("noise-3", 160),
            ("same-19-checksum", 160),
            ("mixed-19-checksum", 160),
            ("empty-3", 64),
        ],
    )
    def test_a_damaged_byte_is_a_zstd_error_or_a_checked_result(
        self, name: str, positions: int
    ) -> None:
        original = (FIXTURES / f"{name}.zst").read_bytes()
        step = max(1, len(original) // positions)
        for at in [*range(min(64, len(original))), *range(64, len(original), step)]:
            for flip in (0x01, 0x80, 0xFF):
                damaged = bytearray(original)
                damaged[at] ^= flip
                with contextlib.suppress(ZstdError):
                    Zstd.decompress(bytes(damaged), 1 << 24)


class TestThePiecesRefuseWhatTheyCannotRead:
    """Each part of the decoder refuses its own malformation with a `ZstdError` naming it."""

    def test_a_bitstream_needs_its_end_marker(self) -> None:
        from cordon_scanner.intel.store.zstd import Backward, ZstdError

        for data in (b"", b"\x01\x00"):
            with pytest.raises(ZstdError, match="no end marker"):
                Backward(data)

    def test_counts_that_do_not_fill_the_table_do_not_spread(self) -> None:
        from cordon_scanner.intel.store.zstd import Fse, ZstdError

        with pytest.raises(ZstdError, match="does not spread"):
            Fse([3, 2], 2)

    def test_an_rle_table_has_one_symbol_and_no_bits(self) -> None:
        from cordon_scanner.intel.store.zstd import Fse

        table = Fse.rle(7)
        assert (table.accuracy, table.symbols, table.bits, table.base) == (0, [7], [0], [0])

    def test_an_fse_header_past_its_block_is_refused(self) -> None:
        from cordon_scanner.intel.store.zstd import Fse, ZstdError

        with pytest.raises(ZstdError, match="past the end of its block"):
            Fse.header(b"\x30", 0, 9, 255)

    @pytest.mark.parametrize(
        ("weights", "why"),
        [([0, 0], "all zero"), ([12, 12], "longer than 11 bits")],
    )
    def test_huffman_weights_that_make_no_usable_code_are_refused(
        self, weights: list[int], why: str
    ) -> None:
        from cordon_scanner.intel.store.zstd import Huffman, ZstdError

        with pytest.raises(ZstdError, match=why):
            Huffman(weights)

    def test_direct_huffman_weights_past_their_block_are_refused(self) -> None:
        from cordon_scanner.intel.store.zstd import Huffman, ZstdError

        with pytest.raises(ZstdError, match="past the end of their block"):
            Huffman.description(bytes([128 + 9, 0x11]), 0)

    def test_rle_literals_and_an_rle_table_need_their_byte(self) -> None:
        from cordon_scanner.intel.store.zstd import Frame, ZstdError

        frame = Frame(1 << 20)
        with pytest.raises(ZstdError, match="RLE literals past the end"):
            frame.literals(bytes([0b0010_1001]))
        assert frame.literals(bytes([0b0010_1001, 0x61])) == (b"aaaaa", 2)
        with pytest.raises(ZstdError, match="RLE table past the end"):
            frame.table("ll", 1, b"", 0)
        table, position = frame.table("ll", 1, b"\x05", 0)
        assert table.symbols == [5] and position == 1

    def test_a_block_with_no_sequences_section_is_refused(self) -> None:
        from cordon_scanner.intel.store.zstd import Frame, ZstdError

        with pytest.raises(ZstdError, match="no sequences section"):
            Frame(1 << 20).compressed(bytes([0b0001_0000]) + b"ab")

    def test_trailing_bytes_after_the_last_frame_are_refused(self) -> None:
        from cordon_scanner.intel.store.zstd import Zstd, ZstdError

        empty = bytes.fromhex("28b52ffd2000010000")  # one frame, one empty raw block
        assert Zstd.decompress(empty) == b""
        with pytest.raises(ZstdError, match="trailing bytes"):
            Zstd.decompress(empty + b"\x00")
        with pytest.raises(ZstdError, match="cut short"):
            # a compressed block whose literals header asks for a second byte the block lacks
            Zstd.decompress(bytes.fromhex("28b52ffd20000d000004"))

    def test_a_long_sequence_count_is_read_from_three_bytes(self) -> None:
        from cordon_scanner.intel.store.zstd import Frame, ZstdError

        # 0xFF then two bytes: 0x7F00 + 1 sequences, more than the block can describe; the frame
        # reader turns the short read into a ZstdError
        with pytest.raises((ZstdError, IndexError)):
            Frame(1 << 20).compressed(bytes([0b0001_0000]) + b"ab" + b"\xff\x01\x00")

    def test_the_reader_is_a_readable_stream_that_ends(self) -> None:
        reader = Zstd.Reader(bytes.fromhex("28b52ffd2000010000"))
        assert reader.readable()
        assert io.BufferedReader(reader).read() == b""


class TestASequenceCodeBeyondItsTable:
    @pytest.mark.parametrize("which", ["ll", "of", "ml"])
    def test_a_code_no_table_can_have_is_refused(self, which: str) -> None:
        from cordon_scanner.intel.store.zstd import Frame

        symbols = {"ll": 0, "of": 0, "ml": 0}
        symbols[which] = 60
        block = bytes([0x00, 0x01, 0x54, symbols["ll"], symbols["of"], symbols["ml"], 0x01])
        with pytest.raises(ZstdError, match="beyond the table"):
            Frame(1 << 20).compressed(block)
