"""The RAR 5 decoder's paths one by one: header fields, canonical codes longer than the quick table, table
run codes, distances and lengths with extra bits, repeats, the four filters and every refusal. Streams are
written here from inert bytes by an encoder that follows the format's own rules."""

from __future__ import annotations

import struct
import types
import zlib

import pytest

from cordon_scanner.foundation.errors import ArchiveError
from cordon_scanner.foundation.limits import DEFAULT_LIMITS
from cordon_scanner.sources import rar
from cordon_scanner.sources.archive import ArchiveReader
from cordon_scanner.sources.base import Rejection


class Bits:
    """A most-significant-bit-first bit writer."""

    def __init__(self) -> None:
        self.bits: list[int] = []

    def put(self, value: int, count: int) -> None:
        self.bits.extend((value >> (count - 1 - i)) & 1 for i in range(count))

    def data(self) -> bytes:
        padded = self.bits + [0] * (-len(self.bits) % 8)
        return bytes(
            int("".join(map(str, padded[i : i + 8])), 2)
            for i in range(0, len(padded), 8)
        )


class Enc:
    """Tables, symbols and blocks for the decoder, with every alphabet kept small and explicit."""

    LIT, DIST, LOW, REP = 306, 64, 16, 44

    @staticmethod
    def codes(lengths: list[int]) -> dict[int, tuple[int, int]]:
        """Canonical codes: by length, then by symbol."""
        out, code = {}, 0
        for length in range(1, 16):
            for symbol, n in enumerate(lengths):
                if n == length:
                    out[symbol] = (code, length)
                    code += 1
            code <<= 1
        return out

    @staticmethod
    def alphabet(given: dict[int, int] | None, size: int, every: int) -> list[int]:
        """`given` symbol -> length, or every symbol at `every` bits when nothing is given."""
        if given is None:
            return [every] * size
        return [given.get(s, 0) for s in range(size)]

    @staticmethod
    def lengths20(w: Bits, lengths: list[int]) -> None:
        """The twenty code lengths of the table code: a run of zeros is the 15 form, a 15 is `15, 0`."""
        i = 0
        while i < 20:
            n = lengths[i]
            if n == 0:
                run = 1
                while i + run < 20 and lengths[i + run] == 0 and run < 17:
                    run += 1
                if run >= 3:
                    w.put(15, 4)
                    w.put(run - 2, 4)
                    i += run
                    continue
            if n == 15:
                w.put(15, 4)
                w.put(0, 4)
            else:
                w.put(n, 4)
            i += 1

    @staticmethod
    def table(
        w: Bits, table: list[int], bc: dict[int, tuple[int, int]], *, runs: bool
    ) -> None:
        """The 436 code lengths, with the run symbols 16..19 when `runs`."""
        i = 0
        while i < len(table):
            n = table[i]
            same = 1
            while i + same < len(table) and table[i + same] == n:
                same += 1
            if runs and n == 0 and same >= 11:
                k = min(same, 138)
                w.put(*bc[19])
                w.put(k - 11, 7)
                i += k
            elif runs and n == 0 and same >= 3:
                k = min(same, 10)
                w.put(*bc[18])
                w.put(k - 3, 3)
                i += k
            else:
                w.put(*bc[n])
                i += 1
                rest = same - 1
                if runs and n and rest >= 3:
                    k = min(rest, 138)
                    if k >= 11:
                        w.put(*bc[17])
                        w.put(k - 11, 7)
                    else:
                        w.put(*bc[16])
                        w.put(k - 3, 3)
                    i += k

    @staticmethod
    def pack(
        w: Bits, *, last: bool = True, tables: bool = True, count: int = 2
    ) -> bytes:
        payload = w.data()
        bitsize = (len(w.bits) - 1) % 8 + 1
        size = len(payload)
        flags = (
            (0x80 if tables else 0)
            | (0x40 if last else 0)
            | (bitsize - 1)
            | ((count - 1) << 3)
        )
        check = (0x5A ^ flags ^ size ^ (size >> 8) ^ (size >> 16)) & 0xFF
        return bytes([flags, check]) + size.to_bytes(count, "little") + payload

    @staticmethod
    def length_code(length: int) -> tuple[int, int, int]:
        """(slot, extra bits, their count) for a coded length, the decoder's reading in reverse."""
        v = length - 2
        if v < 8:
            return v, 0, 0
        lbits = v.bit_length() - 3
        low = (v >> lbits) & 3
        return 4 * (lbits + 1) + low, v - ((4 | low) << lbits), lbits

    @staticmethod
    def stream(
        ops: list[tuple],
        *,
        lit: dict[int, int] | None = None,
        bc: list[int] | None = None,
        runs: bool = True,
        last: bool = True,
        count: int = 2,
    ) -> bytes:
        """One block with tables. Ops: ("lit", byte), ("match", coded length, distance),
        ("last",), ("old", index, coded length), ("filter", start, length, kind, channels).
        """
        ld = Enc.alphabet(lit, Enc.LIT, 9)
        dd = Enc.alphabet(None, Enc.DIST, 6)
        ldd = Enc.alphabet(None, Enc.LOW, 4)
        rd = Enc.alphabet(None, Enc.REP, 6)
        bc_lengths = bc or [5] * 20
        bcc = Enc.codes(bc_lengths)
        lc, dc, lowc, rc = Enc.codes(ld), Enc.codes(dd), Enc.codes(ldd), Enc.codes(rd)
        w = Bits()
        Enc.lengths20(w, bc_lengths)
        Enc.table(w, ld + dd + ldd + rd, bcc, runs=runs)
        for op in ops:
            if op[0] == "lit":
                w.put(*lc[op[1]])
            elif op[0] == "match":
                slot, extra, nbits = Enc.length_code(op[1])
                w.put(*lc[262 + slot])
                w.put(extra, nbits)
                Enc.distance(w, dc, lowc, op[2])
            elif op[0] == "last":
                w.put(*lc[257])
            elif op[0] == "old":
                w.put(*lc[258 + op[1]])
                slot, extra, nbits = Enc.length_code(op[2])
                w.put(*rc[slot])
                w.put(extra, nbits)
            else:
                _, start, length, kind, channels = op
                w.put(*lc[256])
                for value in (start, length):
                    n = max(1, (value.bit_length() + 7) // 8)
                    w.put(n - 1, 2)
                    for i in range(n):
                        w.put((value >> (8 * i)) & 0xFF, 8)
                w.put(kind, 3)
                if kind == 0:
                    w.put(channels - 1, 5)
        return Enc.pack(w, last=last, count=count)

    @staticmethod
    def distance(w: Bits, dc: dict, lowc: dict, distance: int) -> None:
        v = distance - 1
        if v < 4:
            w.put(*dc[v])
            return
        dbits = v.bit_length() - 2
        low = (v >> dbits) & 1
        rest = v - ((2 | low) << dbits)
        w.put(*dc[2 * (dbits + 1) + low])
        if dbits < 4:
            w.put(rest, dbits)
            return
        if dbits > 4:
            w.put(rest >> 4, dbits - 4)
        w.put(*lowc[rest & 0xF])


def decode(packed: bytes, size: int, budget: int = 1 << 24) -> bytes:
    return rar._Unpack(budget).run(packed, size)


def lits(text: bytes) -> list[tuple]:
    return [("lit", b) for b in text]


class TestHeaderFields:
    def test_a_header_cut_before_its_crc_is_refused(self) -> None:
        with pytest.raises(rar._Fail, match="past the archive's end"):
            rar._Header(b"\x00\x00", 0)

    def test_a_number_cut_by_the_archive_end_is_refused(self) -> None:
        with pytest.raises(rar._Fail, match="number past the archive's end"):
            rar._Header.vint(b"\x80", 0)

    def test_a_number_longer_than_ten_bytes_is_refused(self) -> None:
        with pytest.raises(rar._Fail, match="longer than ten bytes"):
            rar._Header.vint(b"\x80" * 11, 0)

    def test_a_number_is_read_with_seven_bits_a_byte(self) -> None:
        assert rar._Header.vint(b"\xac\x02", 0) == (300, 2)

    @staticmethod
    def sealed(body: bytes, tail: bytes = b"") -> bytes:
        sized = bytes([len(body)]) + body
        return struct.pack("<I", zlib.crc32(sized)) + sized + tail

    def test_a_field_past_its_header_s_end_is_refused(self) -> None:
        data = self.sealed(
            b"\x02\x80", tail=b"\x00\x00"
        )  # the flags number runs on past the header
        with pytest.raises(rar._Fail, match="field past its header's end"):
            rar._Header(data, 0)

    def test_taking_more_than_the_header_holds_is_refused(self) -> None:
        header = rar._Header(self.sealed(b"\x02\x00"), 0)
        assert header.take(0) == b""
        with pytest.raises(rar._Fail, match="field past its header's end"):
            header.take(9)
        with pytest.raises(rar._Fail, match="field past its header's end"):
            header.take(-1)

    def test_a_header_with_a_size_of_zero_is_refused(self) -> None:
        with pytest.raises(rar._Fail, match="CRC does not hold"):
            rar._Header(struct.pack("<I", zlib.crc32(b"\x00")) + b"\x00", 0)

    def test_the_extra_area_s_records_are_read(self) -> None:
        # type 2, flags 1 (an extra area), extra size 7; the records: size 2 kind 7 "x", size 3 kind 9 "yz"
        header = rar._Header(
            self.sealed(b"\x02\x01\x07" + b"\x02\x07x" + b"\x03\x09yz"), 0
        )
        assert header.extras() == [(7, b"x"), (9, b"yz")]

    def test_an_extra_record_longer_than_the_header_is_refused(self) -> None:
        header = rar._Header(self.sealed(b"\x02\x01\x03" + b"\x09\x07x"), 0)
        with pytest.raises(rar._Fail, match="extra record past its header"):
            header.extras()

    def test_an_extra_record_of_size_zero_is_refused(self) -> None:
        header = rar._Header(self.sealed(b"\x02\x01\x03" + b"\x00\x07x"), 0)
        with pytest.raises(rar._Fail, match="extra record past its header"):
            header.extras()


class TestBitsAndCodes:
    def test_no_bits_are_zero_and_wide_reads_join_two_halves(self) -> None:
        bits = rar._Bits(b"\x12\x34\x56\x78\x9a")
        assert bits.bits(0) == 0 and bits.pos == 0
        assert bits.bits(32) == 0x12345678 and bits.pos == 32

    def test_a_code_longer_than_the_quick_table_is_decoded(self) -> None:
        """Three 2-bit codes and two 12-bit ones: the long ones are found by the walk."""
        lit = {97: 2, 98: 2, 99: 2, 100: 12, 101: 12}
        ops = lits(b"abcdeabcde")
        assert decode(Enc.stream(ops, lit=lit), 10) == b"abcdeabcde"

    def test_a_code_no_table_holds_is_refused(self) -> None:
        huffman = rar._Huffman([2, 2, 2, 12, 12])
        bits = rar._Bits(b"\xff\xff\xff\xff")
        with pytest.raises(rar._Fail, match="a code no table holds"):
            huffman.decode(bits)

    def test_the_longest_codes_are_decoded_too(self) -> None:
        lengths = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 15]
        codes = Enc.codes(lengths)
        w = Bits()
        order = [15, 14, 11, 0]
        for symbol in order:
            w.put(*codes[symbol])
        huffman = rar._Huffman(lengths)
        bits = rar._Bits(w.data())
        assert [huffman.decode(bits) for _ in order] == order


class TestTables:
    def test_runs_of_zeros_and_of_one_length_are_expanded(self) -> None:
        """The default alphabets are written with all four run symbols (16 to 19)."""
        assert decode(Enc.stream(lits(b"hello"), runs=True), 5) == b"hello"

    def test_the_same_tables_written_without_runs_decode_alike(self) -> None:
        assert decode(Enc.stream(lits(b"hello"), runs=False), 5) == b"hello"

    def test_a_run_of_zeros_and_a_fifteen_in_the_code_lengths_are_read(self) -> None:
        """Symbols 16 to 19 are not used (a zero run of four), and symbol 8 has a length of 15."""
        bc = [5, 5, 5, 5, 5, 5, 5, 5, 15, 5, 5, 5, 5, 5, 5, 5, 0, 0, 0, 0]
        assert decode(Enc.stream(lits(b"ok"), bc=bc, runs=False), 2) == b"ok"

    def test_a_repeat_with_nothing_before_it_is_refused(self) -> None:
        w = Bits()
        bc = [5] * 20
        Enc.lengths20(w, bc)
        w.put(*Enc.codes(bc)[16])
        w.put(0, 3)
        packed = Enc.pack(w)
        with pytest.raises(rar._Fail, match="repeat with nothing before it"):
            decode(packed, 1)

    def test_a_block_with_no_tables_before_it_is_refused(self) -> None:
        packed = Enc.pack(Bits(), tables=False)
        with pytest.raises(rar._Fail, match="no tables before it"):
            decode(packed + b"\x00\x00", 1)


class TestMatches:
    def test_a_short_distance_is_a_slot_of_its_own(self) -> None:
        assert decode(Enc.stream([*lits(b"ab"), ("match", 4, 2)]), 6) == b"ababab"

    def test_distances_with_extra_bits_copy_from_where_they_say(self) -> None:
        text = bytes(i % 251 for i in range(300))
        for distance in (5, 9, 17, 20, 26, 40, 100, 255):
            expected = text + text[len(text) - distance : len(text) - distance + 3]
            got = decode(
                Enc.stream([*lits(text), ("match", 3, distance)]), len(expected)
            )
            assert got == expected, distance

    def test_a_long_length_reads_its_extra_bits(self) -> None:
        for length in (10, 18, 40, 100, 300):
            expected = b"ab" + (b"ab" * 200)[:length]
            got = decode(
                Enc.stream([*lits(b"ab"), ("match", length, 2)]), len(expected)
            )
            assert got == expected, length

    @staticmethod
    def naive(ops: list[tuple]) -> bytes:
        """The copy rules written out byte by byte: a match is one longer past 256, 8192 and 262144 back."""
        out = bytearray()
        for op in ops:
            if op[0] == "lit":
                out.append(op[1])
                continue
            _, length, distance = op
            for _ in range(
                length + (distance > 0x100) + (distance > 0x2000) + (distance > 0x40000)
            ):
                out.append(out[-distance])
        return bytes(out)

    def test_a_match_over_256_back_is_one_byte_longer_than_coded(self) -> None:
        head = bytes(i % 251 for i in range(400))
        got = decode(Enc.stream([*lits(head), ("match", 2, 300)]), 403)
        assert got == head + head[100:103]

    def test_a_match_over_8192_back_is_two_bytes_longer_than_coded(self) -> None:
        ops = [*lits(bytes(i % 251 for i in range(9000))), ("match", 2, 9000)]
        got = decode(Enc.stream(ops), 9004)
        assert got == self.naive(ops) and len(got) == 9004

    def test_a_match_over_262144_back_is_three_bytes_longer_than_coded(self) -> None:
        """The distance's bits beyond the low four are read as extra bits, then the low symbol."""
        ops = [*lits(b"abcdefg"), *[("match", 4000, 7)] * 70, ("match", 2, 270000)]
        expected = self.naive(ops)
        assert len(expected) == 7 + 4000 * 70 + 5
        assert decode(Enc.stream(ops), len(expected)) == expected

    def test_the_last_length_repeats_at_the_last_distance(self) -> None:
        packed = Enc.stream([*lits(b"abcd"), ("match", 4, 4), ("last",)])
        assert decode(packed, 12) == b"abcdabcdabcd"

    def test_a_repeat_with_nothing_before_it_copies_nothing(self) -> None:
        assert decode(Enc.stream([*lits(b"ab"), ("last",), *lits(b"c")]), 3) == b"abc"

    def test_a_remembered_distance_is_used_again_and_moves_to_the_front(self) -> None:
        ops = [
            *lits(b"abcdefgh"),
            ("match", 2, 8),
            ("match", 2, 3),
            ("old", 1, 2),
            ("old", 0, 3),
        ]
        out = bytearray(b"abcdefgh")
        for length, distance in ((2, 8), (2, 3), (2, 8)):
            out += out[len(out) - distance : len(out) - distance + length]
        # the third copy moved 8 to the front, so the repeat of index 0 is distance 8 again
        out += out[len(out) - 8 : len(out) - 8 + 3]
        assert decode(Enc.stream(ops), len(out)) == bytes(out)

    def test_a_match_that_overlaps_itself_repeats_the_pattern(self) -> None:
        assert (
            decode(Enc.stream([*lits(b"xyz"), ("match", 9, 3)]), 12) == b"xyzxyzxyzxyz"
        )

    def test_a_file_ends_at_its_declared_size_inside_a_match(self) -> None:
        assert decode(Enc.stream([*lits(b"ab"), ("match", 9, 2)]), 5) == b"ababa"

    def test_a_distance_past_what_was_written_is_refused(self) -> None:
        with pytest.raises(rar._Fail, match="distance past what was written"):
            decode(Enc.stream([("lit", 97), ("match", 3, 9)]), 4)

    def test_a_repeat_of_an_unset_distance_is_refused(self) -> None:
        with pytest.raises(rar._Fail, match="distance past what was written"):
            decode(Enc.stream([("lit", 97), ("old", 2, 2)]), 3)


class TestBlocksAndRuns:
    def test_a_block_size_field_of_four_bytes_is_refused(self) -> None:
        with pytest.raises(rar._Fail, match="block size field of four bytes"):
            decode(bytes([0x18, 0, 0, 0, 0, 0]), 1)

    def test_a_block_header_whose_checksum_fails_is_refused(self) -> None:
        with pytest.raises(rar._Fail, match="checksum does not hold"):
            decode(bytes([0x08, 0xFF, 0, 0, 0, 0]), 1)

    def test_a_block_past_the_stream_s_end_is_refused(self) -> None:
        flags, size = 0x08, 0xFFFF
        check = (0x5A ^ flags ^ size ^ (size >> 8)) & 0xFF
        with pytest.raises(rar._Fail, match="block past the stream's end"):
            decode(bytes([flags, check, 0xFF, 0xFF, 0, 0]), 1)

    def test_a_block_with_a_size_of_zero_and_no_tables_is_refused(self) -> None:
        with pytest.raises(rar._Fail, match="no tables before it"):
            decode(bytes([0x00, 0x5A, 0x00, 0x00]), 1)

    def test_an_empty_stream_before_its_declared_size_is_refused(self) -> None:
        with pytest.raises(rar._Fail, match="ends before its declared size"):
            decode(b"", 1)

    def test_a_last_block_before_the_declared_size_is_refused(self) -> None:
        with pytest.raises(rar._Fail, match="last block before the declared size"):
            decode(Enc.stream(lits(b"ab")), 5)

    def test_output_past_the_budget_is_refused_before_a_byte_is_decoded(self) -> None:
        with pytest.raises(rar._Fail, match="past the archive budget"):
            decode(Enc.stream(lits(b"ab")), 100, budget=10)

    def test_a_solid_run_continues_the_same_output(self) -> None:
        unpack = rar._Unpack(1 << 20)
        first = unpack.run(Enc.stream([*lits(b"abc")], last=True), 3)
        second = unpack.run(Enc.stream([("match", 3, 3)]), 3)
        assert (first, second) == (b"abc", b"abc")

    def test_the_deadline_is_read_every_so_many_symbols(self, monkeypatch) -> None:
        """The first look (before the block) is on time; the symbol count then falls due and the
        second look is late."""
        clock = iter([0.0, 10.0, 10.0])
        monkeypatch.setattr(
            rar, "time", types.SimpleNamespace(monotonic=lambda: next(clock))
        )
        monkeypatch.setattr(rar._Unpack, "CHECK_EVERY", 2)
        unpack = rar._Unpack(1 << 20, deadline=5.0)
        unpack.symbols = 1  # the next symbol is the second: the check falls due
        with pytest.raises(ArchiveError, match="time budget"):
            unpack.run(Enc.stream(lits(b"abcd")), 4)


class TestFilters:
    @staticmethod
    def filtered(kind: int, channels: int, stored: bytes) -> bytes:
        ops = [("filter", 0, len(stored), kind, channels), *lits(stored)]
        return decode(Enc.stream(ops), len(stored))

    def test_delta_with_one_channel_subtracts_from_the_one_before(self) -> None:
        assert self.filtered(0, 1, bytes([1, 1, 1, 1])) == bytes([255, 254, 253, 252])

    def test_delta_with_two_channels_keeps_each_apart(self) -> None:
        assert self.filtered(0, 2, bytes([1, 2, 3, 4])) == bytes([255, 253, 253, 249])

    def test_e8_turns_an_absolute_call_back_into_a_relative_one(self) -> None:
        stored = b"\xe8" + struct.pack("<I", 0x100) + b"\x00"
        assert (
            self.filtered(1, 0, stored) == b"\xe8" + struct.pack("<I", 0xFF) + b"\x00"
        )

    def test_e8_leaves_an_e9_alone_and_e8e9_changes_it(self) -> None:
        stored = b"\xe9" + struct.pack("<I", 0x100) + b"\x00"
        assert self.filtered(1, 0, stored) == stored
        assert (
            self.filtered(2, 0, stored) == b"\xe9" + struct.pack("<I", 0xFF) + b"\x00"
        )

    def test_e8_wraps_a_negative_target_into_the_file(self) -> None:
        stored = b"\xe8" + struct.pack("<I", 0xFFFFFFFF) + b"\x00"
        assert (
            self.filtered(1, 0, stored)
            == b"\xe8" + struct.pack("<I", 0x00FFFFFF) + b"\x00"
        )

    def test_e8_leaves_a_far_negative_and_a_far_positive_target_alone(self) -> None:
        far_negative = b"\xe8" + struct.pack("<I", 0xFFFFFFF0) + b"\x00"
        far_positive = b"\xe8" + struct.pack("<I", 0x02000000) + b"\x00"
        assert self.filtered(1, 0, far_negative) == far_negative
        assert self.filtered(1, 0, far_positive) == far_positive

    def test_arm_makes_a_branch_relative_again(self) -> None:
        stored = (
            b"\x00\x00\x00\x00" + bytes([0x10, 0, 0, 0xEB]) + bytes([0x10, 0, 0, 0x00])
        )
        got = self.filtered(3, 0, stored)
        assert got == b"\x00\x00\x00\x00" + bytes([0x0F, 0, 0, 0xEB]) + bytes(
            [0x10, 0, 0, 0x00]
        )

    def test_a_filter_starts_after_what_was_already_written(self) -> None:
        ops = [*lits(b"xy"), ("filter", 0, 2, 0, 1), *lits(bytes([1, 1]))]
        assert decode(Enc.stream(ops), 4) == b"xy" + bytes([255, 254])

    def test_a_filter_of_an_unknown_type_is_refused(self) -> None:
        with pytest.raises(rar._Fail, match="filter of unknown type 5"):
            decode(Enc.stream([("filter", 0, 4, 5, 0), *lits(b"abcd")]), 4)

    def test_a_filter_block_past_four_megabytes_is_refused(self) -> None:
        with pytest.raises(rar._Fail, match="filter block past 4 MB"):
            decode(Enc.stream([("filter", 0, 0x400001, 1, 0), *lits(b"abcd")]), 4)

    def test_a_filter_past_the_decoded_output_is_refused(self) -> None:
        with pytest.raises(rar._Fail, match="filter past the decoded output"):
            decode(Enc.stream([("filter", 0, 10, 1, 0), *lits(b"abcd")]), 4)


class TestTheArchiveAround:
    """The container: the same decoder behind real headers, refusals reaching the caller as the archive's."""

    @staticmethod
    def header(
        kind: int,
        flags: int,
        fields: bytes = b"",
        *,
        data_size: int = 0,
        extra: bytes = b"",
    ) -> bytes:
        body = bytes([kind]) + RarVint.of(
            flags | (0x01 if extra else 0) | (0x02 if data_size else 0)
        )
        if extra:
            body += RarVint.of(len(extra))
        if data_size:
            body += RarVint.of(data_size)
        body += fields + extra
        sized = RarVint.of(len(body)) + body
        return struct.pack("<I", zlib.crc32(sized)) + sized

    def archive(self, *blocks: bytes) -> bytes:
        return (
            rar.MAGIC5
            + self.header(1, 0, RarVint.of(0))
            + b"".join(blocks)
            + self.header(5, 0, RarVint.of(0))
        )

    def file(
        self,
        name: bytes,
        content: bytes,
        *,
        extra: bytes = b"",
        flags: int = 0x04,
        info: int = 0,
    ) -> bytes:
        fields = RarVint.of(flags) + RarVint.of(len(content)) + RarVint.of(0)
        if flags & 0x04:
            fields += struct.pack("<I", zlib.crc32(content))
        fields += RarVint.of(info) + RarVint.of(1) + RarVint.of(len(name)) + name
        return self.header(2, 0, fields, data_size=len(content), extra=extra) + content

    @staticmethod
    def read(data: bytes) -> tuple[dict[str, bytes], list[tuple[str, str]]]:
        result = ArchiveReader.extract(data, path="pkg.rar", limits=DEFAULT_LIMITS)
        return (
            {m.name: bytes(m.data) for m in result.members},
            [(r.name, r.reason) for r in result.rejected],
        )

    def test_a_stored_file_is_read(self) -> None:
        members, rejected = self.read(self.archive(self.file(b"a.txt", b"hello")))
        assert members == {"a.txt": b"hello"} and rejected == []

    def test_a_link_member_is_named_and_never_extracted(self) -> None:
        extra = RarVint.of(2) + RarVint.of(5) + b"x"
        members, rejected = self.read(self.archive(self.file(b"ln", b"", extra=extra)))
        assert members == {} and rejected == [("ln", Rejection.LINK)]

    def test_an_encrypted_file_is_refused(self) -> None:
        extra = RarVint.of(2) + RarVint.of(1) + b"x"
        with pytest.raises(ArchiveError, match="encrypted file"):
            self.read(self.archive(self.file(b"a", b"x", extra=extra)))

    def test_a_multi_volume_archive_is_refused(self) -> None:
        data = (
            rar.MAGIC5
            + self.header(1, 0, RarVint.of(1))
            + self.header(5, 0, RarVint.of(0))
        )
        with pytest.raises(ArchiveError, match="multi-volume"):
            self.read(data)

    def test_a_file_of_a_newer_compression_version_is_refused(self) -> None:
        with pytest.raises(ArchiveError, match="compression version 1"):
            self.read(self.archive(self.file(b"a", b"x", info=1)))

    def test_a_directory_holds_nothing(self) -> None:
        fields = (
            RarVint.of(0x01)
            + RarVint.of(0)
            + RarVint.of(0)
            + RarVint.of(0)
            + RarVint.of(1)
        )
        fields += RarVint.of(1) + b"d"
        members, rejected = self.read(self.archive(self.header(2, 0, fields)))
        assert members == {} and rejected == []

    def test_a_file_of_unknown_size_is_refused(self) -> None:
        fields = (
            RarVint.of(0x08)
            + RarVint.of(0)
            + RarVint.of(0)
            + RarVint.of(0)
            + RarVint.of(1)
        )
        fields += RarVint.of(1) + b"a"
        with pytest.raises(ArchiveError, match="unknown size"):
            self.read(self.archive(self.header(2, 0, fields)))

    def test_a_file_split_across_volumes_is_refused(self) -> None:
        fields = (
            RarVint.of(0x04)
            + RarVint.of(1)
            + RarVint.of(0)
            + struct.pack("<I", zlib.crc32(b"x"))
        )
        fields += RarVint.of(0) + RarVint.of(1) + RarVint.of(1) + b"a"
        block = self.header(2, 0x08, fields, data_size=1) + b"x"
        with pytest.raises(ArchiveError, match="split across volumes"):
            self.read(self.archive(block))

    def test_data_past_the_archive_s_end_is_refused(self) -> None:
        cut = self.file(b"a", b"hello")[:-3]
        with pytest.raises(ArchiveError, match="data past the archive's end"):
            self.read(rar.MAGIC5 + self.header(1, 0, RarVint.of(0)) + cut)

    def test_an_archive_that_does_not_read_names_its_path(self) -> None:
        with pytest.raises(
            ArchiveError, match=r"pkg\.rar: a RAR archive that does not read"
        ):
            self.read(self.archive(self.header(4, 0, RarVint.of(0))))


class RarVint:
    @staticmethod
    def of(value: int) -> bytes:
        out = bytearray()
        while True:
            byte, value = value & 0x7F, value >> 7
            out.append(byte | (0x80 if value else 0))
            if not value:
                return bytes(out)
