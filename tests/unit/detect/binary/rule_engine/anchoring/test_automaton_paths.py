"""The anchor matcher's every path: why the native extension is or is not used (turned off, not built, from
another build, missing a function), the native side's answers taken back in the Python reading's shape (here
from a stand-in that answers as the extension does), and the Python text comparisons for each mode -- as is,
case-folded, wide, and xored."""

from __future__ import annotations

import sys
import types
from array import array

import pytest

from cordon_scanner.detect.binary.rule_engine.anchoring import automaton
from cordon_scanner.detect.binary.rule_engine.anchoring.automaton import (
    Automaton,
    Compare,
    HexFind,
    Native,
    TextCheck,
    TextFind,
)
from cordon_scanner.detect.binary.rule_engine.pattern import Bytes, Op

MODULE = "cordon_scanner._native._anchors"


class StandIn:
    """Helpers for test_automaton_paths.py: a module answering as the native extension does, in Python."""

    class Automaton:
        def __init__(self, needles: list[bytes], fold: bool = False) -> None:
            self.needles, self.fold, self.nbytes = needles, fold, 64

        def _view(self, data: bytes) -> bytes:
            return data.lower() if self.fold else data

        def present(self, data: bytes) -> list[int]:
            view = self._view(data)
            return [k for k, n in enumerate(self.needles) if n in view]

        def positions(self, data: bytes, ids: list[int], cap: int) -> dict[int, bytes | None]:
            view, out = self._view(data), {}
            for k in ids:
                found = automaton.Automaton.occurrences(view, self.needles[k], cap)
                out[k] = None if found is None else array("q", found).tobytes()
            return out

    @staticmethod
    def check_text(data: bytes, offsets: bytes, text: bytes, mode: int) -> bytes:
        places = memoryview(offsets).cast("q")
        return array("q", [TextCheck.at(data, q, text, mode) for q in places]).tobytes()

    @staticmethod
    def module(**overrides: object) -> types.ModuleType:
        module = types.ModuleType(MODULE)
        module.ABI = Native.ABI  # type: ignore[attr-defined]
        module.Automaton = StandIn.Automaton  # type: ignore[attr-defined]
        module.check_text = StandIn.check_text  # type: ignore[attr-defined]
        module.text_hits = lambda *a: (b"", b"")  # type: ignore[attr-defined]
        module.hex_hits = lambda *a: (b"", b"")  # type: ignore[attr-defined]
        for name, value in overrides.items():
            setattr(module, name, value)
        return module

    @staticmethod
    def installed(monkeypatch: pytest.MonkeyPatch, module: types.ModuleType) -> None:
        """`module` as the built extension: in `sys.modules`, and as the package's attribute, which
        `from cordon_scanner._native import _anchors` reads first once a real build was imported."""
        import cordon_scanner._native as package

        monkeypatch.setitem(sys.modules, MODULE, module)
        monkeypatch.setattr(package, "_anchors", module, raising=False)

    @staticmethod
    def use(monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(Automaton, "MODULE", StandIn.module())
        monkeypatch.setattr(Automaton, "NATIVE", True)


class TestWhichMatcherRuns:
    def test_the_native_one_can_be_turned_off(self, monkeypatch) -> None:
        monkeypatch.setenv("CORDON_NO_NATIVE", "1")
        assert Native.load()[2] == "off"

    def test_an_extension_from_another_build_is_not_used(self, monkeypatch) -> None:
        monkeypatch.delenv("CORDON_NO_NATIVE", raising=False)
        StandIn.installed(monkeypatch, StandIn.module(ABI=Native.ABI + 1))
        module, why, case = Native.load()
        assert module is None and case == "stale" and "ABI" in why

    def test_an_extension_missing_a_function_is_not_used(self, monkeypatch) -> None:
        monkeypatch.delenv("CORDON_NO_NATIVE", raising=False)
        broken = StandIn.module()
        del broken.hex_hits
        StandIn.installed(monkeypatch, broken)
        module, why, case = Native.load()
        assert module is None and case == "stale" and "hex_hits" in why

    def test_a_current_extension_is_used(self, monkeypatch) -> None:
        monkeypatch.delenv("CORDON_NO_NATIVE", raising=False)
        current = StandIn.module()
        StandIn.installed(monkeypatch, current)
        assert Native.load() == (current, "native", "native")

    def test_the_status_names_the_native_binary_by_its_digest(self, monkeypatch, tmp_path) -> None:
        binary = tmp_path / "_anchors.so"
        binary.write_bytes(b"\x7fELF")
        monkeypatch.setattr(Automaton, "MODULE", StandIn.module(__file__=str(binary)))
        Automaton.digest.cache_clear()
        try:
            assert Automaton.status().startswith("native anchor matcher (sha256 ")
            Automaton.digest.cache_clear()
            monkeypatch.setattr(Automaton, "MODULE", StandIn.module())
            assert Automaton.digest() == "unreadable"
        finally:
            Automaton.digest.cache_clear()


class TestTheNativeAnswers:
    NEEDLES = [b"", b"ab", b"cd", b"zz"] + [bytes([65 + i]) * 3 for i in range(12)]

    def test_present_and_positions_read_as_the_python_ones(self, monkeypatch) -> None:
        data = b"xxabyycdab"
        python = Automaton(self.NEEDLES, native=False)
        StandIn.use(monkeypatch)
        native = Automaton(self.NEEDLES, native=True)
        assert native.native and native.nbytes == 64
        assert native.present(data) == python.present(data)
        wanted = [0, 1, 2, 3]
        assert native.positions(data, wanted, 100) == python.positions(data, wanted, 100)
        packed = native.packed(data, wanted, 100)
        assert {k: None if v is None else list(v) for k, v in packed.items()} == python.positions(
            data, wanted, 100
        )

    def test_positions_past_the_cap_are_none_on_both_sides(self, monkeypatch) -> None:
        StandIn.use(monkeypatch)
        native = Automaton(self.NEEDLES, native=True)
        assert native.positions(b"abababab", [0, 1], 2) == {0: None, 1: None}
        assert native.packed(b"abababab", [0, 1], 2) == {0: None, 1: None}

    def test_text_lengths_are_read_natively_when_the_extension_is_in_use(self, monkeypatch) -> None:
        StandIn.use(monkeypatch)
        data, mode = b"..Hello..", TextCheck.ASCII | TextCheck.NOCASE
        assert TextCheck.lengths(data, [2, 3], b"hello", mode) == [5, 0]


class TestThePythonComparisons:
    WIDE = b"h\0e\0l\0l\0o\0"

    @pytest.mark.parametrize(
        ("data", "flags", "length"),
        [
            (b"HELLO", {"nocase": 1, "ascii": 1}, 5),
            (b"H\0E\0L\0L\0O\0", {"nocase": 1, "wide": 1}, 10),
            (WIDE, {"wide": 1}, 10),
            (bytes(b ^ 0x21 for b in b"hello"), {"xor": 1}, 5),
            (bytes(b ^ 0x21 for b in WIDE), {"xor": 1, "wide": 1}, 10),
            (b"help!", {"xor": 1, "wide": 1}, 0),
        ],
    )
    def test_each_mode_finds_its_spelling(self, data: bytes, flags: dict, length: int) -> None:
        assert TextCheck.at(data, 0, b"hello", TextCheck.mode(flags)) == length

    def test_an_offset_outside_the_data_matches_nothing(self) -> None:
        assert TextCheck.at(b"hello", -1, b"hello", TextCheck.ASCII) == 0
        assert TextCheck.at(b"hello", 5, b"hello", TextCheck.ASCII) == 0

    def test_too_little_data_left_matches_nothing(self) -> None:
        assert Compare.same(b"hell", 0, b"hello", None) == 0
        assert Compare.same_wide(b"h\0e\0", 0, b"hello", None) == 0
        assert Compare.same_wide(b"hxexlxlxox", 0, b"hello", None) == 0
        assert Compare.same_wide(self.WIDE, 0, b"HELLO", Bytes.LOWER) == 10
        assert Compare.xored(b"hel", 0, b"hello") == 0
        assert Compare.xored_wide(b"h\0", 0, b"hello") == 0

    def test_a_whole_word_is_bounded_by_no_letter_or_digit(self) -> None:
        assert Compare.whole(b" hello ", 1, 5, False)
        assert not Compare.whole(b"xhello ", 1, 5, False)
        assert not Compare.whole(b" hellox", 1, 5, False)
        wide = b"x\0" + self.WIDE + b"y\0"
        assert not Compare.whole(wide, 2, 10, True)
        assert not Compare.whole(b" \0" + self.WIDE + b"y\0", 2, 10, True)
        assert Compare.whole(b" \0" + self.WIDE + b" \0", 2, 10, True)


class TestTheWholeFinds:
    @staticmethod
    def search(**fields: object) -> types.SimpleNamespace:
        part = types.SimpleNamespace(
            text=None, fits=True, heavy=False, chain=False,
            forward=[(Op.BYTE, 0x41), (Op.DONE,)], backward=[(Op.DONE,)],
        )  # fmt: skip
        base = {
            "parts": [part],
            "flags": {"plain": 1},
            "zeros": False,
            "folds": False,
            "hex_layouts": None,
        }
        return types.SimpleNamespace(**{**base, **fields})

    @staticmethod
    def hits_module(answer: object) -> types.ModuleType:
        def found(*args: object) -> tuple[bytes, bytes]:
            if isinstance(answer, BaseException):
                raise answer
            return array("q", [3]).tobytes(), array("q", [2]).tobytes()

        return StandIn.module(text_hits=found, hex_hits=found)

    def test_a_text_find_is_native_only_for_one_plain_text_part(self, monkeypatch) -> None:
        text = types.SimpleNamespace(text=b"ab", fits=True)
        monkeypatch.setattr(Automaton, "NATIVE", False)
        assert not TextFind.usable(self.search(parts=[text], flags={}))
        StandIn.use(monkeypatch)
        assert TextFind.usable(self.search(parts=[text], flags={}))
        assert not TextFind.usable(self.search(parts=[text, text], flags={}))
        assert not TextFind.usable(self.search(parts=[text], flags={"base64": 1}))

    def test_a_text_finds_matches_come_back_as_hits(self, monkeypatch) -> None:
        monkeypatch.setattr(Automaton, "MODULE", self.hits_module(None))
        search = self.search(
            parts=[types.SimpleNamespace(text=b"ab", fits=True)], flags={"fullword": 1, "greedy": 1}
        )
        hits = TextFind.hits(search, b"..ab", [], None, 10)
        assert list(hits.starts) == [3] and list(hits.lengths) == [2]

    def test_a_text_find_out_of_time_raises_the_deadlines_error(self, monkeypatch) -> None:
        monkeypatch.setattr(Automaton, "MODULE", self.hits_module(TimeoutError()))
        search = self.search(parts=[types.SimpleNamespace(text=b"ab", fits=True)], flags={})
        with pytest.raises(TimeoutError):
            TextFind.hits(search, b"..ab", [], 1, 10, 0.0)

    def test_a_hex_layout_is_encoded_once_only_for_a_plain_run(self, monkeypatch) -> None:
        monkeypatch.setattr(Automaton, "NATIVE", False)
        assert HexFind.layouts(self.search()) is None
        StandIn.use(monkeypatch)
        search = self.search()
        forward, backward = HexFind.layouts(search) or (b"", b"")
        assert list(memoryview(forward).cast("q")) == [Op.BYTE, 0x41, 0, Op.DONE, 0, 0]
        assert HexFind.layouts(search) == (forward, backward)
        assert HexFind.layouts(self.search(flags={})) is None
        forked = self.search()
        forked.parts[0].forward = [(Op.FORK, 1)]
        assert HexFind.layouts(forked) is None

    def test_a_hex_finds_anchors_are_read_once_and_its_matches_returned(self, monkeypatch) -> None:
        monkeypatch.setattr(Automaton, "MODULE", self.hits_module(None))
        StandIn.use(monkeypatch)
        monkeypatch.setattr(Automaton, "MODULE", self.hits_module(None))
        search = self.search(flags={"plain": 1, "fullword": 1})
        HexFind.layouts(search)
        search.needles = [(b"AB", 2, [(0, None, (0, 1, None, 4))])]
        search.kept = lambda seen, fold, needle: None
        search.occurrences = lambda data, needle, budget: [1]
        search.budget = lambda seen: 100
        seen: dict[bytes, list[int]] = {}
        hits = HexFind.hits(search, b".AB", seen, None, 10, None)
        assert seen == {b"AB": [1]} and list(hits.starts) == [3]
        monkeypatch.setattr(Automaton, "MODULE", self.hits_module(TimeoutError()))
        with pytest.raises(TimeoutError):
            HexFind.hits(search, b".AB", seen, 0, 10, 0.0)
