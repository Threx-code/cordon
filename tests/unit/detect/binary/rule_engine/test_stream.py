"""rule_engine.anchoring.stream: the streamed hunt gives the matches the whole-list hunt gives.

Both hunts match the same rules over the same data, and every match -- each string's offsets and
lengths, so every count and position a condition reads -- must be the same. The cases attack the
argument the stream rests on as well as random ones:

- chains (counted class repeats of at least `Chain.HEAVY`, open-ended ones read up to the reach),
  over runs of exactly REACH - 1, REACH and REACH + 1 bytes, and chains asking for more than a run
  can read (which match nothing);
- the window smaller than REACH, so anchors fall on, before and after window boundaries;
- multi-part strings with jumps up to the widest (`[n-]`, open-ended) across REACH-sized gaps;
- overlapping strings, one chain given twice, folded (`nocase`) chains;
- MAX_HITS lowered so the hunt stops mid-window.

The number of random cases is CORDON_STREAM_EXAMPLES (300 by default); the proof runs 100,000."""

from __future__ import annotations

import os
import time
from typing import Any, ClassVar

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from cordon_scanner.detect.binary.rule_engine import scan
from cordon_scanner.detect.binary.rule_engine import threads as threads_module
from cordon_scanner.detect.binary.rule_engine.anchoring.stream import Streams
from cordon_scanner.detect.binary.rule_engine.lang import RuleError, Rules
from cordon_scanner.detect.binary.rule_engine.pattern import Op, RunError
from cordon_scanner.detect.binary.rule_engine.threads import REACH, Lanes, Threads

EXAMPLES = int(os.environ.get("CORDON_STREAM_EXAMPLES", "300"))
CHAINS = [
    "/ +\\\\s{40,}/", "/a+[ab]{64,}/", "/a{64,}/", "/[ab]{4000,}/", "/a{4095,}/", "/ {4096,}/",
    "/a+[^a]{16}/", "/[^a]{167,}[0-9]*.{513}[0-9]{1,6}/", "/a{2,}[^a]{4097}/", "/b+a{16,}b/",
]  # fmt: skip
"""Chains of byte-class repeats (each takes the chain matcher), up to and past what a run reads."""
OTHERS = [
    "{ 61 [4095-4097] 62 }", "{ 61 [4096-] 62 }", "{ 61 [0-] 62 }", "{ 61 [1-4094] 62 }", "/ab+/",
    '"ab"', '"aA" nocase', '"ab" wide', "{ 61 ?? 62 }", "/a[b\\\\x00]{1,3}/", '"a" fullword',
]  # fmt: skip
"""Other strings: jumps up to the widest, text, hex, regular expressions."""
LENGTHS = st.sampled_from([1, 2, 15, 16, 17, 64, REACH - 1, REACH, REACH + 1, 2 * REACH])
DATA = st.lists(
    st.tuples(st.sampled_from(list(b"ab \t1\x00A")), LENGTHS), min_size=1, max_size=12
).map(lambda runs: b"".join(bytes([b]) * n for b, n in runs))
WINDOW_SIZES = [1, 97, REACH - 1, REACH, REACH + 1, 3 * REACH]
"""Each its own test of EXAMPLES / 6 cases, so the cases run side by side across the suite's
workers: as one test of EXAMPLES cases it ran on one worker for 148 s (5 Nov)."""


class Both:
    @staticmethod
    def matches(
        source: str, data: bytes, streamed: bool, window: int, monkeypatch: pytest.MonkeyPatch
    ) -> object:
        monkeypatch.setattr(Streams, "ABOVE", -1 if streamed else 1 << 40)
        monkeypatch.setattr(Streams, "WINDOW", window)
        try:
            rules = Rules.compile(source)
        except RuleError:
            return "does not compile"
        try:
            return sorted((m.rule, sorted(m.strings)) for m in rules.match(data))
        except RuleError as exc:
            return f"refused: {exc}"

    @staticmethod
    def agree(
        strings: list[str], data: bytes, window: int, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        body = " ".join(f"$s{i} = {s}" for i, s in enumerate(strings))
        source = f"rule r {{ strings: {body} condition: any of them }}"
        whole = Both.matches(source, data, False, window, monkeypatch)
        assert Both.matches(source, data, True, window, monkeypatch) == whole


class TestTheSameMatches:
    @pytest.mark.parametrize("window", WINDOW_SIZES)
    @settings(
        max_examples=max(1, EXAMPLES // len(WINDOW_SIZES)),
        deadline=None,
        suppress_health_check=list(HealthCheck),
    )
    @given(
        strings=st.lists(
            st.one_of(st.sampled_from(CHAINS), st.sampled_from(OTHERS)), min_size=1, max_size=3
        ),
        twice=st.booleans(),
        folded=st.booleans(),
        data=DATA,
        hits=st.sampled_from([None, 1, 7, 100, 1000]),
    )
    def test_streamed_and_whole_agree(
        self, window: int, strings: list[str], twice: bool, folded: bool, data: bytes,
        hits: int | None, monkeypatch: pytest.MonkeyPatch,
    ) -> None:  # fmt: skip
        if folded:
            strings = [s + " nocase" if s.startswith("/") else s for s in strings]
        if twice:
            strings = [*strings, strings[0]]
        if hits is not None:
            monkeypatch.setattr(scan, "MAX_HITS", hits)
        if window == 1:
            # A boundary at every byte: 512 bytes cross 511 of them. The long runs are compared at
            # 97, REACH - 1, REACH, REACH + 1 and 3 * REACH; at one byte a window a 25 KB input took
            # 20.7 s against 0.4 s at the others, and this test 776 s of the suite's 5,422 (5 Nov).
            data = data[:512]
        Both.agree(strings, data, window, monkeypatch)


class TestTheEdges:
    """Each chain over runs of REACH - 1, REACH and REACH + 1 bytes, at window sizes around REACH."""

    @pytest.mark.parametrize("chain", CHAINS)
    @pytest.mark.parametrize("run", [REACH - 1, REACH, REACH + 1])
    @pytest.mark.parametrize("window", [97, REACH - 1, REACH + 1])
    def test_a_chain_at_the_reach(
        self, chain: str, run: int, window: int, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        data = (b"b" + b"a" * run + b" " * run + b"\t" * 3 + b"1" * 7) * 5
        Both.agree([chain], data, window, monkeypatch)

    def test_the_hit_limit_stops_mid_window(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(scan, "MAX_HITS", 50)
        Both.agree(
            ["/a{64,}/", "{ 00 00 }", '"a" nocase'],
            (b"a" * 5000 + b"\x00" * 300) * 6,
            97,
            monkeypatch,
        )


A, B, X, Y = 0x61, 0x62, 0x78, 0x79


class TestLayoutsRun:
    def test_a_fork_reached_again_in_the_same_settle_is_dropped(self) -> None:
        # an empty loop: the fork's own branch leads straight back to it
        ops = [(Op.FORK, 0, 2, 0), (Op.GOTO, 0), (Op.BYTE, A), (Op.DONE,)]
        assert Threads(ops).run(0, b"a", 0) == 1

    @pytest.mark.parametrize(("data", "found"), [(b"AB", 2), (b"A@", -1), (b"1B", -1)])
    def test_masked_bytes_are_read_by_their_bits(self, data: bytes, found: int) -> None:
        ops = [(Op.MASK, 0xF0, 0x40), (Op.NOT_MASK, 0x0F, 0x00), (Op.DONE,)]
        assert Threads(ops).run(0, data, 0) == found

    def test_a_position_test_met_again_without_reading_ends_that_thread(self) -> None:
        # START, then a fork that prefers going back to START: the repeat is dropped, the other branch matches
        ops = [(Op.START,), (Op.FORK, 0, 0, 1), (Op.DONE,)]
        assert Threads(ops).run(0, b"x", 0) == 0

    def test_a_backward_run_carries_a_steady_state_past_the_repeated_bytes(self) -> None:
        # x*y read backwards: the x's leave the threads unchanged, so they are skipped at once
        ops = [(Op.FORK, 0, 3, 1), (Op.BYTE, X), (Op.GOTO, 0), (Op.BYTE, Y), (Op.DONE,)]
        data = b"y" + b"x" * 200
        assert Threads(ops).run(0, data, len(data), backwards=True, masks={}) == 201
        assert Threads(ops).run(0, b"x" * 200, 200, backwards=True, masks={}) == -1


class TestProbesThatGiveUp:
    OPS: ClassVar[list[tuple[int, ...]]] = [(Op.BYTE, A), (Op.DONE,)]

    @staticmethod
    def refusing(*_: Any) -> Any:
        raise RunError("too many threads")

    def test_a_steady_loop_is_not_assumed_where_a_byte_cannot_be_settled(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        threads = Threads(self.OPS)
        memo = threads._memo(False, False, False, False, False)
        state = threads._start(memo, 0)
        monkeypatch.setattr(Threads, "_step", self.refusing)
        assert threads._loop(memo, state) is None

    def test_first_reads_are_unknown_where_no_byte_can_be_settled(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(Threads, "_step", self.refusing)
        assert Threads(self.OPS).first_reads(0) is None

    def test_a_path_stops_where_its_step_cannot_be_settled(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(Threads, "_step", self.refusing)
        assert Threads(self.OPS).path(0) == []

    def test_no_prefilter_is_made_where_a_step_cannot_be_settled(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(Threads, "_step", self.refusing)
        assert Threads(self.OPS).prefilter(0) is None


class TestPrefilterShapes:
    def test_a_byte_that_matches_at_once_is_kept_in_the_prefilter(self) -> None:
        pattern = Threads([(Op.BYTE, A), (Op.DONE,)]).prefilter(0)
        assert pattern is not None
        assert pattern.search(b"zza") is not None and pattern.search(b"zzz") is None

    def test_a_byte_that_reaches_a_match_is_its_own_group(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            Threads, "_step", lambda self, memo, state, c, low, around: (0, 1) if c == A else (0, 0)
        )
        pattern = Threads([(Op.BYTE, A), (Op.DONE,)]).prefilter(0)
        assert pattern is not None
        assert pattern.search(b"a") is not None and pattern.search(b"b") is None

    def test_a_path_ends_before_a_byte_that_reaches_a_match(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            Threads, "_step", lambda self, memo, state, c, low, around: (0, 1) if c == A else (0, 0)
        )
        assert Threads([(Op.BYTE, A), (Op.DONE,)]).path(0) == []

    def test_more_than_sixteen_next_steps_make_no_prefilter(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            Threads,
            "_step",
            lambda self, memo, state, c, low, around: (0, 0) if c < 0 else (c + 1, 0),
        )
        assert Threads([(Op.BYTE, A), (Op.DONE,)]).prefilter(0) is None

    def test_a_state_no_byte_moves_is_a_pattern_that_never_matches(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(Threads, "_step", lambda self, memo, state, c, low, around: (0, 0))
        pattern = Threads([(Op.BYTE, A), (Op.DONE,)]).prefilter(0)
        assert pattern is not None and pattern.search(b"abc") is None


class TestLanes:
    def test_a_deadline_already_past_ends_the_run_at_its_first_reading(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(Lanes, "STEPS", 1)
        with pytest.raises(TimeoutError):
            Lanes([(Op.BYTE, A), (Op.DONE,)]).run(0, b"a", 0, deadline=time.monotonic() - 1)

    def test_a_deadline_already_past_ends_a_skip_while_it_places_lanes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(Lanes, "STEPS", 2)
        ops = [(Op.SKIP, 0, 5), (Op.BYTE, B), (Op.DONE,)]
        with pytest.raises(TimeoutError):
            Lanes(ops).run(0, b"abbbbbb", 0, deadline=time.monotonic() - 1)

    def test_two_skips_that_reach_one_position_place_one_lane_there(self) -> None:
        ops = [(Op.SKIP, 0, 3), (Op.SKIP, 0, 3), (Op.BYTE, B), (Op.DONE,)]
        assert Lanes(ops).run(0, b"aaab", 0) == 4
        assert threads_module.REACH == 4096
