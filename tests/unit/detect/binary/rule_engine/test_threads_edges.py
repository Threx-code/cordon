"""The thread runner's edges, on hand-laid layouts (`rule_engine/threads.py`): a fork met twice in one
settle, mask reads, a position test met again without reading, the probes that give up on a byte they
cannot settle, the backward skip past a steady run, and the lanes' deadline and duplicate checks."""

from __future__ import annotations

import time
from typing import Any, ClassVar

import pytest

from cordon_scanner.detect.binary.rule_engine import threads as threads_module
from cordon_scanner.detect.binary.rule_engine.pattern import Op, RunError
from cordon_scanner.detect.binary.rule_engine.threads import Lanes, Threads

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
