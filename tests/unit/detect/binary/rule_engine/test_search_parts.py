"""The literal runs every match must hold are listed in one order, whatever the process's hash seed."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import types
from typing import Any

import pytest

from cordon_scanner.detect.binary.rule_engine.anchoring.places import Places
from cordon_scanner.detect.binary.rule_engine.lang import Rules
from cordon_scanner.detect.binary.rule_engine.scan import _Hunt


class Required:
    """A rule string's required literal runs (`Part.required`), as the scan compiles them."""

    PATTERN = r"/alpha.{2,9}gamma.{2,9}omega.{2,9}delta/"

    @staticmethod
    def of(pattern: str) -> list[bytes]:
        rules = Rules.compile("rule r { strings: $a = " + pattern + " condition: $a }")
        return list(rules.rules[0].strings[0].search.parts[0].required)


class TestRequiredLiterals:
    def test_longest_first_and_equal_lengths_by_their_bytes(self) -> None:
        assert Required.of(Required.PATTERN) == [b"alpha", b"delta", b"gamma", b"omega"]

    def test_the_order_is_the_same_under_another_hash_seed(self) -> None:
        code = (
            "from tests.unit.detect.binary.rule_engine.test_search_parts import Required;"
            "print(Required.of(Required.PATTERN))"
        )
        seen = set()
        for seed in ("1", "2", "3"):
            env = {**os.environ, "PYTHONHASHSEED": seed}
            out = subprocess.run(
                [sys.executable, "-c", code], capture_output=True, text=True, env=env, check=True
            )
            seen.add(out.stdout.strip())
        assert len(seen) == 1, seen


class Built:
    @staticmethod
    def hunt(data: bytes = b"aaaa") -> _Hunt:
        rules = Rules.compile("rule r { strings: $r = /(a|bb)z/ condition: $r }")
        search = rules.rules[0].strings[0].search
        assert search is not None
        return _Hunt(search, data, None, None)

    @staticmethod
    def linked(parts: int = 3) -> _Hunt:
        hunt = Built.hunt()
        stub = types.SimpleNamespace(
            parts=[types.SimpleNamespace(gap=(1, 5)) for _ in range(parts)], flags={}
        )
        hunt.s = stub  # type: ignore[assignment]
        hunt.waiting = [[] for _ in range(parts)]
        return hunt


class TestEventsAndChains:
    def test_an_anchor_past_the_data_is_not_checked(self) -> None:
        hunt = Built.hunt(b"abc")
        hunt._run_events([(0, 0, 0, 0, None, 99)], 3)  # type: ignore[list-item]
        assert hunt.hits == {}

    def test_a_chain_is_refused_for_a_plain_string(self) -> None:
        hunt = Built.hunt()
        hunt.s = types.SimpleNamespace(
            parts=[types.SimpleNamespace(chain=object())], flags={"plain": True}
        )  # type: ignore[assignment]
        assert hunt._chain_ready() is None


class TestStarts:
    def test_more_places_than_the_bound_are_refused_ahead_of_a_prefilter(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        hunt = Built.hunt()
        monkeypatch.setattr(hunt, "_along", lambda p, lazy=False: None)
        monkeypatch.setattr(hunt, "_ahead", lambda p: re.compile(b"a"))
        monkeypatch.setattr(Places, "MOST", 1)
        with pytest.raises(Exception, match="places"):
            hunt.starts(0)

    def test_with_no_prefilter_a_lazy_hunt_starts_everywhere(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        hunt = Built.hunt(b"abcd")
        monkeypatch.setattr(hunt, "_along", lambda p, lazy=False: None)
        monkeypatch.setattr(hunt, "_ahead", lambda p: None)
        monkeypatch.setattr(hunt, "_firsts", lambda p: None)
        assert list(hunt.starts(0, lazy=True)) == [0, 1, 2, 3]

    def test_with_no_prefilter_more_bytes_than_the_bound_are_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        hunt = Built.hunt(b"abcdef")
        monkeypatch.setattr(hunt, "_along", lambda p, lazy=False: None)
        monkeypatch.setattr(hunt, "_ahead", lambda p: None)
        monkeypatch.setattr(hunt, "_firsts", lambda p: None)
        monkeypatch.setattr(Places, "MOST", 2)
        with pytest.raises(Exception, match="places"):
            hunt.starts(0)

    def test_a_lazy_hunt_starts_only_where_a_first_byte_is(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        hunt = Built.hunt(b"xaxa")
        monkeypatch.setattr(hunt, "_along", lambda p, lazy=False: None)
        monkeypatch.setattr(hunt, "_ahead", lambda p: None)
        monkeypatch.setattr(hunt, "_firsts", lambda p: frozenset({ord("a")}))
        assert list(hunt.starts(0, lazy=True)) == [1, 3]


class TestWhatIsGivenUp:
    def test_a_plain_string_has_no_factor_runs_or_viability_reads(self) -> None:
        hunt = Built.hunt()
        hunt.s = types.SimpleNamespace(parts=[object()], flags={"plain": True})  # type: ignore[assignment]
        assert hunt._factor_runs(0, 0, 1) is None
        assert hunt._viable_reads(0, 1, None) is None

    def test_a_term_that_reads_no_first_byte_has_no_factor_runs(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        hunt = Built.hunt()
        runner = types.SimpleNamespace(first_reads=lambda entry, nocase, dotall: None)
        part = types.SimpleNamespace(runners=lambda: [runner])
        hunt.s = types.SimpleNamespace(parts=[part], flags={})  # type: ignore[assignment]
        monkeypatch.setattr(hunt, "_widths", lambda: [False])
        assert hunt._factor_runs(0, 0, 1) is None

    def test_a_run_that_dies_at_once_finds_nothing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        hunt = Built.hunt()
        part = types.SimpleNamespace(text=None, heavy=False, can_start=lambda *a: False)
        hunt.s = types.SimpleNamespace(parts=[part], flags={})  # type: ignore[assignment]
        monkeypatch.setattr(hunt, "_widths", lambda: [False])
        hunt._check(0, (b"", 0, 1, None), 0)  # type: ignore[arg-type]
        assert hunt.hits == {}

    def test_a_text_part_checked_ahead_of_time_takes_its_length_from_the_table(self) -> None:
        hunt = Built.hunt(b"xxxab")
        part = types.SimpleNamespace(text=b"ab", fits=False)
        hunt.s = types.SimpleNamespace(parts=[part], flags={})  # type: ignore[assignment]
        hunt.texts = {0: {3: 2}}
        hunt._check_text(0, part, (b"", 0, None, None), 3)  # type: ignore[arg-type]
        assert hunt.hits == {3: 2}


class TestLinkedParts:
    def test_a_part_before_that_can_no_longer_reach_is_dropped(self) -> None:
        hunt = Built.linked()
        hunt.waiting[0] = [[0, 1, 0]]
        hunt._link(1, 100, 1)
        assert hunt.waiting[0] == [] and hunt.waiting[1] == []

    def test_a_part_before_at_the_wrong_distance_stays(self) -> None:
        hunt = Built.linked()
        hunt.waiting[0] = [[10, 2, 0]]
        hunt._link(1, 12, 1)
        assert hunt.waiting[0] == [[10, 2, 0]] and hunt.waiting[1] == []

    def test_the_last_part_leaves_other_heads_waiting(self) -> None:
        hunt = Built.linked(2)
        hunt.waiting[0] = [[10, 1, 0], [20, 1, 0]]
        hunt._link(1, 13, 1)
        assert hunt.hits == {10: 4} and hunt.waiting[0] == [[20, 1, 0]]

    def test_a_middle_part_found_twice_at_one_start_is_kept_once(self) -> None:
        hunt = Built.linked()
        hunt.waiting[0] = [[10, 1, 0]]
        hunt.waiting[1] = [[13, 1, 0]]
        hunt._link(1, 13, 1)
        assert hunt.waiting[1] == [[13, 1, 0]]

    def test_a_middle_part_found_earlier_than_those_waiting_goes_before_them(self) -> None:
        hunt = Built.linked()
        hunt.waiting[0] = [[10, 1, 0]]
        hunt.waiting[1] = [[15, 1, 0]]
        hunt._link(1, 13, 1)
        assert [m[0] for m in hunt.waiting[1]] == [13, 15]

    def test_a_part_already_marked_with_its_links_is_not_marked_again(self) -> None:
        hunt = Built.linked()
        marked: list[Any] = [10, 1, 1]
        hunt._lengthen(0, marked, 1)
        assert marked == [10, 1, 1]


class TestSearchGuards:
    """A search called on its own, past the prefilter that usually answers first."""

    @staticmethod
    def search(definition: str):  # type: ignore[no-untyped-def]
        from cordon_scanner.detect.binary.rule_engine.lang import Rules

        return (
            Rules.compile(f"rule r {{ strings: $a = {definition} condition: $a }}")
            .rules[0]
            .strings[0]
            .search
        )

    @pytest.mark.parametrize("definition", ["/abc[0-9]+defg/", "/abc[0-9]+defg/ nocase"])
    def test_data_without_a_required_run_holds_no_match(self, definition: str) -> None:
        search = self.search(definition)
        assert search.find(b"abc123 nothing here") == []
        assert search.find(b"xx abc123defg yy") == [(3, 10)]

    def test_an_empty_base64_text_is_too_short_to_search_for(self) -> None:
        from cordon_scanner.detect.binary.rule_engine.pattern import PatternError
        from cordon_scanner.detect.binary.rule_engine.scan import Search

        alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        with pytest.raises(PatternError, match="too short"):
            Search._encodings(b"", alphabet, widened=False)

    def test_kept_places_past_the_files_budget_refuse_the_file(self) -> None:
        from cordon_scanner.detect.binary.rule_engine.pattern import Unbounded
        from cordon_scanner.detect.binary.rule_engine.scan import Search

        with pytest.raises(Unbounded):
            Search.kept({("kept", False, b"x"): [1, 2, 3], ("budget",): [1]}, False, b"x")

    def test_gated_places_past_the_files_budget_refuse_the_file(self) -> None:
        from cordon_scanner.detect.binary.rule_engine.pattern import Unbounded

        with pytest.raises(Unbounded):
            self.search("/a[bc]d/").find(b"abd acd abde " * 3000, seen={("budget",): [2]})

    def test_the_hunt_lowers_the_data_itself_for_a_folded_anchor(self, monkeypatch) -> None:
        from cordon_scanner.detect.binary.rule_engine import scan

        search = self.search('"abcd" wide nocase')
        data = b"xx a\x00B\x00c\x00D\x00 A\x00b\x00C\x00d\x00"
        want = search.find(data)
        monkeypatch.setattr(scan.Streams, "wanted", staticmethod(lambda *args: False))
        monkeypatch.setattr(scan.TextFind, "usable", staticmethod(lambda *args: False))
        seen: dict = {}
        assert search.find(data, seen=seen) == want and len(want) == 2
        assert seen[("lowered",)] == data.lower()

    def test_the_text_finder_lowers_the_data_itself_for_a_folded_anchor(self, monkeypatch) -> None:
        from cordon_scanner.detect.binary.rule_engine import scan

        search = self.search('"abcd" nocase')
        search.find(b"")
        handed: list = []

        def hits(search, data, owners, fixed, max_hits, deadline):  # type: ignore[no-untyped-def]
            handed.extend(owners)
            return []

        monkeypatch.setattr(scan.TextFind, "hits", staticmethod(hits))
        data = b"xx aBcD yy ABCD"
        seen: dict = {}
        assert search._text_find(data, None, seen, None) == []
        assert seen[("lowered",)] == data.lower()
        assert sorted(at for found, *_ in handed for at in found) == [3, 11]
