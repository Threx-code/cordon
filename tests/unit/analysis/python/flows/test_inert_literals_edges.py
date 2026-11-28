"""When a command-shaped literal is inert, and when the file cannot be read or runs a string (`analysis/python/inert_literals.py`)."""

from __future__ import annotations

import ast

import pytest

from cordon_scanner.analysis.python.inert_literals import InertLiterals, TextLiterals


class _Kit:
    @staticmethod
    def hit(source: str, needle: str) -> list[tuple[int, int, int]]:
        raw = source.encode()
        start = raw.index(needle.encode())
        return [(start, start + len(needle), raw.count(b"\n", 0, start) + 1)]


class TestInertLines:
    def test_a_file_with_more_literals_than_the_flow_reads_has_no_inert_lines(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(InertLiterals, "MAX_SEEDS", 2)
        source = 'a = "x"\nb = "y"\nc = "z"\nd = "w"\n'
        assert InertLiterals.inert_lines(ast.parse(source)) == frozenset()
        raw = source.encode()
        hits = [(0, 1, 1), (8, 9, 2), (16, 17, 3), (24, 25, 4)]
        assert not InertLiterals.all_inert("a.py", source, raw, hits)


class TestAllInert:
    def test_a_file_that_does_not_parse_lowers_nothing(self) -> None:
        source = 'x = "rm -rf /"\ndef (:\n'
        assert not InertLiterals.all_inert(
            "a.py", source, source.encode(), _Kit.hit(source, "rm -rf")
        )

    def test_a_file_with_no_literals_to_read_lowers_nothing(self) -> None:
        source = "x = 1\n"
        assert not InertLiterals.all_inert("a.py", source, source.encode(), [(0, 1, 1)])

    def test_a_table_entry_is_inert_and_a_command_handed_to_a_shell_is_not(self) -> None:
        table = 'DENY = ["rm -rf /"]\n'
        assert InertLiterals.all_inert("a.py", table, table.encode(), _Kit.hit(table, "rm -rf"))
        live = 'import os\nos.system("rm -rf /")\n'
        assert not InertLiterals.all_inert("a.py", live, live.encode(), _Kit.hit(live, "rm -rf"))

    def test_the_answer_cache_is_emptied_when_it_grows_past_its_limit(self) -> None:
        InertLiterals._CACHE.clear()
        for number in range(300):
            source = f'DENY = ["rm -rf /"]  # {number}\n'
            InertLiterals.all_inert("a.py", source, source.encode(), _Kit.hit(source, "rm -rf"))
        assert len(InertLiterals._CACHE) <= 257


class TestDataSpans:
    def test_the_data_cache_is_emptied_when_it_grows_past_its_limit(self) -> None:
        TextLiterals._DATA_CACHE.clear()
        for number in range(300):
            source = f'NAMES = ["abc"]  # {number}\n'
            TextLiterals.data_spans(source, source.encode(), frozenset({1}))
        assert len(TextLiterals._DATA_CACHE) <= 257

    @pytest.mark.parametrize(
        ("source", "runs"),
        [
            ("from re import compile\npattern = compile('a')\n", False),
            ("import builtins\nbuiltins.compile('a', 'f', 'exec')\n", True),
            ("import re\nre.compile('a')\n", False),
            ("x = eval\n", True),
            ("obj.exec(1)\n", True),
            ("compile('a', 'f', 'exec')\n", True),
        ],
    )
    def test_only_the_builtin_ways_to_run_a_string_count(self, source: str, runs: bool) -> None:
        assert TextLiterals._runs_a_string(ast.parse(source)) is runs
