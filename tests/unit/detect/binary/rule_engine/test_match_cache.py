"""The match cache (rule_engine/match_cache.py): the same bytes are matched once per rule set, an
entry is used only when its signature verifies, and rules whose answer can change between scans are
never kept."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from cordon_scanner.detect.binary.rule_engine.lang import Match, Rules
from cordon_scanner.detect.binary.rule_engine.match_cache import MatchCache
from cordon_scanner.foundation.files.ownership import Ownership

RULES = 'rule r { meta: n = 1 s = "x" b = true strings: $a = "needle" condition: $a }'


class Kit:
    @staticmethod
    def write(tmp_path: Path, text: str = RULES, name: str = "r.yar") -> Path:
        path = tmp_path / name
        path.write_text(text, encoding="utf-8")
        return path

    @staticmethod
    def identity(path: Path, imports: frozenset[str] = frozenset()) -> str:
        found = MatchCache.identity([path], (), imports)
        assert found is not None
        return found


class TestMatchCache:
    def test_kept_matches_come_back_identical(self, tmp_path: Path) -> None:
        cache = MatchCache(tmp_path / "m")
        rules = Rules.compile(RULES)
        data = b"a needle in hay"
        found = list(rules.match(data))
        ident = Kit.identity(Kit.write(tmp_path))
        cache.put(ident, data, found)
        assert cache.get(ident, data) == found
        assert cache.hits == 1
        assert isinstance(found[0], Match) and found[0].strings == [(2, "$a", b"needle")]

    def test_other_bytes_are_a_miss(self, tmp_path: Path) -> None:
        cache = MatchCache(tmp_path / "m")
        ident = Kit.identity(Kit.write(tmp_path))
        cache.put(ident, b"one", [])
        assert cache.get(ident, b"two") is None

    def test_a_changed_rule_or_included_file_is_another_identity(self, tmp_path: Path) -> None:
        top = Kit.write(tmp_path)
        included = Kit.write(tmp_path, "rule i { condition: true }", "inc.yar")
        before = MatchCache.identity([top, included], (), frozenset())
        included.write_text("rule i { condition: false }", encoding="utf-8")
        assert MatchCache.identity([top, included], (), frozenset()) != before

    def test_module_data_is_part_of_the_identity(self, tmp_path: Path) -> None:
        top = Kit.write(tmp_path)
        report = tmp_path / "report.json"
        report.write_text("{}", encoding="utf-8")
        first = MatchCache.identity([top], (("cuckoo", str(report)),), frozenset({"cuckoo"}))
        report.write_text('{"network": {}}', encoding="utf-8")
        assert (
            MatchCache.identity([top], (("cuckoo", str(report)),), frozenset({"cuckoo"})) != first
        )

    @pytest.mark.parametrize("module", ["time", "console"])
    def test_rules_that_read_the_clock_or_log_are_never_kept(
        self, tmp_path: Path, module: str
    ) -> None:
        assert MatchCache.identity([Kit.write(tmp_path)], (), frozenset({module})) is None

    def test_a_tampered_entry_is_refused_and_counted(self, tmp_path: Path) -> None:
        cache = MatchCache(tmp_path / "m")
        ident = Kit.identity(Kit.write(tmp_path))
        cache.put(ident, b"data", [Match("r", [], {}, [(0, "$a", b"d")])])
        entry = cache._path(ident, b"data")
        raw = entry.read_bytes()
        entry.write_bytes(raw.replace(b'"r"', b'"z"'))
        assert cache.get(ident, b"data") is None
        assert cache.refused == 1

    def test_an_entry_others_could_write_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cache = MatchCache(tmp_path / "m")
        ident = Kit.identity(Kit.write(tmp_path))
        cache.put(ident, b"data", [])
        if os.name == "nt":
            # Windows guards the cache by its profile's access list, which `chmod` does not change: the product's own question
            # (`Ownership.others_cannot_write`) answers "no" for the entry, and the refusal is what is tested.
            monkeypatch.setattr(
                Ownership, "others_cannot_write", staticmethod(lambda st, path=None: False)
            )
        else:
            cache._path(ident, b"data").chmod(0o666)  # world-writable
        assert cache.get(ident, b"data") is None

    def test_meta_values_keep_their_type(self, tmp_path: Path) -> None:
        cache = MatchCache(tmp_path / "m")
        ident = Kit.identity(Kit.write(tmp_path))
        match = Match(
            "r", ["t"], {"n": 1, "s": "x", "b": True, "raw": b"\x00\xff"}, [(5, "$", b"ab")]
        )
        cache.put(ident, b"data", [match])
        assert cache.get(ident, b"data") == [match]


class TestThroughTheEngine:
    def test_the_second_scan_of_the_same_bytes_is_not_matched_again(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from cordon_scanner.detect.binary.rule_files import RuleFileEngine
        from cordon_scanner.foundation.paths import StatePaths

        monkeypatch.setattr(
            StatePaths, "default_cache_dir", staticmethod(lambda: tmp_path / "cache")
        )
        rules = Kit.write(tmp_path, "rule r { strings: $a = /n[a-z]{2,40}e/ condition: $a }")
        engine = RuleFileEngine(str(rules))
        data = b"x" * 400_000 + b"needle"
        first = engine.match(data)
        second = engine.match(data)
        # The hit is what proves the second match was not run again. A CPU-time comparison used to
        # sit beside it, and on Windows, whose process clock ticks about every 15 ms, the native
        # matcher finished both inside one tick: 0.0 < 0.0 failed (4 Nov).
        assert first == second and engine.matches.hits == 1

    def test_no_cache_keeps_nothing(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from cordon_scanner.detect.binary.rule_files import RuleFileEngine
        from cordon_scanner.foundation.paths import StatePaths

        monkeypatch.setattr(
            StatePaths, "default_cache_dir", staticmethod(lambda: tmp_path / "cache")
        )
        engine = RuleFileEngine(str(Kit.write(tmp_path)), use_cache=False)
        engine.match(b"needle")
        engine.match(b"needle")
        assert engine.identity is None and engine.matches.hits == 0
        assert not (tmp_path / "cache" / "rule-matches").exists()
        assert not (tmp_path / "cache" / "rule-packs").exists()


class TestTheMatchCacheWhenThingsGoWrong:
    def test_an_entry_kept_for_another_identity_is_not_read(self, tmp_path) -> None:
        cache = MatchCache(tmp_path / "m")
        cache.put("one", b"data", [])
        path = cache._path("one", b"data")
        target = cache._path("two", b"data")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(path.read_bytes())
        assert cache.get("two", b"data") is None and cache.refused == 0

    def test_a_signed_entry_that_is_not_json_is_refused(self, tmp_path) -> None:
        cache = MatchCache(tmp_path / "m")
        path = cache._path("one", b"data")
        path.parent.mkdir(parents=True, exist_ok=True)
        body = b"{not json"
        path.write_bytes((cache.signer.sign(body) or "").encode() + b"\n" + body)
        path.chmod(0o600)
        assert cache.get("one", b"data") is None and cache.refused == 1

    def test_with_no_key_or_no_place_nothing_is_kept(self, tmp_path) -> None:
        blocker = tmp_path / "a-file"
        blocker.write_bytes(b"x")
        MatchCache(blocker / "m").put("one", b"data", [])
        cache = MatchCache(tmp_path / "m")
        cache._path("one", b"data").mkdir(parents=True)
        cache.put("one", b"data", [])
        assert cache._path("one", b"data").is_dir()
