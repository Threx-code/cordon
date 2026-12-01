"""The compiled-pack cache (rule_engine/pack_cache): a kept compile matches as a fresh one, and an
entry is refused whenever what made it changed, or anyone but this user could have written it."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.detect.binary.rule_engine.lang import RuleError, Rules
from cordon_scanner.detect.binary.rule_engine.pack_cache import PackCache
from cordon_scanner.detect.binary.rule_engine.tokens import Includes
from cordon_scanner.foundation.files.ownership import Ownership
from support import Private

RULES = 'rule a { strings: $x = "EVIL" condition: $x } rule b { condition: filesize > 3 }'


class Kept:
    """The one entry a cache directory holds."""

    @staticmethod
    def entry(root: Path) -> Path:
        (only,) = [p for p in root.iterdir() if not p.name.startswith(".")]
        return only


class TestThePackCache:
    def test_a_kept_compile_matches_as_a_fresh_one(self, tmp_path: Path) -> None:
        cache = PackCache(tmp_path)
        first = Rules.compile(RULES, cache=cache)
        second = Rules.compile(RULES, cache=cache)
        assert cache.loaded == 1
        data = b"xxEVILxx"
        assert [(m.rule, m.strings) for m in second.match(data)] == [
            (m.rule, m.strings) for m in first.match(data)
        ]

    def test_other_text_or_externals_are_another_entry(self, tmp_path: Path) -> None:
        cache = PackCache(tmp_path)
        Rules.compile(RULES, cache=cache)
        Rules.compile(RULES + " rule c { condition: true }", cache=cache)
        Rules.compile(RULES, externals={"x": 1}, cache=cache)
        assert cache.loaded == 0

    def test_an_entry_others_could_write_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cache = PackCache(tmp_path)
        Rules.compile(RULES, cache=cache)
        if os.name == "nt":
            # Windows guards the cache by its profile's access list, which `chmod` does not change: the answer the product asks for
            # (`Ownership.others_cannot_write`) is "no" for the entry, and the refusal is the same.
            monkeypatch.setattr(
                Ownership, "others_cannot_write", staticmethod(lambda st, path=None: False)
            )
        else:
            Kept.entry(tmp_path).chmod(0o666)
        Rules.compile(RULES, cache=cache)
        assert (cache.loaded, cache.refused) == (0, 1)

    def test_a_changed_included_file_is_a_miss(self, tmp_path: Path) -> None:
        (tmp_path / "m.yar").write_text("rule m { condition: true }", encoding="utf-8")
        cache = PackCache(tmp_path / "cache")
        text = 'include "m.yar"'
        Rules.compile(text, includes=Includes(tmp_path), cache=cache)
        Rules.compile(text, includes=Includes(tmp_path), cache=cache)
        assert cache.loaded == 1
        (tmp_path / "m.yar").write_text("rule m { condition: false }", encoding="utf-8")
        rules = Rules.compile(text, includes=Includes(tmp_path), cache=cache)
        assert cache.loaded == 1
        assert not rules.match(b"x")

    def test_this_build_is_named(self, tmp_path: Path) -> None:
        engine, build, abi = PackCache(tmp_path).made_by.split(" ")
        assert (len(engine), build) == (16, "python")
        assert abi.startswith("cpython-")

    @pytest.mark.parametrize(
        "other",
        [
            "0123456789abcdef compiled:0123456789abcdef cpython-312-aarch64",  # another build
            "another-engine python cpython-312-aarch64",  # another engine
        ],
    )
    def test_an_entry_another_maker_kept_is_never_read(self, tmp_path: Path, other: str) -> None:
        """An interpreted build's entry is never unpickled by a compiled build, or the other way,
        nor by another engine."""
        Rules.compile(RULES, cache=PackCache(tmp_path, made_by=other))
        cache = PackCache(tmp_path)
        assert Rules.compile(RULES, cache=cache).match(b"EVIL")
        assert cache.loaded == 0
        assert len([p for p in tmp_path.iterdir() if not p.name.startswith(".")]) == 2  # one each

    def test_an_entry_renamed_to_another_makers_key_is_refused(self, tmp_path: Path) -> None:
        """The signed header names the maker too, so the key alone is not trusted."""
        other = "another-engine python cpython-312-aarch64"
        Rules.compile(RULES, cache=PackCache(tmp_path, made_by=other))
        cache = PackCache(tmp_path)
        Kept.entry(tmp_path).rename(tmp_path / cache.key(RULES, {}, frozenset(Rules.loaded(None))))
        assert Rules.compile(RULES, cache=cache).match(b"EVIL")
        assert cache.loaded == 0

    def test_a_corrupt_entry_is_a_miss(self, tmp_path: Path) -> None:
        cache = PackCache(tmp_path)
        Rules.compile(RULES, cache=cache)
        entry = Kept.entry(tmp_path)
        entry.write_bytes(entry.read_bytes()[:-20])
        assert Rules.compile(RULES, cache=cache).match(b"EVIL")
        assert cache.loaded == 0


class TestRulesKeptAreBuiltOnFirstRun:
    MIXED = (
        'private rule base { strings: $a = "AA" condition: $a } '
        "global rule g { condition: filesize > 2 } "
        'rule uses { strings: $b = "BB" condition: base and $b } '
        "rule loop { condition: for any i in (0 .. filesize - 1) : ( uint8(i) == 0x43 ) } "
        'rule set { strings: $c = "CC" $d = "DD" condition: 1 of ($c, $d) and uses }'
    )

    def test_a_kept_set_answers_as_a_fresh_one(self, tmp_path: Path) -> None:
        fresh = Rules.compile(self.MIXED)
        cache = PackCache(tmp_path)
        Rules.compile(self.MIXED, cache=cache)
        kept = Rules.compile(self.MIXED, cache=cache)
        for data in (b"AABBCC", b"AABB", b"BBCC", b"x", b"AACCDDBB", b"C"):
            assert [(m.rule, m.strings) for m in kept.match(data)] == [
                (m.rule, m.strings) for m in fresh.match(data)
            ]

    def test_a_set_that_does_not_build_is_never_kept(self, tmp_path: Path) -> None:
        cache = PackCache(tmp_path)
        with pytest.raises(RuleError):
            Rules.compile('rule r { condition: "a" + 1 }', cache=cache)
        assert [p for p in tmp_path.iterdir() if not p.name.startswith(".")] == []


class TestTheSignature:
    def test_a_tampered_pickle_is_never_loaded(self, tmp_path: Path) -> None:
        import pickle

        cache = PackCache(tmp_path)
        Rules.compile(RULES, cache=cache)
        entry = Kept.entry(tmp_path)
        mac, header, _ = entry.read_bytes().split(b"\n", 2)

        class Boom:
            def __reduce__(self) -> Any:
                return (pytest.fail, ("the tampered pickle was loaded",))

        entry.write_bytes(mac + b"\n" + header + b"\n" + pickle.dumps(Boom()))
        fresh = PackCache(tmp_path)
        assert Rules.compile(RULES, cache=fresh).match(b"EVIL")
        assert (fresh.loaded, fresh.refused) == (0, 1)

    def test_an_unsigned_entry_is_refused(self, tmp_path: Path) -> None:
        cache = PackCache(tmp_path)
        Rules.compile(RULES, cache=cache)
        entry = Kept.entry(tmp_path)
        entry.write_bytes(entry.read_bytes().split(b"\n", 1)[1])
        fresh = PackCache(tmp_path)
        Rules.compile(RULES, cache=fresh)
        assert fresh.refused == 1

    def test_a_key_others_can_read_is_replaced(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cache = PackCache(tmp_path)
        Rules.compile(RULES, cache=cache)
        key = cache.key_dir / PackCache.KEY_NAME
        if os.name == "nt":
            # The access list, not a mode bit, says who can read a key there: the product's own question answers "not private" once.
            real = Ownership.private
            loose = {"once": True}

            def answer(st: os.stat_result, path: Path | None = None) -> bool:
                if loose["once"] and path is not None and Path(path) == key:
                    loose["once"] = False
                    return False
                return real(st, path)

            monkeypatch.setattr(Ownership, "private", staticmethod(answer))
        else:
            key.chmod(0o644)
        fresh = PackCache(tmp_path)
        Rules.compile(RULES, cache=fresh)
        assert fresh.refused == 1
        assert Private.holds(key)


class TestAKeptSearch:
    """A kept pack's searches come back as they were: each kind of search, pickled and restored,
    finds what the original finds."""

    def test_a_search_round_trips(self) -> None:
        import pickle

        from cordon_scanner.detect.binary.rule_engine.scan import Search

        for kind, value, modifiers in (
            ("text", b"EVIL", {}),
            ("text", b"ab", {"wide": True, "xor": (0, 255)}),
            ("hex", "4D 5A ?? 00", {}),
            ("regex", ("ev[i1]l", "i"), {}),
        ):
            search = Search(kind, value, modifiers)
            kept = pickle.dumps(search, protocol=pickle.HIGHEST_PROTOCOL)
            back = pickle.loads(kept)  # noqa: S301 -- this test's own pickle, made one line up
            data = b"xx EVIL ev1l MZ\x01\x00 a\x00b\x00"
            assert back.find(data) == search.find(data)


class TestThePackCacheWhenThingsGoWrong:
    def test_with_no_place_for_its_key_nothing_is_signed_or_kept(self, tmp_path) -> None:
        blocker = tmp_path / "a-file"
        blocker.write_bytes(b"x")
        cache = PackCache(blocker / "cache", key_dir=blocker / "keys")
        assert cache.secret() is None and cache.sign(b"data") is None
        cache.put("k", b"body", [])
        assert cache.get("k") is None

    def test_an_entry_whose_source_file_changed_is_not_read(self, tmp_path) -> None:
        source = tmp_path / "rules.yar"
        source.write_text("rule r { condition: true }", encoding="utf-8")
        cache = PackCache(tmp_path / "cache")
        cache.put("k", PackCache.dumps({"a": 1}) or b"", [source])
        assert cache.get("k") == {"a": 1}
        source.write_text("rule r { condition: false }", encoding="utf-8")
        assert cache.get("k") is None

    def test_a_signed_body_that_is_not_a_pickle_is_refused(self, tmp_path) -> None:
        cache = PackCache(tmp_path / "cache")
        cache.put("k", b"not a pickle", [])
        assert cache.get("k") is None and cache.refused == 1

    def test_what_cannot_be_pickled_is_not_kept(self) -> None:
        assert PackCache.dumps(lambda: None) is None

    def test_a_place_that_cannot_take_the_entry_keeps_nothing(self, tmp_path) -> None:
        cache = PackCache(tmp_path / "cache")
        (tmp_path / "cache" / "k").mkdir(parents=True)
        cache.put("k", b"body", [])
        assert (tmp_path / "cache" / "k").is_dir()

    def test_a_compiled_engine_is_its_own_build(self, tmp_path, monkeypatch) -> None:
        import sys
        import types

        built = tmp_path / "scan.cpython-313-x86_64-linux-gnu.so"
        built.write_bytes(b"\x7fELF compiled")
        module = types.ModuleType("cordon_scanner.detect.binary.rule_engine.compiled_probe")
        module.__file__ = str(built)
        monkeypatch.setitem(sys.modules, module.__name__, module)
        monkeypatch.setattr(PackCache, "_BUILD", "")
        assert PackCache.build_kind().startswith("compiled:")


class TestWhoMadeAnEntry:
    def test_an_entry_another_build_made_is_not_read(self, tmp_path) -> None:
        Rules.compile(RULES, cache=PackCache(tmp_path, made_by="build-a"))
        same, other = PackCache(tmp_path, made_by="build-a"), PackCache(tmp_path, made_by="build-b")
        Rules.compile(RULES, cache=same)
        Rules.compile(RULES, cache=other)
        assert (same.loaded, other.loaded) == (1, 0)

    def test_with_no_key_to_sign_with_nothing_is_written(self, tmp_path, monkeypatch) -> None:
        cache = PackCache(tmp_path, made_by="build-a")
        monkeypatch.setattr(PackCache, "_mac", lambda self, signed: None)
        cache.put("k", b"body", [])
        assert not (tmp_path / "k").exists()


class TestAnEntryAnotherEngineMade:
    def test_it_is_a_miss(self, tmp_path: Path) -> None:
        PackCache(tmp_path, made_by="one").put("k", b"body", [])
        assert PackCache(tmp_path, made_by="another").get("k") is None

    def test_a_cache_that_cannot_sign_keeps_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cache = PackCache(tmp_path)
        monkeypatch.setattr(PackCache, "_mac", lambda self, data: None)
        cache.put("k", b"body", [])
        assert not (tmp_path / "k").exists()


class TestAKeyPlantedBesideTheEntries:
    """The cache folder follows `CORDON_CACHE_DIR`; the key does not. A key and an entry signed with it, planted in a
    folder the variable points at, are refused: the entry is a pickle, and loading it would run what it says."""

    def test_the_key_is_never_kept_in_the_cache_folder(self, tmp_path: Path) -> None:
        cache = PackCache(tmp_path / "cache")
        Rules.compile(RULES, cache=cache)
        assert not (tmp_path / "cache" / PackCache.KEY_NAME).exists()
        assert (cache.key_dir / PackCache.KEY_NAME).is_file()

    def test_an_entry_signed_with_a_planted_key_is_refused(self, tmp_path: Path) -> None:
        import hashlib
        import hmac
        import json

        planted = tmp_path / "planted"
        planted.mkdir()
        attacker_key = b"k" * 32
        (planted / PackCache.KEY_NAME).write_bytes(attacker_key)
        cache = PackCache(planted)
        header = json.dumps(
            {"format": PackCache.FORMAT, "key": "entry", "made_by": cache.made_by, "files": []}
        ).encode()
        signed = header + b"\n" + b"not a pickle anyone should load"
        mac = hmac.new(attacker_key, signed, hashlib.sha256).hexdigest().encode()
        entry = planted / "entry"
        entry.write_bytes(mac + b"\n" + signed)
        entry.chmod(0o600)
        assert cache.get("entry") is None and cache.refused == 1 and cache.loaded == 0
