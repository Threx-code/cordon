"""The scan cache's guards: what a watched file may reach, how the entry key is made, kept and
checked, and how entries are pruned and counted."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest
from finds import BASE_KEY, CacheHelpers

from cordon_scanner.engine import cache as cache_module
from cordon_scanner.engine.cache import CacheKey, CacheSignature, ScanCache, Watch
from cordon_scanner.foundation.models import Suppression
from support import Private


class Keyed:
    """A cache whose key lives under a test directory, so no real key is touched."""

    @staticmethod
    def cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ScanCache:
        keys = tmp_path / "keys"
        monkeypatch.setattr(ScanCache, "key_dir", staticmethod(lambda: keys))
        return ScanCache(tmp_path / "entries")


class TestWhatAWatchedFileMayReach:
    @staticmethod
    def watch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Watch:
        allowed = tmp_path / "stdlib"
        monkeypatch.setattr(Watch, "_allowed", (str(allowed) + os.sep,))
        tree = tmp_path / "tree"
        tree.mkdir(exist_ok=True)
        return Watch(str(tree), "own.txt")

    def test_reading_its_own_file_reaches_nothing(self, tmp_path, monkeypatch) -> None:
        watch = self.watch(tmp_path, monkeypatch)
        watch.place("open", str(tmp_path / "tree" / "own.txt"), "rb")
        assert watch.reached == ""

    def test_writing_its_own_file_is_a_reach(self, tmp_path, monkeypatch) -> None:
        watch = self.watch(tmp_path, monkeypatch)
        watch.place("open", str(tmp_path / "tree" / "own.txt"), "w")
        assert watch.reached == "open in the tree"

    def test_another_file_in_the_tree_is_a_reach(self, tmp_path, monkeypatch) -> None:
        watch = self.watch(tmp_path, monkeypatch)
        watch.place("open", str(tmp_path / "tree" / "sub" / "other.txt"), "rb")
        assert watch.reached == "open in the tree"

    def test_listing_the_tree_is_a_reach(self, tmp_path, monkeypatch) -> None:
        watch = self.watch(tmp_path, monkeypatch)
        watch.place("os.listdir", str(tmp_path / "tree"), None)
        assert watch.reached == "os.listdir in the tree"

    def test_a_file_outside_the_package_and_the_tree_is_a_reach(
        self, tmp_path, monkeypatch
    ) -> None:
        watch = self.watch(tmp_path, monkeypatch)
        watch.place("open", str(tmp_path / "elsewhere" / "f.txt"), "rb")
        assert watch.reached == "open outside the package"

    def test_reading_the_standard_library_is_not_a_reach(self, tmp_path, monkeypatch) -> None:
        watch = self.watch(tmp_path, monkeypatch)
        watch.place("open", str(tmp_path / "stdlib" / "json" / "x.py"), "rb")
        assert watch.reached == ""

    def test_writing_into_an_allowed_place_is_still_a_reach(self, tmp_path, monkeypatch) -> None:
        watch = self.watch(tmp_path, monkeypatch)
        watch.place("open", str(tmp_path / "stdlib" / "x.py"), "w")
        assert watch.reached == "open outside the package"

    @pytest.mark.parametrize("event", sorted(Watch.NETWORK | Watch.PROCESS))
    def test_a_network_or_process_event_is_a_reach(self, event, tmp_path, monkeypatch) -> None:
        watch = self.watch(tmp_path, monkeypatch)
        Watch._judge(watch, event, ())
        assert watch.reached == event

    def test_an_open_of_a_file_descriptor_is_not_a_path(self, tmp_path, monkeypatch) -> None:
        watch = self.watch(tmp_path, monkeypatch)
        Watch._judge(watch, "open", (3, "rb"))
        Watch._judge(watch, "open", ())
        assert watch.reached == ""

    def test_a_judgement_that_fails_counts_as_reached(self, tmp_path, monkeypatch) -> None:
        watch = self.watch(tmp_path, monkeypatch)

        def broken(*_args):
            raise RuntimeError("cannot judge")

        monkeypatch.setattr(Watch, "_judge", staticmethod(broken))
        Watch.current.watch = watch
        try:
            Watch._audit("open", ("x",))
        finally:
            Watch.current.watch = None
        assert watch.reached == "open"


class TestThePackageIdentity:
    def test_a_package_with_no_files_is_named_after_the_version(
        self, tmp_path, monkeypatch
    ) -> None:
        from cordon_scanner.foundation.paths import PackagePaths
        from cordon_scanner.version import __version__

        monkeypatch.setattr(PackagePaths, "root", staticmethod(lambda: tmp_path))
        monkeypatch.setattr(CacheSignature, "_wheel_record", staticmethod(lambda root: None))
        CacheSignature._package_hash.cache_clear()
        try:
            assert CacheSignature._package_hash() == f"nosource-{__version__}"
        finally:
            CacheSignature._package_hash.cache_clear()

    def test_no_installed_wheel_gives_no_record(self, tmp_path, monkeypatch) -> None:
        from importlib import metadata

        def missing(_name):
            raise metadata.PackageNotFoundError("cordon-scanner")

        monkeypatch.setattr(metadata, "distribution", missing)
        assert CacheSignature._wheel_record(tmp_path) is None

    @staticmethod
    def distribution(record, located):
        class Fake:
            @staticmethod
            def read_text(_name):
                return record

            @staticmethod
            def locate_file(_name):
                return located

        return Fake()

    def test_a_record_that_does_not_list_this_package_is_not_used(
        self, tmp_path, monkeypatch
    ) -> None:
        from importlib import metadata

        fake = self.distribution("other/file.py,sha256=x,1\n", tmp_path / "__init__.py")
        monkeypatch.setattr(metadata, "distribution", lambda _name: fake)
        assert CacheSignature._wheel_record(tmp_path) is None

    def test_an_empty_record_is_not_used(self, tmp_path, monkeypatch) -> None:
        from importlib import metadata

        fake = self.distribution(None, tmp_path / "__init__.py")
        monkeypatch.setattr(metadata, "distribution", lambda _name: fake)
        assert CacheSignature._wheel_record(tmp_path) is None

    def test_a_record_of_a_copy_elsewhere_is_not_borrowed(self, tmp_path, monkeypatch) -> None:
        from importlib import metadata

        record = "cordon_scanner/engine/cache.py,sha256=x,1\n"
        fake = self.distribution(record, tmp_path / "installed" / "__init__.py")
        monkeypatch.setattr(metadata, "distribution", lambda _name: fake)
        assert CacheSignature._wheel_record(tmp_path / "source") is None

    def test_the_record_of_the_running_copy_is_used(self, tmp_path, monkeypatch) -> None:
        from importlib import metadata

        record = "cordon_scanner/engine/cache.py,sha256=x,1\n"
        fake = self.distribution(record, tmp_path / "__init__.py")
        monkeypatch.setattr(metadata, "distribution", lambda _name: fake)
        assert CacheSignature._wheel_record(tmp_path) == record.encode("utf-8")


class TestTheRuleFileDigest:
    @staticmethod
    def config(path: Path):
        from cordon_scanner.foundation.config.settings import Config

        return Config(rule_file=str(path))

    def test_no_rule_file_gives_an_empty_digest(self) -> None:
        from cordon_scanner.foundation.config.settings import Config

        assert CacheSignature._rule_file_digest(Config()) == ""

    def test_a_rule_file_that_cannot_be_read_is_named_so(self, tmp_path, monkeypatch) -> None:
        from cordon_scanner.detect.registry import RuleFiles

        def refuse(_name):
            raise OSError("gone")

        monkeypatch.setattr(RuleFiles, "files", staticmethod(refuse))
        assert CacheSignature._rule_file_digest(self.config(tmp_path / "r.yml")) == "unreadable"

    def test_an_include_the_rules_refuse_is_named_so(self, tmp_path, monkeypatch) -> None:
        from cordon_scanner.detect.registry import RuleFiles

        def refuse(_name):
            raise ValueError("bad include")

        monkeypatch.setattr(RuleFiles, "files", staticmethod(refuse))
        assert (
            CacheSignature._rule_file_digest(self.config(tmp_path / "r.yml")) == "does-not-compile"
        )

    def test_a_changed_rule_file_changes_the_digest(self, tmp_path) -> None:
        rules = tmp_path / "r.yml"
        rules.write_text("rules: []\n", encoding="utf-8")
        before = CacheSignature._rule_file_digest(self.config(rules))
        rules.write_text("rules: [x]\n", encoding="utf-8")
        assert before != CacheSignature._rule_file_digest(self.config(rules))


class TestTheAuthenticationKey:
    def test_a_key_is_made_private_and_reused(self, tmp_path, monkeypatch) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        secret = cache._secret()
        assert secret is not None and len(secret) == 32
        path = cache.key_dir() / cache_module.KEY_NAME
        assert Private.holds(path, 0o600)
        assert ScanCache(tmp_path / "entries")._secret() == secret

    def test_a_key_readable_by_others_is_replaced(self, tmp_path, monkeypatch) -> None:
        """What makes a key loose is the platform's own: a group or world mode bit on POSIX, an access list that lets others in on
        Windows. The product asks `_key_is_private`; here it answers "no" for the planted file, so the replacement is the same test on
        every platform, and the new key is then private by the platform's own measure."""
        cache = Keyed.cache(tmp_path, monkeypatch)
        keys = cache.key_dir()
        keys.mkdir(parents=True)
        planted = b"p" * 40
        path = keys / cache_module.KEY_NAME
        path.write_bytes(planted)
        if os.name != "nt":
            path.chmod(0o644)
        real = ScanCache._key_is_private
        monkeypatch.setattr(
            ScanCache,
            "_key_is_private",
            staticmethod(lambda p: False if p.read_bytes() == planted else real(p)),
        )
        secret = cache._secret()
        assert secret is not None and secret != planted
        assert path.read_bytes() == secret
        assert Private.holds(path, 0o600)

    def test_a_key_another_process_made_meanwhile_is_read(self, tmp_path, monkeypatch) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        keys = cache.key_dir()
        real_open = os.open
        theirs = b"t" * 32

        def raced(path, flags, mode=0o777):
            if str(path).endswith(cache_module.KEY_NAME):
                Path(path).write_bytes(theirs)
                raise FileExistsError(path)
            return real_open(path, flags, mode)

        monkeypatch.setattr(os, "open", raced)
        assert cache._secret() == theirs
        assert keys.is_dir()

    def test_a_key_that_cannot_be_read_after_the_race_means_no_key(
        self, tmp_path, monkeypatch
    ) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        real_open = os.open

        def raced(path, flags, mode=0o777):
            if str(path).endswith(cache_module.KEY_NAME):
                raise FileExistsError(path)
            return real_open(path, flags, mode)

        monkeypatch.setattr(os, "open", raced)
        assert cache._secret() is None
        assert cache._secret() is None

    def test_a_key_that_cannot_be_written_means_no_key_and_nothing_stored(
        self, tmp_path, monkeypatch
    ) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        real_open = os.open

        def refused(path, flags, mode=0o777):
            if str(path).endswith(cache_module.KEY_NAME):
                raise PermissionError(path)
            return real_open(path, flags, mode)

        monkeypatch.setattr(os, "open", refused)
        assert cache._secret() is None
        key = CacheKey(**BASE_KEY)
        cache.put(key, [CacheHelpers.make_finding()])
        assert cache.size() == (0, 0)
        assert cache.get(key) is None

    def test_a_key_whose_owner_cannot_be_read_is_not_private(self, tmp_path) -> None:
        assert ScanCache._key_is_private(tmp_path / "missing") is False

    def test_an_entry_is_not_valid_at_another_key(self, tmp_path, monkeypatch) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        key = CacheKey(**BASE_KEY)
        cache.put(key, [CacheHelpers.make_finding()])
        other = CacheKey(**{**BASE_KEY, "path": "src/other.py"})
        cache._path(other).parent.mkdir(parents=True, exist_ok=True)
        cache._path(other).write_bytes(cache._path(key).read_bytes())
        assert cache.get(key) is not None
        assert cache.get(other) is None


class TestWhatAnEntryMustLookLike:
    @staticmethod
    def verify(cache: ScanCache, payload) -> bool:
        return cache._verify(payload, CacheKey(**BASE_KEY))

    def test_a_payload_that_is_not_an_object_is_refused(self, tmp_path, monkeypatch) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        assert self.verify(cache, ["findings"]) is False

    @pytest.mark.parametrize(
        "payload",
        [
            {"findings": [], "facts": ""},
            {"mac": 5, "findings": [], "facts": ""},
            {"mac": "x", "facts": ""},
            {"mac": "x", "findings": [], "facts": 7},
        ],
    )
    def test_an_entry_missing_a_part_is_refused(self, tmp_path, monkeypatch, payload) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        assert self.verify(cache, payload) is False

    def test_an_entry_is_refused_when_there_is_no_key(self, tmp_path, monkeypatch) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        monkeypatch.setattr(ScanCache, "_secret", lambda self: None)
        assert self.verify(cache, {"mac": "x", "findings": [], "facts": ""}) is False

    def test_a_wrong_mac_is_refused_and_the_right_one_accepted(self, tmp_path, monkeypatch) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        key = CacheKey(**BASE_KEY)
        good = cache._mac(ScanCache._authenticated([], ""), key)
        assert self.verify(cache, {"mac": good, "findings": [], "facts": ""}) is True
        assert self.verify(cache, {"mac": "0" * 64, "findings": [], "facts": ""}) is False
        assert self.verify(cache, {"mac": good, "findings": [], "facts": "swapped"}) is False

    def test_findings_that_carry_a_suppression_come_back_with_it(
        self, tmp_path, monkeypatch
    ) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        finding = CacheHelpers.make_finding().with_suppression(
            Suppression(
                rule="TEST.RULE.001",
                path="src/app.py",
                justification="a known build helper",
                expires="2099-01-01",
                approved_by="reviewer",
            )
        )
        key = CacheKey(**BASE_KEY)
        cache.put(key, [finding])
        got = cache.get(key)
        assert got is not None and got[0].suppressed == finding.suppressed

    def test_a_result_larger_than_the_limit_is_not_stored(self, tmp_path, monkeypatch) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        key = CacheKey(**BASE_KEY)
        cache.put(key, [CacheHelpers.make_finding()], limit=100)
        assert cache.size() == (0, 0)

    def test_a_cache_that_cannot_write_stops_trying(self, tmp_path, monkeypatch) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        key = CacheKey(**BASE_KEY)

        def full(*_args, **_kwargs):
            raise OSError("no space")

        monkeypatch.setattr(cache_module.tempfile, "mkstemp", full)
        cache.put(key, [CacheHelpers.make_finding()])
        assert cache._writable is False
        assert cache.get(key) is None

    def test_a_failed_rename_leaves_no_temporary_file(self, tmp_path, monkeypatch) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        key = CacheKey(**BASE_KEY)

        def refuse(*_args, **_kwargs):
            raise OSError("rename refused")

        monkeypatch.setattr(cache_module.AtomicFile, "replace", staticmethod(refuse))
        cache.put(key, [CacheHelpers.make_finding()])
        assert cache._writable is False
        assert not [p for p in (tmp_path / "entries").rglob("*") if p.suffix == ".tmp"]


class TestKeepingTheEntries:
    @staticmethod
    def filled(cache: ScanCache, count: int) -> list[Path]:
        paths = []
        for i in range(count):
            key = CacheKey(**{**BASE_KEY, "path": f"src/f{i}.py"})
            cache.put(key, [CacheHelpers.make_finding()])
            paths.append(cache._path(key))
        return paths

    def test_a_missing_directory_has_nothing_to_prune_clear_or_count(self, tmp_path) -> None:
        cache = ScanCache(tmp_path / "none")
        assert cache.prune() == 0
        assert cache.clear() == 0
        assert cache.size() == (0, 0)

    def test_prune_removes_only_entries_older_than_the_age(self, tmp_path, monkeypatch) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        old, new = self.filled(cache, 2)
        long_ago = time.time() - 40 * 86400
        os.utime(old, (long_ago, long_ago))
        assert cache.prune(max_age_days=30) == 1
        assert not old.exists() and new.exists()

    def test_prune_skips_an_entry_it_cannot_inspect(self, tmp_path, monkeypatch) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        (entry,) = self.filled(cache, 1)
        monkeypatch.setattr(
            ScanCache,
            "_entry_files",
            lambda self: iter([entry.with_name("vanished.json")]),
        )
        assert cache.prune(max_age_days=0) == 0
        assert entry.exists()

    def test_a_symlinked_directory_is_never_followed_by_maintenance(
        self, tmp_path, monkeypatch
    ) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        self.filled(cache, 1)
        outside = tmp_path / "outside"
        outside.mkdir()
        victim = outside / "keep.json"
        victim.write_text("{}", encoding="utf-8")
        (tmp_path / "entries" / "link").symlink_to(outside, target_is_directory=True)
        (tmp_path / "entries" / "linked.json").symlink_to(victim)
        assert cache.clear() == 1
        assert victim.exists()

    def test_clear_skips_an_entry_it_cannot_remove(self, tmp_path, monkeypatch) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        stuck, other = self.filled(cache, 2)
        real = Path.unlink

        def failing(self, *args, **kwargs):
            if self == stuck:
                raise OSError("busy")
            return real(self, *args, **kwargs)

        monkeypatch.setattr(Path, "unlink", failing)
        assert cache.clear() == 1
        assert stuck.exists() and not other.exists()

    def test_size_counts_entries_and_bytes(self, tmp_path, monkeypatch) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        paths = self.filled(cache, 3)
        count, total = cache.size()
        assert count == 3
        assert total == sum(p.stat().st_size for p in paths)

    def test_size_skips_an_entry_that_vanishes(self, tmp_path, monkeypatch) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        gone, kept = self.filled(cache, 2)
        real = Path.stat

        def failing(self, *args, **kwargs):
            if self == gone:
                raise OSError("gone")
            return real(self, *args, **kwargs)

        monkeypatch.setattr(Path, "stat", failing)
        assert cache.size() == (1, kept.stat().st_size)


class TestTheDigestsStayStable:
    def test_the_package_hash_of_a_tree_changes_with_a_file(self, tmp_path, monkeypatch) -> None:
        from cordon_scanner.foundation.paths import PackagePaths

        (tmp_path / "sub").mkdir()
        target = tmp_path / "sub" / "m.py"
        target.write_text("A = 1\n", encoding="utf-8")
        (tmp_path / "__pycache__").mkdir()
        (tmp_path / "__pycache__" / "m.pyc").write_bytes(b"x")
        monkeypatch.setattr(PackagePaths, "root", staticmethod(lambda: tmp_path))
        monkeypatch.setattr(CacheSignature, "_wheel_record", staticmethod(lambda root: None))
        CacheSignature._package_hash.cache_clear()
        try:
            before = CacheSignature._package_hash()
            target.write_text("A = 22\n", encoding="utf-8")
            CacheSignature._package_hash.cache_clear()
            after = CacheSignature._package_hash()
        finally:
            CacheSignature._package_hash.cache_clear()
        assert before.startswith("tree-") and before != after


class TestWhenNothingIsStored:
    def test_a_disabled_cache_stores_nothing(self, tmp_path, monkeypatch) -> None:
        keys = tmp_path / "keys"
        monkeypatch.setattr(ScanCache, "key_dir", staticmethod(lambda: keys))
        cache = ScanCache(tmp_path / "entries", enabled=False)
        key = CacheKey(**BASE_KEY)
        cache.put(key, [CacheHelpers.make_finding()])
        assert cache.get(key) is None
        assert not (tmp_path / "entries").exists()

    def test_a_result_that_says_it_is_incomplete_is_not_stored(self, tmp_path, monkeypatch) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        key = CacheKey(**BASE_KEY)
        incomplete = sorted(cache_module.NOT_A_RESULT)[0]
        cache.put(key, [CacheHelpers.make_finding(incomplete)])
        assert cache.size() == (0, 0)

    def test_a_directory_that_cannot_be_written_stores_nothing(self, tmp_path, monkeypatch) -> None:
        cache = Keyed.cache(tmp_path, monkeypatch)
        blocker = tmp_path / "entries"
        blocker.write_text("a file where the directory should be", encoding="utf-8")
        key = CacheKey(**BASE_KEY)
        cache.put(key, [CacheHelpers.make_finding()])
        assert cache._writable is False
        assert cache.get(key) is None
