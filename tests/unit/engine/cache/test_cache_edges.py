"""The scan cache at its edges: the running user's home, the identity of a source tree that holds compiled files, and a key file other
users can read."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from cordon_scanner.engine.cache import CacheSignature, ScanCache
from cordon_scanner.foundation.paths import PackagePaths
from support import Private


class TestTheRunningUsersHome:
    def test_it_is_the_one_the_account_store_names(self) -> None:
        assert ScanCache._home().is_absolute()


class TestASourceTreesIdentity:
    def test_compiled_files_and_cache_folders_are_not_part_of_it(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
        (tmp_path / "a.pyc").write_bytes(b"compiled")
        (tmp_path / "__pycache__").mkdir()
        (tmp_path / "__pycache__" / "b.pyc").write_bytes(b"compiled")
        monkeypatch.setattr(PackagePaths, "root", staticmethod(lambda: tmp_path))
        monkeypatch.setattr(CacheSignature, "_wheel_record", staticmethod(lambda root: None))
        first = CacheSignature._package_hash.__wrapped__()
        (tmp_path / "a.pyc").write_bytes(b"compiled differently")
        assert CacheSignature._package_hash.__wrapped__() == first


class TestAKeyOtherUsersCanRead:
    def test_it_is_replaced_by_a_private_one(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        keys = tmp_path / "keys"
        keys.mkdir()
        loose = keys / "key"
        loose.write_bytes(b"k" * 40)
        if os.name != "nt":
            loose.chmod(0o644)
        real = ScanCache._key_is_private
        # A loose key is the platform's own: a mode bit on POSIX, an access list on Windows. The product asks `_key_is_private`.
        monkeypatch.setattr(
            ScanCache,
            "_key_is_private",
            staticmethod(lambda p: False if p.read_bytes() == b"k" * 40 else real(p)),
        )
        monkeypatch.setattr(ScanCache, "key_dir", staticmethod(lambda: keys))
        monkeypatch.setattr("cordon_scanner.engine.cache.KEY_NAME", "key")
        cache = ScanCache(tmp_path / "entries")
        material = cache._secret()
        assert material is not None and material != b"k" * 40
        assert Private.holds(loose)


class TestAKeyTooShortToBeOne:
    def test_it_is_not_taken_as_the_key_and_the_file_in_its_place_is_read(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        keys = tmp_path / "keys"
        keys.mkdir()
        (keys / "key").write_bytes(b"short")
        monkeypatch.setattr(ScanCache, "key_dir", staticmethod(lambda: keys))
        monkeypatch.setattr("cordon_scanner.engine.cache.KEY_NAME", "key")
        assert ScanCache(tmp_path / "entries")._secret() == b"short"
