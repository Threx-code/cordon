"""Hackage's signed metadata and index (`releases/hackage_tuf`, `hackage_index`, `tuf`).

`hackage/{root,timestamp,snapshot}.json` are the real documents Hackage served on 2026-11-26 (valid to 2026-11-29); the whole real
chain, down to a real release in the real 1 GB index, was run once by hand against them (`Chart-cairo 1.0`). Here the index is
small and built, with keys made for the test, so that each way a tail, a cache or a signature can be wrong can be made."""

from __future__ import annotations

import base64
import copy
import datetime as dt
import hashlib
import http.client
import io
import json
import tarfile
import urllib.error
from collections.abc import Callable
from pathlib import Path
from typing import Any, ClassVar

import pytest

from cordon_scanner.intel.provenance._ed25519_signer import Ed25519Signer
from cordon_scanner.intel.provenance.releases.hackage_index import (
    IndexCache,
    IndexProblem,
    TarIndex,
)
from cordon_scanner.intel.provenance.releases.hackage_tuf import HackageTuf
from cordon_scanner.intel.provenance.releases.tuf import CanonicalJson, Tuf, TufError
from cordon_scanner.intel.provenance.sigstore_bundle import TrustRoot
from support import ROOT

REAL = ROOT / "tests" / "unit" / "intel" / "provenance" / "hackage"
CAPTURED = dt.datetime(2026, 11, 26, 6, 0, tzinfo=dt.UTC)


class Real:
    @staticmethod
    def source() -> Any:
        class Source:
            def document(self, name: str) -> bytes:
                return (REAL / name).read_bytes()

            def index_range(self, start: int, length: int, sink: Callable[[bytes], None]) -> None:
                raise OSError("not served")

        return Source()


class TestTheCanonicalForm:
    def test_keys_are_sorted_and_nothing_is_spaced(self) -> None:
        assert (
            CanonicalJson.dumps({"b": [1, None, True], "a": {"y": "x", "x": False}})
            == b'{"a":{"x":false,"y":"x"},"b":[1,null,true]}'
        )

    def test_only_quote_backslash_and_controls_are_escaped(self) -> None:
        assert CanonicalJson.dumps('a"b\\c\n/é') == '"a\\"b\\\\c\\u000a/é"'.encode()

    def test_a_float_is_not_carried(self) -> None:
        with pytest.raises(TufError):
            CanonicalJson.dumps(1.5)


class TestTheRealMetadata:
    def test_the_pinned_root_is_the_one_the_key_holders_publish(self) -> None:
        raw = (TrustRoot.DATA / "hackage-root.json").read_bytes()
        # The same bytes at hackage.haskell.org/root.json and at haskell-infra/hackage-root-keys, 2026-11-26.
        assert (
            hashlib.sha256(raw).hexdigest()
            == "f62e46cb51d4a499a8336894d7a46071b7e528135ad71614c7102c1de0aeeabc"
        )

    def test_the_chain_gives_the_indexs_length_and_hash(self) -> None:
        meta = HackageTuf.index_meta(Real.source(), CAPTURED)
        assert meta == {
            "length": 1057653248,
            "sha256": "5e65cdc47dc93948339f4c91c61bada96dda31893b0eeef28be79d0a0c4efb56",
        }

    def test_after_the_expiry_nothing_verifies(self) -> None:
        with pytest.raises(TufError, match="timestamp has expired"):
            HackageTuf.index_meta(Real.source(), dt.datetime(2026, 12, 5, tzinfo=dt.UTC))

    @pytest.mark.parametrize("document", ["timestamp.json", "snapshot.json"])
    def test_a_changed_signature_byte_is_refused(self, document: str) -> None:
        raw = json.loads((REAL / document).read_text(encoding="utf-8"))
        sig = bytearray(base64.b64decode(raw["signatures"][0]["sig"]))
        sig[3] ^= 1
        raw["signatures"][0]["sig"] = base64.b64encode(bytes(sig)).decode()
        source = Real.source()
        original = source.document
        source.document = lambda name: (
            json.dumps(raw).encode() if name == document else original(name)
        )
        with pytest.raises(TufError):
            HackageTuf.index_meta(source, CAPTURED)

    def test_a_snapshot_that_is_not_the_one_the_timestamp_names_is_refused(self) -> None:
        source = Real.source()
        original = source.document
        source.document = lambda name: (
            original(name) + b" " if name == "snapshot.json" else original(name)
        )
        with pytest.raises(TufError, match="not the one the timestamp names"):
            HackageTuf.index_meta(source, CAPTURED)

    def test_a_changed_signed_part_fails_the_signature(self) -> None:
        raw = (REAL / "timestamp.json").read_text(encoding="utf-8").replace("112676", "112677")
        source = Real.source()
        original = source.document
        source.document = lambda name: raw.encode() if name == "timestamp.json" else original(name)
        with pytest.raises(TufError, match="not signed by enough"):
            HackageTuf.index_meta(source, CAPTURED)


class World:
    """A repository of our own: keys made here, a root that the code is told to pin, an index we can grow and break."""

    KEYS: ClassVar[dict[str, Ed25519Signer]] = {}

    @classmethod
    def signer(cls, name: str) -> Ed25519Signer:
        if name not in cls.KEYS:
            cls.KEYS[name] = Ed25519Signer(hashlib.sha256(name.encode()).digest())
        return cls.KEYS[name]

    @classmethod
    def key(cls, name: str) -> tuple[str, dict[str, Any]]:
        body = {
            "keytype": "ed25519",
            "keyval": {"public": base64.b64encode(cls.signer(name).public).decode()},
        }
        return hashlib.sha256(CanonicalJson.dumps(body)).hexdigest(), body

    @classmethod
    def sign(cls, signed: dict[str, Any], names: list[str]) -> dict[str, Any]:
        message = CanonicalJson.dumps(signed)
        return {
            "signed": signed,
            "signatures": [
                {
                    "keyid": cls.key(n)[0],
                    "method": "ed25519",
                    "sig": base64.b64encode(cls.signer(n).sign(message)).decode(),
                }
                for n in names
            ],
        }

    @classmethod
    def root(
        cls,
        version: int,
        roots: list[str],
        signers: list[str],
        expires: str = "2030-01-01T00:00:00Z",
    ) -> bytes:
        names = [*roots, "timestamp", "snapshot"]
        signed = {
            "_type": "Root",
            "expires": expires,
            "keys": dict(cls.key(n) for n in names),
            "roles": {
                "root": {"keyids": [cls.key(n)[0] for n in roots], "threshold": 2},
                "timestamp": {"keyids": [cls.key("timestamp")[0]], "threshold": 1},
                "snapshot": {"keyids": [cls.key("snapshot")[0]], "threshold": 1},
                "targets": {"keyids": [], "threshold": 1},
            },
            "version": version,
        }
        return json.dumps(cls.sign(signed, signers)).encode()

    @staticmethod
    def package(name: str, version: str, archive: bytes) -> bytes:
        target = {
            f"<repo>/package/{name}-{version}.tar.gz": {
                "hashes": {"sha256": hashlib.sha256(archive).hexdigest()},
                "length": len(archive),
            }
        }
        return json.dumps(
            {
                "signatures": [],
                "signed": {"_type": "Targets", "expires": None, "targets": target, "version": 0},
            }
        ).encode()

    @staticmethod
    def entries(*more: tuple[str, str, bytes]) -> dict[str, bytes]:
        out = {
            "a/1.0/a.cabal": b"name: a\n",
            "a/1.0/package.json": World.package("a", "1.0", ARCHIVE),
        }
        for name, version, archive in more:
            out[f"{name}/{version}/package.json"] = World.package(name, version, archive)
        return out

    @staticmethod
    def tar(entries: dict[str, bytes]) -> bytes:
        """A tar as Hackage's index is: 512-byte blocks, no record padding, the 1024-byte zero trailer at the end."""
        out = b""
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            out += info.tobuf(tarfile.USTAR_FORMAT) + data + b"\0" * (-len(data) % 512)
        return out + b"\0" * 1024

    def __init__(self, entries: dict[str, bytes], root_signers: list[str] | None = None) -> None:
        self.roots = ["r1", "r2", "r3"]
        self.root_raw = self.root(1, self.roots, root_signers or ["r1", "r2"])
        self.expires = "2030-01-01T00:00:00Z"
        self.index = self.tar(entries)
        self.calls: list[tuple[int, int]] = []
        self.break_tail: Callable[[bytes], bytes] | None = None

    def snapshot(self, index: bytes | None = None) -> bytes:
        data = self.index if index is None else index
        signed = {
            "_type": "Snapshot",
            "expires": self.expires,
            "meta": {
                "<repo>/01-index.tar": {
                    "hashes": {"sha256": hashlib.sha256(data).hexdigest()},
                    "length": len(data),
                },
                "<repo>/root.json": {
                    "hashes": {"sha256": hashlib.sha256(self.root_raw).hexdigest()},
                    "length": len(self.root_raw),
                },
            },
            "version": 1,
        }
        return json.dumps(self.sign(signed, ["snapshot"])).encode()

    def timestamp(self, snapshot: bytes) -> bytes:
        signed = {
            "_type": "Timestamp",
            "expires": self.expires,
            "meta": {
                "<repo>/snapshot.json": {
                    "hashes": {"sha256": hashlib.sha256(snapshot).hexdigest()},
                    "length": len(snapshot),
                }
            },
            "version": 1,
        }
        return json.dumps(self.sign(signed, ["timestamp"])).encode()

    def document(self, name: str) -> bytes:
        if name == "root.json":
            return self.root_raw
        if name == "snapshot.json":
            return self.snapshot()
        return self.timestamp(self.snapshot())

    def index_range(self, start: int, length: int, sink: Callable[[bytes], None]) -> None:
        self.calls.append((start, length))
        piece = self.index[start:length]
        if self.break_tail is not None and start > 0:
            piece = self.break_tail(piece)
        for at in range(0, len(piece), 700):
            sink(piece[at : at + 700])

    def pin(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(HackageTuf, "_pinned", self.root_raw)


ARCHIVE = b"the source archive of the release"
NOW = dt.datetime(2026, 11, 26, tzinfo=dt.UTC)


class TestAReleaseAgainstTheIndex:
    def verify(
        self,
        world: World,
        tmp_path: Path,
        archive: bytes = ARCHIVE,
        name: str = "a",
        version: str = "1.0",
    ) -> Any:
        return HackageTuf.verify(
            archive, name, version, world, IndexCache(tmp_path / "hackage"), NOW
        )  # type: ignore[arg-type]

    def test_the_archive_the_index_lists_is_verified(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        world = World(World.entries())
        world.pin(monkeypatch)
        found = self.verify(world, tmp_path)
        assert found.outcome == "verified", found.detail
        assert world.calls == [(0, len(world.index))]

    def test_another_archive_is_invalid(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        world = World(World.entries())
        world.pin(monkeypatch)
        found = self.verify(world, tmp_path, ARCHIVE + b"!")
        assert found.outcome == "invalid" and "not the archive" in found.detail

    def test_a_release_the_index_does_not_list_is_absent(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        world = World(World.entries())
        world.pin(monkeypatch)
        assert self.verify(world, tmp_path, version="2.0").outcome == "absent"

    def test_the_later_entry_of_a_name_is_the_one(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        world = World({})
        first = World.package("a", "1.0", b"old")
        second = World.package("a", "1.0", ARCHIVE)
        world.index = World.tar({"a/1.0/package.json": first})[:-1024] + World.tar(
            {"a/1.0/package.json": second}
        )
        world.pin(monkeypatch)
        assert self.verify(world, tmp_path).outcome == "verified"


class TestTheCachedIndex:
    def grown(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> tuple[World, bytes, Path]:
        """A cache holding the index as it was; the repository now has more."""
        world = World(World.entries())
        world.pin(monkeypatch)
        old = world.index
        cache = tmp_path / "hackage"
        cache.mkdir()
        (cache / "01-index.tar").write_bytes(old)
        world.index = World.tar(World.entries(("b", "2.0", b"another archive")))
        return world, old, cache / "01-index.tar"

    def run(
        self,
        world: World,
        tmp_path: Path,
        name: str = "b",
        version: str = "2.0",
        archive: bytes = b"another archive",
    ) -> Any:
        return HackageTuf.verify(
            archive, name, version, world, IndexCache(tmp_path / "hackage"), NOW
        )  # type: ignore[arg-type]

    def test_a_refresh_asks_only_for_the_tail_and_overwrites_the_trailer(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        world, old, path = self.grown(monkeypatch, tmp_path)
        found = self.run(world, tmp_path)
        assert found.outcome == "verified", found.detail
        assert world.calls == [(len(old) - 1024, len(world.index))]
        assert path.read_bytes() == world.index

    def test_a_cache_that_is_current_is_not_asked_again(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        world, _, _ = self.grown(monkeypatch, tmp_path)
        self.run(world, tmp_path)
        world.calls.clear()
        assert self.run(world, tmp_path).outcome == "verified" and world.calls == []

    def test_a_tail_that_does_not_make_the_snapshots_hash_is_refused_and_the_cache_restored(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        world, old, path = self.grown(monkeypatch, tmp_path)
        real = world.index
        world.break_tail = lambda piece: piece[:-1] + bytes([piece[-1] ^ 1])
        # The full read is broken too, so nothing can make the hash.
        broken = world.index_range
        world.index_range = (
            lambda start, length, sink: (  # type: ignore[method-assign]
                broken(start, length, lambda piece: sink(piece[:-1] + bytes([piece[-1] ^ 1])))
                if start == 0
                else broken(start, length, sink)
            )
        )
        found = self.run(world, tmp_path)
        assert found.outcome == "unverifiable" and "snapshot's hash" in found.detail
        assert path.read_bytes() == old and not (path.parent / "01-index.tar.part").exists()
        assert real != old

    def test_a_truncated_tail_is_refused_and_the_cache_restored(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        world, old, path = self.grown(monkeypatch, tmp_path)
        serve = world.index_range

        def short(start: int, length: int, sink: Callable[[bytes], None]) -> None:
            serve(start, length - 100, sink)

        world.index_range = short  # type: ignore[method-assign]
        found = self.run(world, tmp_path)
        assert found.outcome == "unverifiable" and "short" in found.detail
        assert path.read_bytes() == old

    def test_a_cache_with_a_bad_prefix_is_replaced_whole(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        world, old, path = self.grown(monkeypatch, tmp_path)
        path.write_bytes(bytes([old[0] ^ 1]) + old[1:])
        found = self.run(world, tmp_path)
        assert found.outcome == "verified", found.detail
        assert world.calls == [(len(old) - 1024, len(world.index)), (0, len(world.index))]
        assert path.read_bytes() == world.index

    def test_a_cache_longer_than_the_snapshot_is_started_again(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        world, _, path = self.grown(monkeypatch, tmp_path)
        path.write_bytes(world.index + b"\0" * 2048)
        assert self.run(world, tmp_path).outcome == "verified"
        assert path.read_bytes() == world.index

    def test_a_repository_that_sends_more_than_the_snapshot_states_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        world, old, path = self.grown(monkeypatch, tmp_path)
        serve = world.index_range
        world.index_range = lambda start, length, sink: (
            serve(start, length, sink) or sink(b"x" * 10)
        )  # type: ignore[method-assign]
        assert self.run(world, tmp_path).outcome == "unverifiable"
        assert path.read_bytes() == old

    def test_a_size_past_the_bound_is_not_accepted(self, tmp_path: Path) -> None:
        with pytest.raises(IndexProblem, match="size"):
            IndexCache(tmp_path).ensure(object(), IndexCache.MAX_BYTES + 1, "0" * 64)  # type: ignore[arg-type]


class TestTheTarWalk:
    def test_names_over_a_hundred_characters_are_read_from_their_long_name_record(
        self, tmp_path: Path
    ) -> None:
        name = "p" * 60
        version = "1." + "0" * 60
        data = World.package(name, version, b"x")
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as archive:
            info = tarfile.TarInfo(f"{name}/{version}/package.json")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        path = tmp_path / "i.tar"
        path.write_bytes(buffer.getvalue())
        assert TarIndex.read(path, f"{name}/{version}/package.json") == data

    def test_a_header_with_an_unreadable_size_is_refused(self, tmp_path: Path) -> None:
        raw = bytearray(World.tar({"a/1/package.json": b"{}"}))
        raw[124:136] = b"not-octal!!\0"
        path = tmp_path / "i.tar"
        path.write_bytes(bytes(raw))
        with pytest.raises(IndexProblem):
            TarIndex.entries(path)


class TestRootSuccession:
    def rotated(
        self, monkeypatch: pytest.MonkeyPatch, version: int, signers: list[str], roots: list[str]
    ) -> Any:
        world = World(World.entries())
        world.pin(monkeypatch)
        world.root_raw = World.root(version, roots, signers)
        return world

    def test_a_successor_signed_by_the_old_and_the_new_keys_is_followed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        world = self.rotated(monkeypatch, 2, ["r1", "r2", "r4"], ["r1", "r4", "r5"])
        monkeypatch.setattr(HackageTuf, "_pinned", World.root(1, ["r1", "r2", "r3"], ["r1", "r2"]))
        root, _ = HackageTuf.root(world, NOW)
        assert root["signed"]["version"] == 2

    def test_a_successor_signed_only_by_its_own_keys_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        world = self.rotated(monkeypatch, 2, ["r4", "r5"], ["r4", "r5"])
        monkeypatch.setattr(HackageTuf, "_pinned", World.root(1, ["r1", "r2", "r3"], ["r1", "r2"]))
        with pytest.raises(TufError, match="neither the pinned one"):
            HackageTuf.root(world, NOW)

    def test_an_older_root_signed_by_the_old_keys_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        world = self.rotated(monkeypatch, 1, ["r1", "r3"], ["r1", "r2", "r3"])
        world.root_raw = World.root(0, ["r1", "r2", "r3"], ["r1", "r2"])
        monkeypatch.setattr(HackageTuf, "_pinned", World.root(1, ["r1", "r2", "r3"], ["r1", "r2"]))
        with pytest.raises(TufError, match="neither the pinned one"):
            HackageTuf.root(world, NOW)

    def test_a_pinned_root_that_its_own_keys_did_not_sign_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        world = World(World.entries())
        monkeypatch.setattr(HackageTuf, "_pinned", World.root(1, ["r1", "r2", "r3"], ["r1"]))
        with pytest.raises(TufError, match="pinned root is not signed"):
            HackageTuf.root(world, NOW)

    def test_an_expired_root_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        world = World(World.entries())
        raw = World.root(1, ["r1", "r2", "r3"], ["r1", "r2"], expires="2026-01-01T00:00:00Z")
        monkeypatch.setattr(HackageTuf, "_pinned", raw)
        world.root_raw = raw
        with pytest.raises(TufError, match="root has expired"):
            HackageTuf.root(world, NOW)


class TestTheThreshold:
    def test_the_same_key_twice_counts_once(self) -> None:
        signed = {"x": 1}
        document = World.sign(signed, ["r1"])
        document["signatures"] *= 2
        keys = {World.key("r1")[0]: World.signer("r1").public}
        assert not Tuf.signed_by(document, [World.key("r1")[0]], 2, keys)
        assert Tuf.signed_by(document, [World.key("r1")[0]], 1, keys)

    def test_a_key_the_root_does_not_name_for_the_role_does_not_count(self) -> None:
        document = World.sign({"x": 1}, ["r1"])
        keys = {World.key("r1")[0]: World.signer("r1").public}
        assert not Tuf.signed_by(document, [World.key("r2")[0]], 1, keys)

    def test_a_key_whose_id_is_not_its_digest_is_refused(self) -> None:
        signed = json.loads(World.root(1, ["r1", "r2", "r3"], ["r1", "r2"]))["signed"]
        forged = copy.deepcopy(signed)
        some = next(iter(forged["keys"]))
        forged["keys"][some]["keyval"]["public"] = base64.b64encode(
            World.signer("other").public
        ).decode()
        with pytest.raises(TufError, match="not its digest"):
            Tuf.keys(forged)

    def test_a_duplicate_key_in_the_metadata_is_refused(self) -> None:
        with pytest.raises(TufError, match="duplicate"):
            Tuf.parse(b'{"signed":{"a":1,"a":2},"signatures":[]}')

    @pytest.mark.parametrize("raw", [b"", b"[]", b'{"signed":1,"signatures":[]}', b"\xff"])
    def test_something_that_is_not_metadata_is_refused(self, raw: bytes) -> None:
        with pytest.raises(TufError):
            Tuf.parse(raw)


class WorldWithFaults(World):
    """A repository whose snapshot says what a test needs it to say."""

    def __init__(
        self,
        entries: dict[str, bytes],
        *,
        snapshot_expires: str | None = None,
        root_hash: str | None = None,
        index_meta: object = "ok",
    ) -> None:
        super().__init__(entries)
        self.snapshot_expires = snapshot_expires
        self.root_hash = root_hash
        self.index_entry = index_meta

    def snapshot(self, index: bytes | None = None) -> bytes:
        data = self.index if index is None else index
        meta: dict[str, Any] = {
            "<repo>/root.json": {
                "hashes": {"sha256": self.root_hash or hashlib.sha256(self.root_raw).hexdigest()},
                "length": len(self.root_raw),
            }
        }
        if self.index_entry == "ok":
            meta["<repo>/01-index.tar"] = {
                "hashes": {"sha256": hashlib.sha256(data).hexdigest()},
                "length": len(data),
            }
        elif self.index_entry is not None:
            meta["<repo>/01-index.tar"] = self.index_entry
        signed = {
            "_type": "Snapshot",
            "expires": self.snapshot_expires or self.expires,
            "meta": meta,
            "version": 1,
        }
        return json.dumps(self.sign(signed, ["snapshot"])).encode()


class TestTheChainsOwnChecks:
    def meta(self, world: World, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
        world.pin(monkeypatch)
        return HackageTuf.index_meta(world, NOW)  # type: ignore[arg-type]

    def test_a_good_chain_gives_the_index_length_and_hash(self, monkeypatch) -> None:
        world = World(World.entries())
        assert self.meta(world, monkeypatch) == {
            "sha256": hashlib.sha256(world.index).hexdigest(),
            "length": len(world.index),
        }

    def test_an_expired_snapshot_is_refused_though_the_timestamp_is_current(
        self, monkeypatch
    ) -> None:
        world = WorldWithFaults(World.entries(), snapshot_expires="2020-01-01T00:00:00Z")
        with pytest.raises(TufError, match="the snapshot has expired, or is not a snapshot"):
            self.meta(world, monkeypatch)

    def test_a_root_that_is_not_the_one_the_snapshot_names_is_refused(self, monkeypatch) -> None:
        world = WorldWithFaults(World.entries(), root_hash="0" * 64)
        with pytest.raises(TufError, match="the root is not the one the snapshot names"):
            self.meta(world, monkeypatch)

    @pytest.mark.parametrize(
        "entry",
        [
            None,
            "text",
            {"length": 5},
            {"hashes": {"sha256": "ab"}},
            {"hashes": {"sha256": 5}, "length": 5},
            {"hashes": {"sha256": "ab"}, "length": True},
            {"hashes": {"sha256": "ab"}, "length": "5"},
        ],
    )
    def test_an_index_with_no_stated_length_and_hash_is_refused(self, monkeypatch, entry) -> None:
        world = WorldWithFaults(World.entries(), index_meta=entry)
        with pytest.raises(TufError, match=r"states no length and SHA-256 for 01-index.tar"):
            self.meta(world, monkeypatch)


class FailingSource:
    """A source whose answers fail as a network does."""

    def __init__(self, error: Exception) -> None:
        self.error = error

    def document(self, name: str) -> bytes:
        raise self.error

    def index_range(self, start: int, length: int, sink: Callable[[bytes], None]) -> None:
        raise self.error


class TestWhatIsSaidWhenTheNetworkFails:
    @pytest.mark.parametrize(
        ("error", "said"),
        [
            (urllib.error.URLError("connection refused"), "could not be read"),
            (http.client.IncompleteRead(b"x"), "could not be read"),
            (OSError("reset"), "could not be read"),
            (ValueError("past the size cap"), "could not be read"),
        ],
    )
    def test_the_metadata_that_cannot_be_read_is_unverifiable(self, tmp_path, error, said) -> None:
        found = HackageTuf.verify(
            b"x",
            "a",
            "1.0",
            FailingSource(error),
            IndexCache(tmp_path),
            NOW,  # type: ignore[arg-type]
        )
        assert found.outcome == "unverifiable"
        assert found.detail.startswith("Hackage's metadata " + said)

    @pytest.mark.parametrize("error", [KeyError("k"), TypeError("t"), TufError("bad")])
    def test_metadata_that_does_not_verify_is_invalid(self, tmp_path, error) -> None:
        found = HackageTuf.verify(
            b"x",
            "a",
            "1.0",
            FailingSource(error),
            IndexCache(tmp_path),
            NOW,  # type: ignore[arg-type]
        )
        assert found.outcome == "invalid"
        assert found.detail.startswith("Hackage's signed metadata did not verify")

    class Cache:
        def __init__(self, error: Exception) -> None:
            self.error = error

        def ensure(self, source: object, length: int, sha256: str) -> Path:
            raise self.error

    def test_an_index_that_cannot_be_brought_up_to_date_is_unverifiable(self, monkeypatch) -> None:
        world = World(World.entries())
        world.pin(monkeypatch)
        cache = self.Cache(IndexProblem("the repository ignored the Range request"))
        found = HackageTuf.verify(b"x", "a", "1.0", world, cache, NOW)  # type: ignore[arg-type]
        assert found.outcome == "unverifiable"
        assert found.detail == (
            "the signed index could not be brought up to date: the repository ignored the Range request"
        )

    @pytest.mark.parametrize(
        "error", [urllib.error.URLError("refused"), http.client.IncompleteRead(b""), OSError("x")]
    )
    def test_an_index_that_cannot_be_fetched_is_unverifiable(self, monkeypatch, error) -> None:
        world = World(World.entries())
        world.pin(monkeypatch)
        found = HackageTuf.verify(b"x", "a", "1.0", world, self.Cache(error), NOW)  # type: ignore[arg-type]
        assert found.outcome == "unverifiable"
        assert found.detail.startswith("the signed index could not be fetched: ")


class TestAnIndexEntry:
    @staticmethod
    def target(entry: bytes, archive: bytes = ARCHIVE):
        return HackageTuf._target(entry, archive, "a", "1.0")

    @pytest.mark.parametrize(
        "entry",
        [b"\xff", b"not json", b"[]", b'{"signed": 5}', b'{"signed": {"targets": {}}}', b"null"],
    )
    def test_an_entry_that_does_not_name_its_archive_is_invalid(self, entry: bytes) -> None:
        found = self.target(entry)
        assert found.outcome == "invalid"
        assert found.detail == "the index entry of a 1.0 does not name its archive"

    def test_an_entry_that_is_not_a_targets_file_is_invalid(self) -> None:
        document = json.loads(World.package("a", "1.0", ARCHIVE))
        document["signed"]["_type"] = "Snapshot"
        found = self.target(json.dumps(document).encode())
        assert found.outcome == "invalid"
        assert found.detail == "the index entry of a 1.0 is not a targets file"

    def test_the_archive_its_target_lists_is_verified_and_a_longer_one_is_not(self) -> None:
        entry = World.package("a", "1.0", ARCHIVE)
        assert self.target(entry).outcome == "verified"
        assert self.target(entry, ARCHIVE + b"x").outcome == "invalid"
        assert self.target(entry, b"x" * len(ARCHIVE)).outcome == "invalid"


class TestCheckingARelease:
    def test_a_release_with_no_name_or_version_is_absent(self) -> None:
        assert HackageTuf.check("", "1.0", None).detail == "a package names no release"
        assert HackageTuf.check("a", "", None).outcome == "absent"

    @pytest.mark.parametrize("error", [OSError("offline"), ValueError("bad"), "registry"])
    def test_an_archive_that_cannot_be_fetched_is_unverifiable(self, monkeypatch, error) -> None:
        from cordon_scanner.intel.registry import ArchiveSources, RegistryError

        raised = RegistryError("no such release") if error == "registry" else error

        def fetch(*args: object) -> None:
            raise raised

        monkeypatch.setattr(ArchiveSources, "package_archive", staticmethod(fetch))
        found = HackageTuf.check("a", "1.0", None)
        assert found.outcome == "unverifiable"
        assert found.detail.startswith("the archive could not be fetched and checked: ")

    def test_the_archive_is_checked_against_the_signed_index_in_the_cache_directory(
        self, monkeypatch, tmp_path
    ) -> None:
        from cordon_scanner.foundation.paths import StatePaths
        from cordon_scanner.intel.provenance.releases.hackage_tuf import HackageRepository
        from cordon_scanner.intel.registry import ArchiveSources

        class Archive:
            data = ARCHIVE

        asked: list[tuple[str, str, str]] = []

        def fetch(ecosystem: str, name: str, version: str) -> Archive:
            asked.append((ecosystem, name, version))
            return Archive()

        seen: list[Any] = []

        def verify(cls: type, data: bytes, name: str, version: str, source: Any, cache: Any) -> str:
            seen.append((data, name, version, type(source), cache.directory))
            return "checked"

        monkeypatch.setattr(ArchiveSources, "package_archive", staticmethod(fetch))
        monkeypatch.setattr(StatePaths, "default_cache_dir", staticmethod(lambda: tmp_path))
        monkeypatch.setattr(HackageTuf, "verify", classmethod(verify))
        assert HackageTuf.check("a", "1.0", None) == "checked"
        assert asked == [("hackage", "a", "1.0")]
        assert seen == [(ARCHIVE, "a", "1.0", HackageRepository, tmp_path / "hackage")]


class Opened:
    """An answer of the opener `HackageRepository` makes, and the requests it was asked."""

    def __init__(
        self, body: bytes, *, status: int = 200, headers: dict[str, str] | None = None
    ) -> None:
        self.stream = io.BytesIO(body)
        self.status = status
        self.headers = headers or {}

    def __enter__(self) -> Opened:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def read(self, size: int = -1) -> bytes:
        return self.stream.read(size)


class FakeOpener:
    def __init__(self, answer: Opened) -> None:
        self.answer = answer
        self.requests: list[Any] = []

    def open(self, request: Any, timeout: float = 0) -> Opened:
        self.requests.append((request, timeout))
        return self.answer


class TestTheRepositoryOverHttps:
    @staticmethod
    def through(monkeypatch, answer: Opened) -> FakeOpener:
        from cordon_scanner.intel.provenance.releases.hackage_tuf import HackageRepository

        opener = FakeOpener(answer)
        monkeypatch.setattr(HackageRepository, "_opener", staticmethod(lambda: opener))
        return opener

    def test_the_real_opener_goes_only_to_public_addresses_and_follows_no_redirect(self) -> None:
        from cordon_scanner.intel.provenance.releases.hackage_tuf import HackageRepository

        opener = HackageRepository._opener()
        names = {type(h).__name__ for h in opener.handlers}
        assert {"NoRedirects", "PinnedHTTPS"} <= names

    def test_a_document_is_read_from_the_fixed_host(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.releases.hackage_tuf import HackageRepository

        opener = self.through(monkeypatch, Opened(b'{"a": 1}'))
        assert HackageRepository().document("root.json") == b'{"a": 1}'
        ((request, timeout),) = opener.requests
        assert request.full_url == "https://hackage.haskell.org/root.json"
        from cordon_scanner.version import USER_AGENT

        assert request.get_header("User-agent") == USER_AGENT
        assert timeout == HackageRepository.TIMEOUT

    def test_a_document_past_the_size_cap_is_refused(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.releases.hackage_tuf import HackageRepository

        monkeypatch.setattr(HackageRepository, "DOCUMENT_MAX", 10)
        self.through(monkeypatch, Opened(b"x" * 10))
        assert HackageRepository().document("root.json") == b"x" * 10
        self.through(monkeypatch, Opened(b"x" * 11))
        with pytest.raises(ValueError, match=r"root.json is past the size cap"):
            HackageRepository().document("root.json")

    def test_the_whole_index_is_asked_for_without_a_range(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.releases.hackage_tuf import HackageRepository

        opener = self.through(monkeypatch, Opened(b"abcdef"))
        got: list[bytes] = []
        HackageRepository().index_range(0, 6, got.append)
        assert b"".join(got) == b"abcdef"
        ((request, _),) = opener.requests
        assert request.full_url == "https://hackage.haskell.org/01-index.tar"
        assert request.get_header("Range") is None

    def test_a_tail_is_asked_for_with_the_range_and_must_be_answered_with_it(
        self, monkeypatch
    ) -> None:
        from cordon_scanner.intel.provenance.releases.hackage_tuf import HackageRepository

        answer = Opened(b"def", status=206, headers={"Content-Range": "bytes 3-5/6"})
        opener = self.through(monkeypatch, answer)
        got: list[bytes] = []
        HackageRepository().index_range(3, 6, got.append)
        assert b"".join(got) == b"def"
        assert opener.requests[0][0].get_header("Range") == "bytes=3-5"

    @pytest.mark.parametrize(
        ("answer", "message"),
        [
            (Opened(b"abcdef", status=200), "ignored the Range request"),
            (
                Opened(b"def", status=206, headers={"Content-Range": "bytes 0-2/6"}),
                "another range than the one asked",
            ),
            (Opened(b"def", status=206), "another range than the one asked"),
            (
                Opened(b"defg", status=206, headers={"Content-Range": "bytes 3-5/6"}),
                "more bytes than the snapshot's length",
            ),
        ],
    )
    def test_a_repository_that_answers_wrongly_is_refused(
        self, monkeypatch, answer, message
    ) -> None:
        from cordon_scanner.intel.provenance.releases.hackage_tuf import HackageRepository

        self.through(monkeypatch, answer)
        with pytest.raises(IndexProblem, match=message):
            HackageRepository().index_range(3, 6, lambda piece: None)


class TestTufRefusals:
    @staticmethod
    def root_with(public: Any) -> dict[str, Any]:
        from cordon_scanner.intel.provenance.releases.tuf import CanonicalJson, Tuf

        key = {"keytype": Tuf.ED25519, "keyval": {"public": public}}
        return {"keys": {hashlib.sha256(CanonicalJson.dumps(key)).hexdigest(): key}}

    @pytest.mark.parametrize(
        ("public", "why"),
        [("!!", "does not decode"), (base64.b64encode(b"x" * 31).decode(), "wrong length")],
    )
    def test_a_root_key_that_is_not_an_ed25519_key_is_refused(self, public: str, why: str) -> None:
        from cordon_scanner.intel.provenance.releases.tuf import Tuf, TufError

        with pytest.raises(TufError, match=why):
            Tuf.keys(self.root_with(public))

    def test_no_threshold_or_an_unreadable_signature_signs_nothing(self) -> None:
        from cordon_scanner.intel.provenance.releases.tuf import Tuf

        document = {
            "signed": {},
            "signatures": [{"keyid": "k", "method": Tuf.ED25519, "sig": "!!"}],
        }
        assert not Tuf.signed_by(document, ["k"], 0, {"k": b"x" * 32})
        assert not Tuf.signed_by(document, ["k"], 1, {"k": b"x" * 32})

    def test_a_role_the_root_does_not_name_is_refused(self) -> None:
        from cordon_scanner.intel.provenance.releases.tuf import Tuf, TufError

        with pytest.raises(TufError, match="names no role timestamp"):
            Tuf.role({"signed": {}, "signatures": []}, {"roles": {}}, "timestamp")

    @pytest.mark.parametrize("expires", [None, "not a date"])
    def test_metadata_without_a_readable_expiry_is_expired(self, expires: Any) -> None:
        from cordon_scanner.intel.provenance.releases.tuf import Tuf

        assert Tuf.expired({"expires": expires}, dt.datetime(2026, 1, 1, tzinfo=dt.UTC))


class TestTheIndexEdges:
    def test_a_lock_held_past_the_wait_is_refused_and_one_released_is_taken(
        self, monkeypatch, tmp_path
    ) -> None:
        from cordon_scanner.intel.provenance.releases import hackage_index
        from cordon_scanner.intel.provenance.releases.hackage_index import IndexCache, IndexProblem

        answers = iter([False, True])
        monkeypatch.setattr(
            hackage_index.FileLocks, "take", staticmethod(lambda lock: next(answers))
        )
        monkeypatch.setattr(hackage_index.time, "sleep", lambda seconds: None)
        cache = IndexCache(tmp_path)
        cache._take(0)  # taken on the second try
        monkeypatch.setattr(hackage_index.FileLocks, "take", staticmethod(lambda lock: False))
        monkeypatch.setattr(IndexCache, "LOCK_WAIT", -1.0)
        with pytest.raises(IndexProblem, match="another scan"):
            cache._take(0)

    @staticmethod
    def tar(tmp_path, name: str, body: bytes) -> Any:
        path = tmp_path / "01-index.tar"
        with tarfile.open(path, "w", format=tarfile.GNU_FORMAT) as archive:
            member = tarfile.TarInfo(name)
            member.size = len(body)
            archive.addfile(member, io.BytesIO(body))
        return path

    def test_a_long_name_record_past_any_real_size_is_refused(self, monkeypatch, tmp_path) -> None:
        from cordon_scanner.intel.provenance.releases.hackage_index import IndexProblem, TarIndex

        path = self.tar(tmp_path, "p/" + "n" * 120 + "/p.cabal", b"x")
        monkeypatch.setattr(TarIndex, "MAX_NAME", 1)
        with pytest.raises(IndexProblem, match="name record"):
            TarIndex._walk(path)

    def test_an_entry_past_any_real_size_is_refused(self, monkeypatch, tmp_path) -> None:
        from cordon_scanner.intel.provenance.releases.hackage_index import IndexProblem, TarIndex

        path = self.tar(tmp_path, "p/1/package.json", b"xyz")
        monkeypatch.setattr(TarIndex, "MAX_ENTRY", 2)
        with pytest.raises(IndexProblem, match="package entry"):
            TarIndex.read(path, "p/1/package.json")
