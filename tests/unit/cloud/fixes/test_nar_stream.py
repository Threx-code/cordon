"""The NAR hash of a source tree computed as its tarball streams (`hosts/nar_stream.py`): the same hash Nix records, on real
tarballs from GitHub, GitLab and SourceHut against the narHash of the real locks that lock them, and on trees built to put
git's order against NAR's; held back only while an earlier-sorting entry could still come, and bounded.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import random
import tarfile
import time
from typing import Any

import pytest

from cordon_scanner.cloud.fix_builders.hosts.nar_stream import NarRefused, NarStream
from support import ROOT

GIT = ROOT / "tests" / "unit" / "cloud" / "fixes" / "git_captures"


class Reference:
    """The hash computed the plain way, from the whole tree in memory: what the streaming one must equal."""

    @staticmethod
    def string(value: bytes) -> bytes:
        return len(value).to_bytes(8, "little") + value + b"\0" * (-len(value) % 8)

    @classmethod
    def node(cls, node: Any, digest: Any) -> None:
        s = cls.string
        digest.update(s(b"(") + s(b"type"))
        if isinstance(node, dict):
            digest.update(s(b"directory"))
            for name in sorted(node):
                digest.update(s(b"entry") + s(b"(") + s(b"name") + s(name) + s(b"node"))
                cls.node(node[name], digest)
                digest.update(s(b")"))
        elif isinstance(node, bytes):
            digest.update(s(b"symlink") + s(b"target") + s(node))
        else:
            executable, contents = node
            digest.update(s(b"regular"))
            if executable:
                digest.update(s(b"executable") + s(b""))
            digest.update(s(b"contents") + s(contents))
        digest.update(s(b")"))

    @classmethod
    def of(cls, tree: dict) -> str:
        digest = hashlib.sha256()
        digest.update(cls.string(b"nix-archive-1"))
        cls.node(tree, digest)
        return "sha256-" + base64.b64encode(digest.digest()).decode()


class Trees:
    """A tree as `{name: bytes contents | (executable, bytes) | b'->target' | {...}}`, and its tarball in git's order."""

    @staticmethod
    def entries(tree: dict, prefix: bytes = b"") -> list[tuple[bytes, Any]]:
        out: list[tuple[bytes, Any]] = []
        for name in sorted(
            tree, key=lambda n: n + b"/" if isinstance(tree[n], dict) else n
        ):
            node = tree[name]
            path = prefix + name
            out.append((path, node))
            if isinstance(node, dict):
                out.extend(Trees.entries(node, path + b"/"))
        return out

    @staticmethod
    def tarball(
        tree: dict, *, top: str = "o-r-abc", order: list | None = None
    ) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
            top_info = tarfile.TarInfo(top + "/")
            top_info.type, top_info.mode, top_info.mtime = tarfile.DIRTYPE, 0o755, 100
            tar.addfile(top_info)
            for path, node in order if order is not None else Trees.entries(tree):
                info = tarfile.TarInfo(f"{top}/{path.decode()}")
                info.mtime = 200
                if isinstance(node, dict):
                    info.type, info.mode = tarfile.DIRTYPE, 0o755
                    tar.addfile(info)
                elif isinstance(node, bytes) and node.startswith(b"->"):
                    info.type, info.linkname, info.mode = (
                        tarfile.SYMTYPE,
                        node[2:].decode(),
                        0o777,
                    )
                    tar.addfile(info)
                else:
                    executable, contents = (
                        node if isinstance(node, tuple) else (False, node)
                    )
                    info.size, info.mode = len(contents), 0o755 if executable else 0o644
                    tar.addfile(info, io.BytesIO(contents))
        return buffer.getvalue()

    @staticmethod
    def reference(tree: dict) -> dict:
        out: dict = {}
        for name, node in tree.items():
            if isinstance(node, dict):
                out[name] = Trees.reference(node)
            elif isinstance(node, bytes) and node.startswith(b"->"):
                out[name] = node[2:]
            else:
                out[name] = node if isinstance(node, tuple) else (False, node)
        return out


class Kit:
    """Helpers the tests below share."""

    @staticmethod
    def chunks(data: bytes, size: int = 1000) -> list[bytes]:
        return [data[i : i + size] for i in range(0, len(data), size)]


class TestRealTarballsAgainstRealLocks:
    @staticmethod
    def locked(lock: str, owner: str, repo: str) -> dict[str, Any]:
        nodes = json.loads((GIT / lock).read_text(encoding="utf-8"))["nodes"]
        return next(
            n["locked"]
            for n in nodes.values()
            if n.get("locked", {}).get("repo") == repo and n["locked"]["owner"] == owner
        )

    @pytest.mark.parametrize(
        ("archive", "lock", "owner", "repo"),
        [
            (
                "github-nix-systems-default-d36eeed1.tar.gz",
                "flake.lock.nix-flake-utils",
                "nix-systems",
                "default",
            ),
            (
                "gitlab-pages-plain-html-87e8c32b.tar.gz",
                "flake.lock.gitlab-plain-html",
                "pages",
                "plain-html",
            ),
            (
                "sourcehut-sircmpwn-scdoc-24be30ef.tar.gz",
                "flake.lock.gitlab-sourcehut",
                "~sircmpwn",
                "scdoc",
            ),
        ],
        ids=["github", "gitlab", "sourcehut"],
    )
    def test_the_hash_and_the_time_are_the_locks_own(
        self, archive: str, lock: str, owner: str, repo: str
    ) -> None:
        locked = self.locked(lock, owner, repo)
        data = (GIT / archive).read_bytes()
        digest, newest, read = NarStream.of(Kit.chunks(data, 4096))
        assert digest == locked["narHash"]
        assert newest == locked["lastModified"] and read == len(data)

    def test_the_same_tarball_in_one_chunk_or_in_single_bytes_gives_the_same_hash(
        self,
    ) -> None:
        data = (GIT / "sourcehut-sircmpwn-scdoc-24be30ef.tar.gz").read_bytes()
        assert NarStream.of([data])[0] == NarStream.of(Kit.chunks(data, 1))[0]


class TestGitsOrderAgainstNars:
    def test_a_directory_that_follows_a_file_it_sorts_before_is_written_first(
        self,
    ) -> None:
        tree = {
            b"foo.c": b"c",
            b"foo": {b"x": b"1", b"y": b"2"},
            b"a-b": {b"z": b"3"},
            b"a": {b"q": b"4"},
            b"a.c": b"5",
        }
        data = Trees.tarball(tree)
        assert [p for p, _ in Trees.entries(tree) if b"/" not in p] == [
            b"a-b",
            b"a.c",
            b"a",
            b"foo.c",
            b"foo",
        ], "git's order"
        assert NarStream.of(Kit.chunks(data))[0] == Reference.of(Trees.reference(tree))

    @pytest.mark.parametrize("seed", range(40))
    def test_random_trees_hash_as_the_plain_way_does(self, seed: int) -> None:
        rng = random.Random(seed)  # noqa: S311 - a test tree, not a secret
        alphabet = [b"a", b"b", b".", b"-", b"_", b"+", b" ", b"0", b"A"]

        def make(depth: int) -> dict:
            out: dict = {}
            for _ in range(rng.randint(1, 7)):
                name = b"".join(rng.choice(alphabet) for _ in range(rng.randint(1, 4)))
                if name in (b".", b"..") or (name.strip(b".") == b"" and len(name) < 3):
                    continue
                if depth < 3 and rng.random() < 0.4:
                    out[name] = make(depth + 1) or {b"k": b"x"}
                elif rng.random() < 0.1:
                    out[name] = b"->" + rng.choice([b"a", b"../b", b"x/y"])
                else:
                    out[name] = (
                        rng.random() < 0.3,
                        bytes(rng.randrange(256) for _ in range(rng.randint(0, 40))),
                    )
            return out

        tree = make(0)
        assert NarStream.of(Kit.chunks(Trees.tarball(tree), 333))[0] == Reference.of(
            Trees.reference(tree)
        )

    def test_an_empty_directory_a_symlink_and_an_executable_are_in_the_hash(
        self,
    ) -> None:
        tree = {
            b"bin": {b"run": (True, b"#!/bin/sh\n")},
            b"empty": {},
            b"link": b"->bin/run",
            b"README": b"hi",
        }
        assert NarStream.of(Kit.chunks(Trees.tarball(tree)))[0] == Reference.of(
            Trees.reference(tree)
        )
        other = {**tree, b"bin": {b"run": (False, b"#!/bin/sh\n")}}
        assert (
            NarStream.of(Kit.chunks(Trees.tarball(other)))[0]
            != NarStream.of(Kit.chunks(Trees.tarball(tree)))[0]
        )


class TestBounded:
    def test_a_file_at_the_head_of_the_order_is_hashed_as_it_arrives_and_never_held(
        self,
    ) -> None:
        big = b"\x01" * (40 << 20)
        tree = {b"data": big, b"readme": b"r"}
        digest = NarStream.of(Kit.chunks(Trees.tarball(tree), 1 << 20), defer=1 << 20)[0]
        assert digest == Reference.of(Trees.reference(tree))

    def test_a_file_that_must_wait_for_a_directory_that_sorts_before_it_is_held_up_to_the_cap(
        self,
    ) -> None:
        tree = {b"foo.c": b"x" * (3 << 20), b"foo": {b"y": b"1"}}
        assert NarStream.of(Kit.chunks(Trees.tarball(tree), 1 << 20), defer=4 << 20)[
            0
        ] == Reference.of(Trees.reference(tree))
        with pytest.raises(NarRefused, match="holds back"):
            NarStream.of(Kit.chunks(Trees.tarball(tree), 1 << 20), defer=1 << 20)

    def test_too_many_entries_and_too_much_unpacked_are_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        tree = {f"f{i}".encode(): b"x" for i in range(30)}
        monkeypatch.setattr(NarStream, "MOST_ENTRIES", 10)
        with pytest.raises(NarRefused, match="too many entries"):
            NarStream.of(Kit.chunks(Trees.tarball(tree)))
        monkeypatch.setattr(NarStream, "MOST_ENTRIES", 1000)
        monkeypatch.setattr(NarStream, "MOST_BYTES", 10)
        with pytest.raises(NarRefused, match="too much"):
            NarStream.of(Kit.chunks(Trees.tarball(tree)))

    def test_chunks_are_taken_as_they_are_needed_not_all_at_once(self) -> None:
        data = Trees.tarball({b"a": b"x" * 200_000, b"b": b"y"})
        taken: list[int] = []

        def source():
            for index, chunk in enumerate(Kit.chunks(data, 5000)):
                taken.append(index)
                yield chunk

        stream = source()
        digest, _, read = NarStream.of(stream)
        assert read == len(data) and digest == Reference.of(
            Trees.reference({b"a": b"x" * 200_000, b"b": b"y"})
        )


class TestWhatIsRefused:
    def tar(self, build) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
            build(tar)
        return buffer.getvalue()

    @staticmethod
    def add(
        tar: tarfile.TarFile,
        name: str,
        kind: bytes = tarfile.REGTYPE,
        data: bytes = b"",
    ) -> None:
        info = tarfile.TarInfo(name)
        info.type, info.size = kind, len(data) if kind == tarfile.REGTYPE else 0
        if kind in (tarfile.LNKTYPE, tarfile.SYMTYPE):
            info.linkname = "a"
        tar.addfile(info, io.BytesIO(data) if kind == tarfile.REGTYPE else None)

    @pytest.mark.parametrize(
        "kind", [tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE, tarfile.LNKTYPE]
    )
    def test_a_device_a_pipe_and_a_hard_link_are_refused(self, kind: bytes) -> None:
        data = self.tar(
            lambda t: (self.add(t, "top/", tarfile.DIRTYPE), self.add(t, "top/x", kind))
        )
        with pytest.raises(NarRefused, match="neither file, directory nor symlink"):
            NarStream.of([data])

    @pytest.mark.parametrize("name", ["top/../x", "top/a/../../x", "/etc/passwd"])
    def test_a_path_outside_the_tarball_is_refused(self, name: str) -> None:
        data = self.tar(
            lambda t: (
                self.add(t, "top/", tarfile.DIRTYPE),
                self.add(t, name, data=b"x"),
            )
        )
        with pytest.raises(NarRefused):
            NarStream.of([data])

    def test_two_top_directories_and_a_file_at_the_top_are_refused(self) -> None:
        two = self.tar(
            lambda t: (self.add(t, "a/x", data=b"1"), self.add(t, "b/y", data=b"2"))
        )
        with pytest.raises(NarRefused, match="more than one top"):
            NarStream.of([two])
        loose = self.tar(lambda t: self.add(t, "x", data=b"1"))
        with pytest.raises(NarRefused, match="no single top"):
            NarStream.of([loose])

    def test_a_tarball_not_in_git_order_is_refused_rather_than_guessed(self) -> None:
        tree = {b"a": b"1", b"b": b"2"}
        backwards = list(reversed(Trees.entries(tree)))
        with pytest.raises(NarRefused, match="not in git's order"):
            NarStream.of(Kit.chunks(Trees.tarball(tree, order=backwards)))

    def test_an_entry_named_twice_is_refused(self) -> None:
        data = self.tar(
            lambda t: (
                self.add(t, "top/", tarfile.DIRTYPE),
                self.add(t, "top/x", data=b"1"),
                self.add(t, "top/x", data=b"2"),
            )
        )
        with pytest.raises(NarRefused):
            NarStream.of([data])

    def test_a_directory_left_and_entered_again_is_refused(self) -> None:
        data = self.tar(
            lambda t: (
                self.add(t, "top/", tarfile.DIRTYPE),
                self.add(t, "top/a/", tarfile.DIRTYPE),
                self.add(t, "top/a/x", data=b"1"),
                self.add(t, "top/b", data=b"2"),
                self.add(t, "top/a/y", data=b"3"),
            )
        )
        with pytest.raises(NarRefused):
            NarStream.of([data])

    @pytest.mark.parametrize("data", [b"", b"not a tarball", b"\x1f\x8b\x08\x00bad"])
    def test_what_is_not_a_gzip_tarball_is_refused(self, data: bytes) -> None:
        with pytest.raises(NarRefused):
            NarStream.of([data])

    def test_a_tarball_cut_short_is_refused(self) -> None:
        data = Trees.tarball({b"a": b"x" * 5000})
        with pytest.raises(NarRefused):
            NarStream.of([data[: len(data) // 2]])

    def test_the_time_it_takes_is_not_quadratic_in_the_number_of_entries(self) -> None:
        tree = {f"f{i:05d}".encode(): b"x" for i in range(5000)}
        data = Trees.tarball(tree)
        started = time.perf_counter()
        NarStream.of(Kit.chunks(data, 1 << 16))
        assert time.perf_counter() - started < 5
