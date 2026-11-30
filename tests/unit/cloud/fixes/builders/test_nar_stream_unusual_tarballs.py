"""The NAR hash of tarballs that leave out what a git archive always has: no entries at all, no directory entries for the
folders files sit in, a directory under a file, and a body that stops early."""

from __future__ import annotations

import gzip
import io
import tarfile

import pytest

from cordon_scanner.cloud.fix_builders.hosts.nar_stream import (
    File,
    Folder,
    Link,
    NarRefused,
    NarStream,
)
from kits.cloudfixkit import Chunks, Reference, Trees


class Tars:
    @staticmethod
    def of(members: list[tuple[str, bytes]]) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
            top = tarfile.TarInfo("o-r-abc/")
            top.type, top.mode = tarfile.DIRTYPE, 0o755
            tar.addfile(top)
            for name, contents in members:
                info = tarfile.TarInfo(f"o-r-abc/{name}")
                info.size = len(contents)
                tar.addfile(info, io.BytesIO(contents))
        return buffer.getvalue()


class TestUnusualTarballs:
    def test_a_tarball_with_no_entry_is_refused(self) -> None:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz"):
            pass
        with pytest.raises(NarRefused, match="is empty"):
            NarStream.of(Chunks.chunks(buffer.getvalue()))

    def test_folders_that_only_their_files_name_are_made_and_hash_as_if_listed(self) -> None:
        tree = {b"a": {b"b": {b"c.txt": b"hello"}, b"d.txt": b"x"}}
        tarball = Trees.tarball(tree, order=[(b"a/b/c.txt", b"hello"), (b"a/d.txt", b"x")])
        digest, _, _ = NarStream.of(Chunks.chunks(tarball))
        assert digest == Reference.of(Trees.reference(tree))

    def test_a_directory_under_a_file_is_refused(self) -> None:
        tarball = Tars.of([("a", b"file"), ("a/b.txt", b"x")])
        with pytest.raises(NarRefused, match="directory under a file"):
            NarStream.of(Chunks.chunks(tarball))

    def test_a_body_that_stops_before_its_size_is_a_tarball_that_could_not_be_read(self) -> None:
        raw = gzip.decompress(Tars.of([("a.txt", b"0123456789")]))
        cut = gzip.compress(raw[: raw.index(b"0123456789") + 3])
        with pytest.raises(NarRefused, match="could not be read"):
            NarStream.of(Chunks.chunks(cut))


class Body:
    """A member's body that gives what it was told to and then nothing."""

    def __init__(self, data: bytes) -> None:
        self.data = data

    def read(self, size: int) -> bytes:
        taken, self.data = self.data[:size], self.data[size:]
        return taken


class Reader:
    """A tar reader that hands out one body for any member."""

    def __init__(self, body: Body | None) -> None:
        self.body = body

    def extractfile(self, member: object) -> Body | None:
        return self.body


class TestWhatTheReaderRefusesWhenTheTarReaderMisbehaves:
    @staticmethod
    def member(size: int) -> tarfile.TarInfo:
        info = tarfile.TarInfo("o-r-abc/a.txt")
        info.size = size
        return info

    def test_a_body_that_ends_before_its_size_is_refused(self) -> None:
        file = File(False, 10)
        with pytest.raises(NarRefused, match="ends inside a file"):
            NarStream().receive(Reader(Body(b"abc")), self.member(10), file)  # type: ignore[arg-type]
        assert not file.complete

    def test_a_member_with_no_body_is_refused(self) -> None:
        with pytest.raises(NarRefused, match="ends inside a file"):
            NarStream().receive(Reader(None), self.member(5), File(False, 5))  # type: ignore[arg-type]

    def test_a_whole_body_completes_the_file(self) -> None:
        file = File(False, 3)
        NarStream().receive(Reader(Body(b"abc")), self.member(3), file)  # type: ignore[arg-type]
        assert file.complete and bytes(file.content) == b"abc"

    def test_a_folder_already_finished_is_whole(self) -> None:
        folder = Folder()
        folder.finished = True
        assert NarStream().pump(folder) is True

    def test_a_file_that_is_not_whole_cannot_be_put_in_order(self) -> None:
        stream = NarStream()
        stream.root.children[b"a"] = File(False, 1)
        stream.root.open_child = b"a"
        with pytest.raises(NarRefused, match="could not be put in order"):
            stream.finish()

    def test_a_link_left_as_the_open_entry_is_closed_and_the_folder_waits_to_be_closed(
        self,
    ) -> None:
        stream = NarStream()
        stream.root.children[b"l"] = Link(b"target")
        stream.root.open_child = b"l"
        assert stream.pump(stream.root) is False
        assert stream.root.open_child is None
