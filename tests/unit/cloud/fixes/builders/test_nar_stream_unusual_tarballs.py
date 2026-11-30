"""The NAR hash of tarballs that leave out what a git archive always has: no entries at all, no directory entries for the
folders files sit in, a directory under a file, and a body that stops early."""

from __future__ import annotations

import gzip
import io
import tarfile

import pytest
from test_nar_stream import Kit, Reference, Trees

from cordon_scanner.cloud.fix_builders.hosts.nar_stream import NarRefused, NarStream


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
            NarStream.of(Kit.chunks(buffer.getvalue()))

    def test_folders_that_only_their_files_name_are_made_and_hash_as_if_listed(self) -> None:
        tree = {b"a": {b"b": {b"c.txt": b"hello"}, b"d.txt": b"x"}}
        tarball = Trees.tarball(tree, order=[(b"a/b/c.txt", b"hello"), (b"a/d.txt", b"x")])
        digest, _, _ = NarStream.of(Kit.chunks(tarball))
        assert digest == Reference.of(Trees.reference(tree))

    def test_a_directory_under_a_file_is_refused(self) -> None:
        tarball = Tars.of([("a", b"file"), ("a/b.txt", b"x")])
        with pytest.raises(NarRefused, match="directory under a file"):
            NarStream.of(Kit.chunks(tarball))

    def test_a_body_that_stops_before_its_size_is_a_tarball_that_could_not_be_read(self) -> None:
        raw = gzip.decompress(Tars.of([("a.txt", b"0123456789")]))
        cut = gzip.compress(raw[: raw.index(b"0123456789") + 3])
        with pytest.raises(NarRefused, match="could not be read"):
            NarStream.of(Kit.chunks(cut))
