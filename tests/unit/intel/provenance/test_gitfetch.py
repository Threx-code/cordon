"""git's own protocol, read here (`intel/gitfetch`), and the content proof built on it.

The packfile below is written by hand to git's pack format -- a blob, a blob stored as an offset
delta, a blob stored as a reference delta, trees and a commit -- so that delta resolution and the
tree walk are checked against bytes whose ids are known.
"""

from __future__ import annotations

import hashlib
import struct
import zlib

import pytest

from cordon_scanner.intel.provenance.gitfetch import GitFetchError, GitPack


class Pack:
    """A packfile, built object by object."""

    @staticmethod
    def oid(kind: bytes, content: bytes) -> str:
        return hashlib.sha1(kind + b" %d\0" % len(content) + content).hexdigest()  # noqa: S324

    @staticmethod
    def header(kind: int, size: int) -> bytes:
        out = bytearray([(kind << 4) | (size & 0x0F)])
        size >>= 4
        while size:
            out[-1] |= 0x80
            out.append(size & 0x7F)
            size >>= 7
        return bytes(out)

    @staticmethod
    def varint(value: int) -> bytes:
        out = bytearray()
        while True:
            byte = value & 0x7F
            value >>= 7
            out.append(byte | (0x80 if value else 0))
            if not value:
                return bytes(out)

    @staticmethod
    def delta(base: bytes, suffix: bytes) -> bytes:
        """A delta that copies all of `base`, then inserts `suffix`."""
        copy = bytes([0x80 | 0x10, len(base)])  # offset 0, one size byte
        return (
            Pack.varint(len(base))
            + Pack.varint(len(base) + len(suffix))
            + copy
            + bytes([len(suffix)])
            + suffix
        )

    @staticmethod
    def offset(distance: int) -> bytes:
        out = [distance & 0x7F]
        distance >>= 7
        while distance:
            distance -= 1
            out.insert(0, 0x80 | (distance & 0x7F))
            distance >>= 7
        return bytes(out)

    @staticmethod
    def tree(entries: list[tuple[bytes, bytes, str]]) -> bytes:
        return b"".join(
            mode + b" " + name + b"\0" + bytes.fromhex(oid) for mode, name, oid in entries
        )

    @staticmethod
    def build() -> tuple[bytes, str, dict[str, str]]:
        a = b"hello\n"
        b = a + b"world\n"
        c = a + b"again\n"
        id_a, id_b, id_c = (Pack.oid(b"blob", x) for x in (a, b, c))
        sub = Pack.tree([(b"100644", b"b.txt", id_b), (b"100644", b"c.txt", id_c)])
        id_sub = Pack.oid(b"tree", sub)
        root = Pack.tree([(b"100644", b"a.txt", id_a), (b"40000", b"dir", id_sub)])
        id_root = Pack.oid(b"tree", root)
        commit = f"tree {id_root}\nauthor a <a> 0 +0000\ncommitter a <a> 0 +0000\n\nm\n".encode()
        id_commit = Pack.oid(b"commit", commit)

        body = bytearray()
        offsets: list[int] = []

        def add(raw: bytes) -> None:
            offsets.append(12 + len(body))
            body.extend(raw)

        add(Pack.header(3, len(a)) + zlib.compress(a))
        delta_b = Pack.delta(a, b"world\n")
        here = 12 + len(body)
        add(Pack.header(6, len(delta_b)) + Pack.offset(here - offsets[0]) + zlib.compress(delta_b))
        delta_c = Pack.delta(a, b"again\n")
        add(Pack.header(7, len(delta_c)) + bytes.fromhex(id_a) + zlib.compress(delta_c))
        for kind, raw in ((2, sub), (2, root), (1, commit)):
            add(Pack.header(kind, len(raw)) + zlib.compress(raw))
        pack = b"PACK" + struct.pack(">II", 2, 6) + bytes(body)
        return pack, id_commit, {"a.txt": id_a, "dir/b.txt": id_b, "dir/c.txt": id_c}


class TestThePack:
    def test_deltas_resolve_and_the_tree_is_walked(self) -> None:
        pack, commit, expected = Pack.build()
        objects = GitPack.read(pack)
        assert GitPack.files(objects, commit) == expected

    def test_a_blob_id_is_gits(self) -> None:
        assert (
            GitPack.blob_id(b"") == "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
        )  # git's empty blob
        assert GitPack.blob_id(b"hello\n") == "ce013625030ba8dba906f756967f9e9ca394464a"

    def test_a_delta_whose_base_is_absent_is_an_error(self) -> None:
        delta = Pack.delta(b"x", b"y")
        body = Pack.header(7, len(delta)) + b"\x11" * 20 + zlib.compress(delta)
        with pytest.raises(GitFetchError):
            GitPack.read(b"PACK" + struct.pack(">II", 2, 1) + body)

    def test_not_a_pack_is_an_error(self) -> None:
        with pytest.raises(GitFetchError):
            GitPack.read(b"<html>")


class TestACutShortAnswer:
    def test_an_incomplete_read_is_a_fetch_error(self, monkeypatch) -> None:
        import http.client
        import urllib.request

        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        def urlopen(request, timeout=0):
            raise http.client.IncompleteRead(b"partial")

        monkeypatch.setattr(urllib.request, "urlopen", urlopen)
        with pytest.raises(GitFetchError, match="cut short"):
            GitFetch._request("https://example.invalid/x.git/info/refs", None)


class Wire:
    """git's smart-HTTP answers for `GitFetch`, served from a stand-in for `urlopen`."""

    @staticmethod
    def pkt(data: bytes) -> bytes:
        return b"%04x" % (len(data) + 4) + data

    @staticmethod
    def v2_refs(features: bytes) -> bytes:
        return (
            b"".join(
                Wire.pkt(line)
                for line in (
                    b"version 2\n",
                    b"agent=git/2\n",
                    b"fetch=" + features + b"\n",
                )
            )
            + b"0000"
        )

    @staticmethod
    def v2_fetch(pack: bytes) -> bytes:
        return (
            Wire.pkt(b"packfile\n")
            + Wire.pkt(b"\x02counting\n")
            + Wire.pkt(b"\x01" + pack)
            + b"0000"
        )

    @staticmethod
    def v0_refs(want: str, capabilities: bytes) -> bytes:
        return (
            Wire.pkt(b"# service=git-upload-pack\n")
            + b"0000"
            + Wire.pkt(want.encode() + b" HEAD\0" + capabilities + b"\n")
            + b"0000"
        )

    @staticmethod
    def v0_fetch(want: str, pack: bytes) -> bytes:
        return Wire.pkt(b"NAK\n") + Wire.pkt(b"\x02progress\n") + Wire.pkt(b"\x01" + pack) + b"0000"


class Answer:
    def __init__(self, data: bytes, url: str) -> None:
        import io

        self.stream = io.BytesIO(data)
        self.url = url

    def __enter__(self) -> Answer:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def read(self, size: int = -1) -> bytes:
        return self.stream.read(size)

    def geturl(self) -> str:
        return self.url


class Server:
    """Serves `answers[url]` for a GET of the refs and a POST of the fetch, noting each request."""

    def __init__(self, monkeypatch, answers: dict[str, tuple[bytes, str] | bytes]) -> None:
        import urllib.request

        self.asked: list[tuple[str, bytes | None, dict[str, str]]] = []
        self.answers = answers
        monkeypatch.setattr(urllib.request, "urlopen", self.urlopen)

    def urlopen(self, request, timeout=0):
        self.asked.append((request.full_url, request.data, dict(request.header_items())))
        answer = self.answers[request.full_url]
        data, url = answer if isinstance(answer, tuple) else (answer, request.full_url)
        return Answer(data, url)

    def posted(self) -> str:
        body = next(data for _, data, _ in self.asked if data is not None)
        return body.decode()


REPO = "https://git.example.org/o/r"
REFS = f"{REPO}.git/info/refs?service=git-upload-pack"
FETCH = f"{REPO}.git/git-upload-pack"


class TestARequest:
    def test_the_headers_name_the_protocol_and_the_body_kind(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        server = Server(monkeypatch, {REFS: b"refs", FETCH: b"pack"})
        GitFetch._request(REFS, None)
        GitFetch._request(FETCH, b"body")
        get, post = server.asked[0][2], server.asked[1][2]
        assert get["Git-protocol"] == "version=2"
        assert "Content-type" not in get
        assert post["Content-type"] == "application/x-git-upload-pack-request"
        assert post["Accept"] == "application/x-git-upload-pack-result"

    def test_the_answer_and_where_it_came_from_are_returned(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        Server(monkeypatch, {REFS: (b"refs", "https://other.example.org/x")})
        assert GitFetch._request(REFS, None) == (b"refs", "https://other.example.org/x")

    def test_a_redirect_off_https_is_refused(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        Server(monkeypatch, {REFS: (b"refs", "http://other.example.org/x")})
        with pytest.raises(GitFetchError, match="redirected off https"):
            GitFetch._request(REFS, None)

    def test_an_answer_over_the_limit_is_refused(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance import gitfetch

        Server(monkeypatch, {REFS: b"x" * 100})
        monkeypatch.setattr(gitfetch, "MAX_PACK_BYTES", 10)
        with pytest.raises(GitFetchError, match="response too large"):
            gitfetch.GitFetch._request(REFS, None)

    def test_an_answer_at_the_limit_is_taken(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance import gitfetch

        Server(monkeypatch, {REFS: b"x" * 10})
        monkeypatch.setattr(gitfetch, "MAX_PACK_BYTES", 10)
        assert gitfetch.GitFetch._request(REFS, None)[0] == b"x" * 10

    def test_a_server_that_takes_too_long_is_refused(self, monkeypatch) -> None:
        import itertools
        import time

        from cordon_scanner.intel.provenance import gitfetch

        Server(monkeypatch, {REFS: b"x" * 100})
        monkeypatch.setattr(gitfetch, "DEADLINE_SECONDS", 5.0)
        clock = itertools.chain([0.0, 1.0, 2.0], itertools.repeat(100.0))
        monkeypatch.setattr(time, "monotonic", lambda: next(clock))
        with pytest.raises(GitFetchError, match="too long"):
            gitfetch.GitFetch._request(REFS, None)


class TestThePacketLines:
    def test_a_packet_is_its_length_in_hex_then_the_text(self) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        assert GitFetch._pkt("want\n") == b"0009want\n"
        assert GitFetch._pkt("é") == b"0006\xc3\xa9"

    def test_flush_delim_and_end_packets_read_as_none(self) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        data = b"0006ab" + b"0000" + b"0001" + b"0002" + b"0006c\n"
        assert GitFetch._lines(data) == [b"ab", None, None, None, b"c\n"]


class TestFetchingOverProtocolV2:
    def test_the_tree_of_a_commit_is_read_with_shallow_and_filter(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        pack, commit, expected = Pack.build()
        server = Server(
            monkeypatch,
            {REFS: Wire.v2_refs(b"shallow filter"), FETCH: Wire.v2_fetch(pack)},
        )
        assert GitFetch.tree(REPO, commit) == expected
        body = server.posted()
        assert "command=fetch" in body
        assert f"want {commit}\n" in body
        assert "deepen 1\n" in body
        assert "filter blob:none\n" in body
        assert body.endswith("0009done\n0000")

    def test_neither_shallow_nor_filter_is_asked_when_not_offered(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        pack, commit, _ = Pack.build()
        server = Server(monkeypatch, {REFS: Wire.v2_refs(b""), FETCH: Wire.v2_fetch(pack)})
        GitFetch.tree(REPO, commit)
        assert "deepen" not in server.posted()
        assert "filter" not in server.posted()

    def test_a_blob_is_asked_for_without_the_filter(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        pack, _, expected = Pack.build()
        server = Server(
            monkeypatch,
            {REFS: Wire.v2_refs(b"shallow filter"), FETCH: Wire.v2_fetch(pack)},
        )
        assert GitFetch.blob(REPO, expected["dir/b.txt"]) == b"hello\nworld\n"
        assert "filter" not in server.posted()
        assert "deepen 1\n" in server.posted()

    def test_a_blob_the_server_did_not_send_is_refused(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        pack, commit, _ = Pack.build()
        Server(monkeypatch, {REFS: Wire.v2_refs(b""), FETCH: Wire.v2_fetch(pack)})
        with pytest.raises(GitFetchError, match="did not send the blob"):
            GitFetch.blob(REPO, "0" * 40)
        with pytest.raises(GitFetchError, match="did not send the blob"):
            GitFetch.blob(REPO, commit)

    def test_the_fetch_goes_where_the_refs_request_ended_up(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        pack, commit, expected = Pack.build()
        moved = "https://mirror.example.org/o/r.git"
        server = Server(
            monkeypatch,
            {
                REFS: (Wire.v2_refs(b""), f"{moved}/info/refs?service=git-upload-pack"),
                f"{moved}/git-upload-pack": Wire.v2_fetch(pack),
            },
        )
        assert GitFetch.tree(REPO, commit) == expected
        assert server.asked[1][0] == f"{moved}/git-upload-pack"

    def test_a_repository_given_with_dot_git_is_not_doubled(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        pack, commit, expected = Pack.build()
        Server(monkeypatch, {REFS: Wire.v2_refs(b""), FETCH: Wire.v2_fetch(pack)})
        assert GitFetch.tree(f"{REPO}.git", commit) == expected

    def test_a_server_error_line_is_raised_with_its_text(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        answer = Wire.pkt(b"ERR upload-pack: not our ref\n")
        Server(monkeypatch, {REFS: Wire.v2_refs(b""), FETCH: answer})
        with pytest.raises(GitFetchError, match="upload-pack: not our ref"):
            GitFetch.tree(REPO, "a" * 40)

    def test_a_fatal_side_band_message_is_raised(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        answer = Wire.pkt(b"packfile\n") + Wire.pkt(b"\x03the pack is damaged\n")
        Server(monkeypatch, {REFS: Wire.v2_refs(b""), FETCH: answer})
        with pytest.raises(GitFetchError, match="the pack is damaged"):
            GitFetch.tree(REPO, "a" * 40)

    def test_an_answer_with_no_pack_is_an_error(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        Server(monkeypatch, {REFS: Wire.v2_refs(b""), FETCH: Wire.pkt(b"packfile\n")})
        with pytest.raises(GitFetchError, match="no packfile"):
            GitFetch.tree(REPO, "a" * 40)

    def test_a_repository_off_https_is_refused_before_any_request(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        server = Server(monkeypatch, {})
        with pytest.raises(GitFetchError, match="not an https repository"):
            GitFetch.tree("http://git.example.org/o/r", "a" * 40)
        assert server.asked == []

    @pytest.mark.parametrize("want", ["main", "A" * 40, "a" * 39, "a" * 41, ""])
    def test_a_want_that_is_not_a_full_object_id_is_refused(self, monkeypatch, want) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        server = Server(monkeypatch, {})
        with pytest.raises(GitFetchError, match="not an https repository and object id"):
            GitFetch.tree(REPO, want)
        assert server.asked == []


class TestFetchingOverProtocolV0:
    CAPABILITIES = b"multi_ack side-band-64k no-progress shallow filter agent=git/2"

    def test_the_capabilities_the_server_has_are_asked_for(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        pack, commit, expected = Pack.build()
        server = Server(
            monkeypatch,
            {
                REFS: Wire.v0_refs(commit, self.CAPABILITIES),
                FETCH: Wire.v0_fetch(commit, pack),
            },
        )
        assert GitFetch.tree(REPO, commit) == expected
        body = server.posted()
        assert f"want {commit} side-band-64k no-progress shallow filter\n" in body
        assert "deepen 1\n" in body
        assert "filter blob:none\n" in body
        assert body.index("0000") < body.index("done")

    def test_a_capability_that_only_contains_the_name_is_not_taken(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        pack, commit, _ = Pack.build()
        server = Server(
            monkeypatch,
            {
                REFS: Wire.v0_refs(commit, b"side-band-64k unshallow filter-x"),
                FETCH: Wire.v0_fetch(commit, pack),
            },
        )
        GitFetch.tree(REPO, commit)
        assert f"want {commit} side-band-64k\n" in server.posted()
        assert "deepen" not in server.posted()
        assert "filter" not in server.posted()

    def test_a_blob_is_asked_for_without_the_filter(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        pack, _, expected = Pack.build()
        want = expected["a.txt"]
        server = Server(
            monkeypatch,
            {
                REFS: Wire.v0_refs(want, self.CAPABILITIES),
                FETCH: Wire.v0_fetch(want, pack),
            },
        )
        assert GitFetch.blob(REPO, want) == b"hello\n"
        assert "filter blob:none" not in server.posted()

    def test_a_server_with_no_side_band_is_refused(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        Server(monkeypatch, {REFS: Wire.v0_refs("a" * 40, b"multi_ack shallow")})
        with pytest.raises(GitFetchError, match="no side band"):
            GitFetch.tree(REPO, "a" * 40)

    def test_an_advertisement_with_no_capabilities_is_refused(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance.gitfetch import GitFetch

        Server(monkeypatch, {REFS: Wire.pkt(b"nothing here\n") + b"0000"})
        with pytest.raises(GitFetchError, match="no side band"):
            GitFetch.tree(REPO, "a" * 40)


class TestThePackOfEdgeCases:
    @staticmethod
    def pack_of(*objects: bytes) -> bytes:
        return b"PACK" + struct.pack(">II", 2, len(objects)) + b"".join(objects)

    def test_a_delta_copies_from_an_offset_and_reads_multi_byte_sizes(self) -> None:
        base = bytes(range(200))
        delta = Pack.varint(200) + Pack.varint(100) + bytes([0x80 | 0x01 | 0x10, 50, 100])
        assert GitPack._apply(base, delta) == bytes(range(50, 150))

    def test_a_copy_of_size_zero_copies_sixty_four_kilobytes(self) -> None:
        base = bytes(65536 + 5)
        delta = Pack.varint(len(base)) + Pack.varint(65536) + bytes([0x80])
        assert GitPack._apply(base, delta) == bytes(65536)

    def test_a_delta_instruction_of_zero_is_refused(self) -> None:
        delta = Pack.varint(1) + Pack.varint(1) + b"\x00"
        with pytest.raises(GitFetchError, match="instruction of zero"):
            GitPack._apply(b"x", delta)

    def test_a_delta_that_gives_the_wrong_size_is_refused(self) -> None:
        delta = Pack.varint(1) + Pack.varint(5) + bytes([1]) + b"y"
        with pytest.raises(GitFetchError, match="does not produce its size"):
            GitPack._apply(b"x", delta)

    def test_an_offset_delta_far_behind_its_base_is_resolved(self) -> None:
        base = b"".join(hashlib.sha256(bytes([n])).digest() for n in range(5))
        assert len(base) == 160  # stored uncompressed below, so the distance is over 127
        delta = Pack.delta(base, b"tail\n")
        first = Pack.header(3, len(base)) + zlib.compress(base, 0)
        here = 12 + len(first)
        second = Pack.header(6, len(delta)) + Pack.offset(here - 12) + zlib.compress(delta)
        assert here - 12 > 127  # the distance takes two bytes
        objects = GitPack.read(self.pack_of(first, second))
        assert (b"blob", base + b"tail\n") in objects.values()
        assert (b"blob", base) in objects.values()

    def test_a_delta_whose_base_comes_later_in_the_pack_is_resolved(self) -> None:
        base = b"first\n"
        middle = base + b"second\n"
        top = middle + b"third\n"
        id_base, id_middle = Pack.oid(b"blob", base), Pack.oid(b"blob", middle)
        d_top = Pack.delta(middle, b"third\n")
        d_middle = Pack.delta(base, b"second\n")
        pack = self.pack_of(
            Pack.header(7, len(d_top)) + bytes.fromhex(id_middle) + zlib.compress(d_top),
            Pack.header(7, len(d_middle)) + bytes.fromhex(id_base) + zlib.compress(d_middle),
            Pack.header(3, len(base)) + zlib.compress(base),
        )
        objects = GitPack.read(pack)
        assert objects[Pack.oid(b"blob", top)] == (b"blob", top)

    def test_a_tag_is_peeled_to_its_commit_and_tree(self) -> None:
        pack, commit, expected = Pack.build()
        objects = GitPack.read(pack)
        tag = f"object {commit}\ntype commit\ntag v1\n\nm\n".encode()
        objects[Pack.oid(b"tag", tag)] = (b"tag", tag)
        assert GitPack.files(objects, Pack.oid(b"tag", tag)) == expected

    def test_a_tag_with_no_object_line_is_refused(self) -> None:
        tag = b"type commit\n"
        objects = {Pack.oid(b"tag", tag): (b"tag", tag)}
        with pytest.raises(GitFetchError, match="not in the pack"):
            GitPack.files(objects, Pack.oid(b"tag", tag))

    def test_a_commit_with_no_tree_line_is_refused(self) -> None:
        commit = b"author a\n"
        objects = {Pack.oid(b"commit", commit): (b"commit", commit)}
        with pytest.raises(GitFetchError, match="not in the pack"):
            GitPack.files(objects, Pack.oid(b"commit", commit))

    def test_a_want_that_is_not_in_the_pack_is_refused(self) -> None:
        with pytest.raises(GitFetchError, match="commit's tree is not in the pack"):
            GitPack.files({}, "a" * 40)

    def test_a_tree_the_pack_lacks_is_refused(self) -> None:
        missing = Pack.tree([(b"40000", b"dir", "b" * 40)])
        root = Pack.oid(b"tree", missing)
        with pytest.raises(GitFetchError, match="tree missing from the pack"):
            GitPack.files({root: (b"tree", missing)}, root)

    def test_a_symlink_and_a_submodule_are_not_files_of_the_release(self) -> None:
        blob = Pack.oid(b"blob", b"x")
        tree = Pack.tree(
            [
                (b"100755", b"run.sh", blob),
                (b"120000", b"link", blob),
                (b"160000", b"vendor", "c" * 40),
                (b"100644", b"z.txt", blob),
            ]
        )
        root = Pack.oid(b"tree", tree)
        assert GitPack.files({root: (b"tree", tree)}, root) == {
            "run.sh": blob,
            "z.txt": blob,
        }

    def test_a_tree_nested_past_the_limit_is_refused(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance import gitfetch

        monkeypatch.setattr(gitfetch, "MAX_DEPTH", 3)
        objects: dict[str, tuple[bytes, bytes]] = {}
        child = Pack.oid(b"blob", b"x")
        leaf = Pack.tree([(b"100644", b"f", child)])
        identifier = Pack.oid(b"tree", leaf)
        objects[identifier] = (b"tree", leaf)
        for _ in range(5):
            tree = Pack.tree([(b"40000", b"d", identifier)])
            identifier = Pack.oid(b"tree", tree)
            objects[identifier] = (b"tree", tree)
        with pytest.raises(GitFetchError, match="nested too deep"):
            GitPack.files(objects, identifier)

    def test_a_tree_at_the_depth_limit_is_read(self, monkeypatch) -> None:
        from cordon_scanner.intel.provenance import gitfetch

        monkeypatch.setattr(gitfetch, "MAX_DEPTH", 2)
        child = Pack.oid(b"blob", b"x")
        objects: dict[str, tuple[bytes, bytes]] = {}
        identifier = Pack.oid(b"tree", Pack.tree([(b"100644", b"f", child)]))
        objects[identifier] = (b"tree", Pack.tree([(b"100644", b"f", child)]))
        for _ in range(2):
            tree = Pack.tree([(b"40000", b"d", identifier)])
            identifier = Pack.oid(b"tree", tree)
            objects[identifier] = (b"tree", tree)
        assert GitPack.files(objects, identifier) == {"d/d/f": child}
