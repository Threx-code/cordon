"""The hash Nix records for a source tree, from a host's tarball of it as the tarball streams.

Nix's hash of a tree is the SHA-256 of its NAR serialisation: files with their executable bit, directories with their entries in
byte order of their names, symlinks. A tarball of a commit (`git archive`, which GitHub, GitLab and Gitea all serve) lists a
directory's entries in git's order, which is the byte order of a file's name and of a directory's name with a `/` after it, so a
directory `foo` follows a file `foo.c` there and comes first in a NAR. The serialisation is therefore written as soon as the order
allows and held back only while an entry could still be preceded by one not yet seen: a file or directory whose name has an
earlier-sorting prefix (`foo` for `foo.c`) waits until the stream has passed the place that prefix would have. What is held is
file contents, up to a cap; past it the tree is refused and the caller falls back. A file at the head of the order is hashed as
it arrives and never stored.

Nothing is written to disk or logged, no entry is followed, and an entry that is neither file, directory nor symlink, a name that
is not one path component, a tarball that is not in git's order, and more than the bounds below are refused.
"""

from __future__ import annotations

import base64
import hashlib
import io
import tarfile
from typing import TYPE_CHECKING, ClassVar

if TYPE_CHECKING:
    from collections.abc import Iterable


class NarRefused(ValueError):
    """The tarball is not a source tree this reader can hash within its bounds."""


class ChunkReader(io.RawIOBase):
    """A readable stream over chunks of bytes, counting what it has been given."""

    def __init__(self, chunks: Iterable[bytes]) -> None:
        self.chunks, self.buffer, self.count = iter(chunks), b"", 0

    def readable(self) -> bool:
        return True

    def readinto(self, target: bytearray) -> int:  # type: ignore[override]
        while not self.buffer:
            try:
                self.buffer = next(self.chunks)
            except StopIteration:
                return 0
            self.count += len(self.buffer)
        taken = min(len(target), len(self.buffer))
        target[:taken] = self.buffer[:taken]
        self.buffer = self.buffer[taken:]
        return taken


class File:
    def __init__(self, executable: bool, size: int) -> None:
        self.executable, self.size = executable, size
        self.content = bytearray()
        self.begun = self.complete = False


class Link:
    def __init__(self, target: bytes) -> None:
        self.target = target


class Folder:
    def __init__(self) -> None:
        self.children: dict[bytes, File | Link | Folder] = {}
        self.emitted: set[bytes] = set()
        self.last_key = b""
        self.closed = False
        self.begun = False
        self.finished = False
        self.open_child: bytes | None = None


class NarStream:
    CHUNK: ClassVar[int] = 1 << 20
    MOST_ENTRIES: ClassVar[int] = 200_000
    MOST_BYTES: ClassVar[int] = 8 << 30
    DEFER: ClassVar[int] = 128 << 20

    def __init__(self, defer: int | None = None) -> None:
        self.digest = hashlib.sha256()
        self.root = Folder()
        self.deferred = 0
        self.defer = self.DEFER if defer is None else defer
        self.write(b"nix-archive-1")

    @staticmethod
    def string(value: bytes) -> bytes:
        return len(value).to_bytes(8, "little") + value + b"\0" * (-len(value) % 8)

    def write(self, value: bytes) -> None:
        self.digest.update(self.string(value))

    @classmethod
    def of(
        cls, chunks: Iterable[bytes], defer: int | None = None
    ) -> tuple[str, int, int]:
        """`(the SRI hash, the newest modification time, the bytes of tarball read)` of the tree in a gzip tarball given as chunks."""
        reader = ChunkReader(chunks)
        stream = cls(defer)
        newest = stream.read(io.BufferedReader(reader, cls.CHUNK))
        return stream.finish(), newest, reader.count

    def key(self, name: bytes, folder: bool) -> bytes:
        return name + b"/" if folder else name

    def safe(self, parent: Folder, name: bytes) -> bool:
        """Whether no entry still to come can sort before `name`: one would be a directory named by a proper prefix of `name`
        whose next character sorts before `/`, and that has neither arrived nor been passed by the stream.
        """
        if parent.closed:
            return True
        return not any(
            name[i] < 0x2F
            and name[:i] not in parent.children
            and name[:i] + b"/" >= parent.last_key
            for i in range(1, len(name))
        )

    def read(self, source: io.BufferedReader) -> int:
        newest = count = total = 0
        top: bytes | None = None
        trail: list[tuple[bytes, Folder]] = []
        try:
            with tarfile.open(fileobj=source, mode="r|gz") as tar:
                for member in tar:
                    count += 1
                    if count > self.MOST_ENTRIES:
                        raise NarRefused("the tarball holds too many entries")
                    parts = [
                        p.encode("utf-8", "surrogateescape")
                        for p in member.name.split("/")
                        if p not in ("", ".")
                    ]
                    if not parts or any(p == b".." or b"\0" in p for p in parts):
                        raise NarRefused("the tarball names a path outside itself")
                    if top is None:
                        top = parts[0]
                    if parts[0] != top:
                        raise NarRefused("the tarball has more than one top directory")
                    if len(parts) == 1:
                        if not member.isdir():
                            raise NarRefused("the tarball has no single top directory")
                        continue
                    newest = max(newest, int(member.mtime))
                    folders = parts[1:-1]
                    leaf = parts[-1]
                    parent = self.descend(trail, folders)
                    if leaf in parent.children and not (
                        member.isdir() and isinstance(parent.children[leaf], Folder)
                    ):
                        raise NarRefused("the tarball names an entry twice")
                    key = self.key(leaf, member.isdir())
                    if key < parent.last_key:
                        raise NarRefused("the tarball is not in git's order")
                    parent.last_key = key
                    if member.isdir():
                        node: File | Link | Folder = parent.children.setdefault(
                            leaf, Folder()
                        )
                        trail.append((leaf, node))  # type: ignore[arg-type]
                    elif member.issym():
                        parent.children[leaf] = Link(
                            member.linkname.encode("utf-8", "surrogateescape")
                        )
                    elif member.isreg():
                        total += member.size
                        if total > self.MOST_BYTES:
                            raise NarRefused("the tarball unpacks to too much")
                        node = File(bool(member.mode & 0o100), member.size)
                        parent.children[leaf] = node
                        self.pump(self.root)
                        self.receive(tar, member, node)
                    else:
                        raise NarRefused(
                            "the tarball holds an entry that is neither file, directory nor symlink"
                        )
                    self.pump(self.root)
        except (tarfile.TarError, EOFError, OSError) as exc:
            raise NarRefused(
                f"the tarball could not be read ({type(exc).__name__})"
            ) from None
        if top is None:
            raise NarRefused("the tarball is empty")
        self.close_all(self.root)
        return newest

    def descend(
        self, trail: list[tuple[bytes, Folder]], folders: list[bytes]
    ) -> Folder:
        """The directory the next entry goes into: the open directories are a path, one that is left is closed, and a
        directory never reopened."""
        keep = 0
        while (
            keep < len(trail)
            and keep < len(folders)
            and trail[keep][0] == folders[keep]
        ):
            keep += 1
        for _, closed in trail[keep:]:
            self.close_all(closed)
        del trail[keep:]
        node = self.root if not trail else trail[-1][1]
        for name in folders[keep:]:
            child = node.children.get(name)
            if child is None:
                child = node.children[name] = Folder()
                node.last_key = max(node.last_key, name + b"/")
            if not isinstance(child, Folder):
                raise NarRefused("the tarball puts a directory under a file")
            if child.closed:
                raise NarRefused("the tarball is not in depth-first order")
            trail.append((name, child))
            node = child
        return node

    def close_all(self, folder: Folder) -> None:
        folder.closed = True
        for child in folder.children.values():
            if isinstance(child, Folder):
                self.close_all(child)

    def receive(
        self, tar: tarfile.TarFile, member: tarfile.TarInfo, node: File
    ) -> None:
        source = tar.extractfile(member)
        remaining = member.size
        while remaining > 0 and source is not None:
            chunk = source.read(min(self.CHUNK, remaining))
            if not chunk:
                raise NarRefused("the tarball ends inside a file")
            remaining -= len(chunk)
            if node.begun:
                self.digest.update(chunk)
            else:
                self.deferred += len(chunk)
                if self.deferred > self.defer:
                    raise NarRefused(
                        "the tarball holds more out of order than a hash holds back"
                    )
                node.content += chunk
        if remaining:
            raise NarRefused("the tarball ends inside a file")
        node.complete = True

    def begin_file(self, node: File) -> None:
        """The entry up to the contents, then what is held, then (if the file is whole) its end."""
        s = self.string
        self.digest.update(s(b"(") + s(b"type") + s(b"regular"))
        if node.executable:
            self.digest.update(s(b"executable") + s(b""))
        self.digest.update(s(b"contents") + node.size.to_bytes(8, "little"))
        node.begun = True
        if node.content:
            self.digest.update(bytes(node.content))
            self.deferred -= len(node.content)
            node.content = bytearray()

    def end_file(self, node: File) -> None:
        self.digest.update(b"\0" * (-node.size % 8))
        self.digest.update(self.string(b")"))

    def pump(self, folder: Folder) -> bool:
        """Write what the order now allows of this directory (the tree's root is begun here, any other directory by the entry
        that holds it); true when it is whole."""
        s = self.string
        if folder.finished:
            return True
        if not folder.begun:
            self.digest.update(s(b"(") + s(b"type") + s(b"directory"))
            folder.begun = True
        while True:
            if folder.open_child is not None:
                name = folder.open_child
                child = folder.children[name]
                if isinstance(child, Folder):
                    if not self.pump(child):
                        return False
                elif isinstance(child, File):
                    if not child.complete:
                        return False
                    self.end_file(child)
                self.digest.update(s(b")"))
                folder.emitted.add(name)
                folder.open_child = None
                continue
            waiting = sorted(n for n in folder.children if n not in folder.emitted)
            if not waiting:
                if folder.closed:
                    self.digest.update(s(b")"))
                    folder.finished = True
                    return True
                return False
            name = waiting[0]
            if not self.safe(folder, name):
                return False
            child = folder.children[name]
            self.digest.update(
                s(b"entry") + s(b"(") + s(b"name") + s(name) + s(b"node")
            )
            if isinstance(child, Folder):
                self.digest.update(s(b"(") + s(b"type") + s(b"directory"))
                child.begun = True
            elif isinstance(child, Link):
                self.digest.update(
                    s(b"(")
                    + s(b"type")
                    + s(b"symlink")
                    + s(b"target")
                    + s(child.target)
                )
                self.digest.update(s(b")") + s(b")"))
                folder.emitted.add(name)
                continue
            else:
                self.begin_file(child)
            folder.open_child = name

    def finish(self) -> str:
        if not self.pump(self.root):
            raise NarRefused("the tarball could not be put in order")
        return "sha256-" + base64.b64encode(self.digest.digest()).decode()
