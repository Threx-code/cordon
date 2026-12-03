"""What a registry keeps beside a project's source archive, added to the archive as a member so the package's own metadata can be read from
it: the Bazel Central Registry's `MODULE.bazel` and ConanCenter's `conanfile.py` are in the registry, not in the project's tarball."""

from __future__ import annotations

import io
import tarfile
import zipfile
from typing import ClassVar, Literal

from cordon_scanner.intel.registries.registry_request import RegistryError, RegistryRequest


class Overlay:
    """Adding one file to an archive that was already checked against its digest (the digest covers the project's bytes; the added file is
    the registry's own, read from its raw file host)."""

    MAX_FILE: ClassVar[int] = 1 << 20
    MODES: ClassVar[dict[bytes, str]] = {
        b"\x1f\x8b": "gz",
        b"\xfd7zXZ\x00": "xz",
        b"BZh": "bz2",
    }
    #: How an archive is written back, by the compression it was read in.
    WRITE: ClassVar[dict[str | None, Literal["w", "w:gz", "w:xz", "w:bz2"]]] = {
        None: "w", "gz": "w:gz", "xz": "w:xz", "bz2": "w:bz2",
    }  # fmt: skip

    @classmethod
    def fetched(cls, url: str, allow_host: str) -> bytes | None:
        """The file at `url`, or None when the registry does not publish it (or it is too large to be a manifest)."""
        try:
            body = RegistryRequest.fetch_bytes(url, lambda host: host == allow_host)
        except RegistryError:
            # S2: a file the registry does not publish leaves the archive as it is; the reader then reports it unreadable.
            return None
        return body if len(body) <= cls.MAX_FILE else None

    @staticmethod
    def holds(name: str, present: frozenset[str]) -> bool:
        """A member at the root or one folder down whose file name is in `present` (where the readers look)."""
        clean = name.removeprefix("./")
        return clean.count("/") <= 1 and clean.rsplit("/", 1)[-1] in present

    @classmethod
    def compression(cls, data: bytes) -> str | None:
        for magic, mode in cls.MODES.items():
            if data.startswith(magic):
                return mode
        return None

    @classmethod
    def add(cls, data: bytes, member: str, content: bytes, *, present: frozenset[str]) -> bytes:
        """`data` with `member` added, unless the archive already holds, at its root or one folder down, a member named in `present`; a form of archive
        this does not rewrite (not a zip, not a tar) is returned as it was."""
        try:
            zipped = zipfile.is_zipfile(io.BytesIO(data))
        except ValueError:
            # Python 3.14 raises for an end record whose directory lies before the bytes held, where
            # earlier versions answer True; the zip read below then returns the bytes unchanged.
            zipped = True
        if zipped:
            try:
                return cls.zipped(data, member, content, present)
            except (zipfile.BadZipFile, OSError, ValueError):
                # ValueError: Python 3.14's zipfile seeks before the file's start for a directory whose
                # recorded offset is past the bytes held (`negative seek value`).
                # S2: a zip this cannot read is returned unchanged; the reader reports the archive unreadable as before.
                return data
        mode = cls.compression(data)
        try:
            return cls.tarred(data, member, content, present, mode)
        except (tarfile.TarError, EOFError, OSError):
            # S2: bytes that are not a tar this reads are returned unchanged; the reader reports the archive unreadable as before.
            return data

    @staticmethod
    def zipped(data: bytes, member: str, content: bytes, present: frozenset[str]) -> bytes:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            if any(Overlay.holds(n, present) for n in archive.namelist()):
                return data
        out = io.BytesIO(data)
        with zipfile.ZipFile(out, "a", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(member, content)
        return out.getvalue()

    @staticmethod
    def tarred(
        data: bytes, member: str, content: bytes, present: frozenset[str], mode: str | None
    ) -> bytes:
        out = io.BytesIO()
        with (
            tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as source,
            tarfile.open(fileobj=out, mode=Overlay.WRITE[mode]) as target,
        ):
            for info in source:
                if info.isfile() and Overlay.holds(info.name, present):
                    return data
                target.addfile(info, source.extractfile(info) if info.isfile() else None)
            added = tarfile.TarInfo(member)
            added.size = len(content)
            target.addfile(added, io.BytesIO(content))
        return out.getvalue()
