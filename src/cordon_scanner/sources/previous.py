"""The release before this one, fetched from its registry for `--online` release comparison.

Only with `--online`: it names the package to the registry. The artefact is identified from its
own metadata (`package/package.json` in an npm tarball, `PKG-INFO` in an sdist, `METADATA` in a
wheel), the registry's version history decides which release came before it, and the download is
checked against the digest the registry publishes before anything reads it.
"""

from __future__ import annotations

import contextlib
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from cordon_scanner.ecosystems.registry import RegistryFacts

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

MAX_METADATA_BYTES = 1 << 20


@dataclass(frozen=True)
class Identity:
    ecosystem: str
    name: str
    version: str


@dataclass(frozen=True)
class Previous:
    path: Path
    label: str
    publisher_change: str = ""
    """A sentence naming both accounts when the registry names the publisher of each and they differ; empty otherwise."""


class PreviousRelease:
    #: Ecosystems whose package names itself inside its archive, so `identify` reads the identity from the archive rather than from
    #: what the command line named: the ones whose adapter declares where the archive keeps it (`RegistryFacts.names_its_release`).
    FROM_ARCHIVE: ClassVar[frozenset[str]] = RegistryFacts.names_its_release()
    """The release published before this one, fetched for comparison."""

    @staticmethod
    def supported() -> frozenset[str]:
        """Every ecosystem a previous release can be fetched for: the ones with a verified archive (`FROM_ARCHIVE` is only those whose
        archive names its own package, so `identify` can read the identity from it)."""
        from cordon_scanner.intel.registries.archive_sources.table import ArchiveSources

        return ArchiveSources.fetchable()

    @staticmethod
    def identify(target: Path) -> Identity | None:
        """Which package and version this artefact is, from the member of its archive in which its ecosystem keeps that
        (`RegistryFacts.named_release`); the member nearest the archive's root when more than one names a release."""
        name = target.name.lower()
        found: list[tuple[int, Identity]] = []
        try:
            if name.endswith((".tgz", ".tar.gz", ".crate")):
                with tarfile.open(target) as tar:
                    for entry in tar:
                        if not entry.isfile() or entry.size > MAX_METADATA_BYTES:
                            continue
                        path = f"{target.name}!{entry.name}"

                        def text(entry: tarfile.TarInfo = entry, tar: tarfile.TarFile = tar) -> str:
                            handle = tar.extractfile(entry)
                            return handle.read().decode("utf-8", "replace") if handle else ""

                        PreviousRelease._note(found, path, text)
            elif name.endswith((".whl", ".zip", ".nupkg", ".vsix")):
                with zipfile.ZipFile(target) as archive:
                    for info in archive.infolist():
                        if info.file_size > MAX_METADATA_BYTES:
                            continue
                        path = f"{target.name}!{info.filename}"

                        def member(
                            info: zipfile.ZipInfo = info, archive: zipfile.ZipFile = archive
                        ) -> str:
                            return archive.read(info).decode("utf-8", "replace")

                        PreviousRelease._note(found, path, member)
        except (tarfile.TarError, zipfile.BadZipFile, OSError, ValueError):
            return None
        return min(found, key=lambda item: item[0])[1] if found else None

    @staticmethod
    def _note(found: list[tuple[int, Identity]], path: str, text: Callable[[], str]) -> None:
        """Record the identity the member at `path` names, if it names one, with how deep it sits."""
        try:
            named = RegistryFacts.named_release(path, text)
        except (ValueError, TypeError, RecursionError):
            return
        if named is not None:
            found.append((path.count("/"), Identity(*named)))

    @staticmethod
    def fetch_previous(identity: Identity, into: Path) -> Previous | None:
        """Download the release published before `identity`, verified, into `into`.

        The release before it is read from the registry's history (the one its registry record is built from) and its archive is
        fetched by the ecosystem's archive source, which checks it against what the registry states; the label says so when that
        check is weaker than a SHA-2 digest."""
        from cordon_scanner.intel.registries.archive_sources.base import ArchiveFetch
        from cordon_scanner.intel.registries.archive_sources.table import ArchiveSources
        from cordon_scanner.intel.registries.registry_client import RegistryError
        from cordon_scanner.sources.package import PackageTarget

        try:
            before = ArchiveFetch.previous_release(
                identity.ecosystem, identity.name, identity.version
            )
            if before is None:
                return None
            archive = ArchiveSources.package_archive(
                identity.ecosystem, identity.name, before.version
            )
            now = next(
                (
                    r.publisher
                    for r in ArchiveFetch.releases(
                        identity.ecosystem, identity.name, identity.version
                    )
                    if r.version == identity.version
                ),
                "",
            )
        except RegistryError as exc:
            raise ValueError(str(exc)) from exc
        path = into / PackageTarget.safe_filename(archive.filename, identity.ecosystem)
        path.write_bytes(archive.data)
        weak = f" (checked by {archive.strength} only)" if archive.strength else ""
        change = (
            f"{identity.name} {identity.version} was published by `{now}`; {before.version} by `{before.publisher}`."
            if before.publisher and now and before.publisher != now
            else ""
        )
        return Previous(path, f"{identity.name} {before.version}{weak}", change)

    @staticmethod
    @contextlib.contextmanager
    def workspace() -> Iterator[Path]:
        with tempfile.TemporaryDirectory(prefix="cordon-previous-") as directory:
            yield Path(directory)


__all__ = ["Identity", "Previous", "PreviousRelease"]
