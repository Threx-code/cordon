"""CRAN: the versions a CRAN-style repository holds for a package (the current release from `src/contrib/PACKAGES`, older
ones from the `src/contrib/Archive/<package>/` listing) and, for a move, renv's hash of the DESCRIPTION in the version's
source tarball (the `Hash` of a `renv.lock` entry). A DESCRIPTION renv would hash differently (`Remote*` fields) is not
hashed."""

from __future__ import annotations

import gzip
import io
import re
import tarfile
import urllib.parse
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder
from cordon_scanner.cloud.fix_builders.renv_hash import RenvHash

NAME = re.compile(r"^[A-Za-z][A-Za-z0-9.]{0,99}$")
VERSION = re.compile(r"^[0-9][0-9.-]{0,63}$")
MOST_BYTES = 32 << 20


class CranBuilder(RunnerBuilder):
    ecosystem = "cran"

    def __init__(self, registry: Any) -> None:
        super().__init__(registry)
        self.package = ""
        self.current: set[str] = set()

    def versions(self, name: str) -> dict[str, Any]:
        if not NAME.match(name):
            raise BuildRefused("not a CRAN package name")
        self.package = name
        contrib = f"{self.registry.base}/src/contrib"
        out: dict[str, Any] = {}
        packages = self.read(f"{contrib}/PACKAGES", "text/plain").decode("utf-8", "replace")
        for stanza in re.split(r"\n\s*\n", packages):
            record = RenvHash.parse(stanza)
            if record.get("Package") == name and VERSION.match(record.get("Version", "")):
                out[record["Version"]] = None
                self.current.add(record["Version"])
        try:
            listing = self.read(
                f"{contrib}/Archive/{urllib.parse.quote(name)}/", "text/html"
            ).decode("utf-8", "replace")
        except BuildRefused:
            listing = ""
        for found in re.findall(rf'href="{re.escape(name)}_([0-9][0-9.-]*)\.tar\.gz"', listing):
            if VERSION.match(found):
                out[found] = None
        if not out:
            raise BuildRefused(f"{self.registry.host} holds no version of this package")
        return out

    def description(self, version: str) -> str:
        contrib = f"{self.registry.base}/src/contrib"
        path = f"{self.package}_{version}.tar.gz"
        where = (
            f"{contrib}/{path}"
            if version in self.current
            else f"{contrib}/Archive/{self.package}/{path}"
        )
        raw = self.read(where, "application/gzip")
        try:
            data = gzip.GzipFile(fileobj=io.BytesIO(raw)).read(MOST_BYTES + 1)
            if len(data) > MOST_BYTES:
                raise BuildRefused("the package tarball is larger than the fix reads")
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                member = archive.getmember(f"{self.package}/DESCRIPTION")
                if not member.isfile() or member.size > 1 << 20:
                    raise BuildRefused("the tarball has no usable DESCRIPTION")
                handle = archive.extractfile(member)
                return (handle.read() if handle else b"").decode("utf-8", "replace")
        except (OSError, KeyError, tarfile.TarError, EOFError):
            raise BuildRefused("the package tarball could not be read") from None

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        description = self.description(target)
        digest = RenvHash.of(description)
        if digest is None:
            raise BuildRefused(
                "the DESCRIPTION has Remote fields: renv's hash of it depends on how it was installed"
            )
        try:
            requirements = RenvHash.requirements(description)
        except ValueError:
            raise BuildRefused(
                "the DESCRIPTION names a dependency that is not a package name"
            ) from None
        return {"hash": digest, "requirements": requirements}
