"""Conan: the versions a Conan remote holds for a recipe and the recipe revision and timestamp of a version's latest
revision, read from the remote's own REST v2 API (`/v2/conans/search`, `/v2/conans/<name>/<version>/_/_/latest`). ConanCenter
is read as any client reads it, with no credential; a private remote is read with the credential this runner holds for its host
(`--registry-token`), sent to that host only. Nothing is run: no client, no subprocess. A name or version that is not a Conan
reference is refused before anything is asked."""

from __future__ import annotations

import re
import urllib.parse
from datetime import datetime
from typing import Any, Final

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder
from cordon_scanner.intel.base import PrivateRegistry
from cordon_scanner.intel.registries.registry_client import (
    PackageNotFound,
    RegistryClient,
    RegistryError,
)

NAME = re.compile(r"^[a-z0-9][a-z0-9_+.-]{1,99}$")
VERSION = re.compile(r"^[0-9][0-9A-Za-z.+_-]{0,63}$")
REVISION = re.compile(r"^[0-9a-f]{32}$")
#: ConanCenter's own host, whose answers need no credential.
PUBLIC_HOST: Final = "center2.conan.io"


class ConanBuilder(RunnerBuilder):
    ecosystem = "conan"

    def __init__(self, registry: PrivateRegistry | None = None) -> None:
        self.registry: PrivateRegistry | None = registry  # type: ignore[assignment]
        self.package = ""

    @property
    def base(self) -> str:
        return f"https://{PUBLIC_HOST}" if self.registry is None else f"{self.registry.base}"

    def document(self, path: str) -> dict[str, Any]:
        """The JSON object the remote answers `path` with: ConanCenter with no credential, a private remote with its own."""
        url = f"{self.base}{path}"
        if self.registry is not None:
            return self.read_json(url)
        try:
            found: object = RegistryClient._fetch(url)
        except PackageNotFound:
            raise BuildRefused(f"{PUBLIC_HOST} does not hold this package") from None
        except RegistryError as exc:
            raise BuildRefused(str(exc)) from None
        if not isinstance(found, dict):
            raise BuildRefused(f"{PUBLIC_HOST} answered with something that is not a JSON object")
        return found

    def versions(self, name: str) -> dict[str, Any]:
        if not NAME.match(name):
            raise BuildRefused("not a conan package name")
        self.package = name
        found = self.document(f"/v2/conans/search?q={urllib.parse.quote(name, safe='')}/*")
        listed = found.get("results")
        if not isinstance(listed, list):
            raise BuildRefused("the remote did not answer the search")
        out: dict[str, Any] = {}
        for reference in listed:
            package, _, rest = str(reference).partition("/")
            version = rest.partition("@")[0]
            if package == name and VERSION.match(version):
                out[version] = {}
        return out

    @staticmethod
    def epoch(stamp: Any) -> str:
        """`2025-12-09T12:51:39.337+0000` as the seconds a lock records (`1765284699.337`)."""
        if not isinstance(stamp, str):
            raise BuildRefused("the remote's revision has no readable timestamp")
        for layout in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
            try:
                return repr(float(datetime.strptime(stamp, layout).timestamp()))
            except ValueError:
                continue
        raise BuildRefused("the remote's revision has no readable timestamp")

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        if not VERSION.match(target):
            raise BuildRefused("not a conan version")
        latest = self.document(
            f"/v2/conans/{urllib.parse.quote(self.package, safe='')}/{urllib.parse.quote(target, safe='')}/_/_/latest"
        )
        revision = latest.get("revision")
        if not isinstance(revision, str) or not REVISION.match(revision):
            raise BuildRefused("the remote did not name one latest revision")
        return {"revision": revision, "timestamp": self.epoch(latest.get("time"))}
