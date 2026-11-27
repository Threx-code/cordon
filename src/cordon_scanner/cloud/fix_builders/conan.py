"""Conan: the versions a Conan remote holds for a recipe and the recipe revision and timestamp of a version's latest
revision, asked of the remote with the real `conan` client on this machine (`conan search`, `conan list`), which holds the
remote's address and credential. ConanCenter answers plain HTTP clients with 403, so no other reader exists. The client is
run with fixed arguments, never through a shell; a name or version that is not a Conan reference is refused before it."""

from __future__ import annotations

import json
import re
import subprocess
import urllib.parse
from typing import Any, ClassVar

from cordon_scanner.cloud.fix_builders.base import BuildRefused

NAME = re.compile(r"^[a-z0-9][a-z0-9_+.-]{1,99}$")
VERSION = re.compile(r"^[0-9][0-9A-Za-z.+_-]{0,63}$")
REVISION = re.compile(r"^[0-9a-f]{32}$")
PUBLIC = "conancenter"
MOST_BYTES = 4 * 1024 * 1024


class ConanClient:
    TIMEOUT: ClassVar[int] = 120

    @classmethod
    def run(cls, *arguments: str) -> Any:
        """The JSON the client prints for `arguments`."""
        try:
            done = subprocess.run(  # noqa: S603
                ["conan", *arguments, "--format=json"],  # noqa: S607
                capture_output=True,
                timeout=cls.TIMEOUT,
                check=False,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise BuildRefused(
                f"the conan client could not be run ({type(exc).__name__})"
            ) from None
        if done.returncode != 0:
            raise BuildRefused("the conan client could not read the remote")
        try:
            return json.loads(done.stdout[:MOST_BYTES])
        except ValueError:
            raise BuildRefused(
                "the conan client answered with something that is not JSON"
            ) from None


class ConanBuilder:
    ecosystem = "conan"

    def __init__(self, source: str) -> None:
        self.source = source
        self.remote = ""
        self.package = ""

    def choose(self) -> str:
        """The configured remote the dependency came from: the one at the source's host (ConanCenter when none is named)."""
        host = (urllib.parse.urlsplit(self.source).hostname or "").lower()
        remotes = ConanClient.run("remote", "list")
        if not isinstance(remotes, list):
            raise BuildRefused("the conan client's remote list is not a list")
        matches = [
            r["name"]
            for r in remotes
            if isinstance(r, dict)
            and isinstance(r.get("name"), str)
            and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", r["name"])
            and r.get("enabled", True) is not False
            and (urllib.parse.urlsplit(str(r.get("url", ""))).hostname or "").lower() == host
        ]
        if not host:
            return PUBLIC
        if len(matches) != 1:
            raise BuildRefused(
                f"exactly one remote on {host} must be configured for conan on this runner"
            )
        return matches[0]

    def versions(self, name: str) -> dict[str, Any]:
        if not NAME.match(name):
            raise BuildRefused("not a conan package name")
        self.package = name
        self.remote = self.choose()
        found = ConanClient.run("search", f"{name}/*", "-r", self.remote)
        listed = found.get(self.remote) if isinstance(found, dict) else None
        if not isinstance(listed, dict) or "error" in listed:
            raise BuildRefused("the remote did not answer the search")
        out: dict[str, Any] = {}
        for reference in listed:
            package, _, version = str(reference).partition("/")
            if package == name and VERSION.match(version):
                out[version] = {}
        return out

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        if not VERSION.match(target):
            raise BuildRefused("not a conan version")
        reference = f"{self.package}/{target}"
        listed = ConanClient.run("list", f"{reference}#latest", "-r", self.remote or self.choose())
        entry = (listed.get(self.remote) if isinstance(listed, dict) else None) or {}
        revisions = (
            (entry.get(reference) or {}).get("revisions") if isinstance(entry, dict) else None
        )
        if not isinstance(revisions, dict) or len(revisions) != 1:
            raise BuildRefused("the remote did not name one latest revision")
        ((revision, info),) = revisions.items()
        stamp = info.get("timestamp") if isinstance(info, dict) else None
        if not REVISION.match(str(revision)) or type(stamp) not in (int, float):
            raise BuildRefused("the remote's revision has no readable timestamp")
        return {"revision": revision, "timestamp": repr(float(stamp))}
