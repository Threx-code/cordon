"""conda: the package files a conda channel on the organisation's own registry publishes for each version of a package (one
per platform and build), from the channel's `repodata.json` of each platform, each with the md5, sha256 and size the
channel lists, its address under the channel and the dependencies it declares. The channel is the registry address's last
path segment. A platform the channel does not hold is left out; a file without both digests cannot be written into a lock
and is not offered."""

from __future__ import annotations

import re
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder

NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")
CHANNEL = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
FILE = re.compile(r"^[A-Za-z0-9._+-]+\.(?:conda|tar\.bz2)$")
SUBDIRS = ("noarch", "linux-64", "linux-aarch64", "osx-64", "osx-arm64", "win-64")
MOST_FILES = 80


class CondaBuilder(RunnerBuilder):
    ecosystem = "conda"

    def channel(self) -> str:
        channel = self.registry.base.rstrip("/").rsplit("/", 1)[-1]
        if not CHANNEL.match(channel):
            raise BuildRefused("the registry address does not end in a conda channel name")
        return channel

    def versions(self, name: str) -> dict[str, Any]:
        if not NAME.match(name):
            raise BuildRefused("not a conda package name")
        self.channel()
        out: dict[str, list[dict[str, Any]]] = {}
        for subdir in SUBDIRS:
            try:
                document = self.read_json(
                    f"{self.registry.base.rstrip('/')}/{subdir}/repodata.json"
                )
            except BuildRefused as exc:
                if "does not hold" in str(exc):
                    continue
                raise
            for kind in ("packages", "packages.conda"):
                for basename, row in (document.get(kind) or {}).items():
                    entry = self.entry(name, subdir, basename, row)
                    if entry is not None:
                        out.setdefault(str(row["version"]), []).append(entry)
        return out

    def entry(self, name: str, subdir: str, basename: str, row: Any) -> dict[str, Any] | None:
        if not (isinstance(row, dict) and row.get("name") == name and FILE.match(str(basename))):
            return None
        md5, sha256, size = row.get("md5"), row.get("sha256"), row.get("size")
        version, build, number = (
            str(row.get("version", "")),
            str(row.get("build", "")),
            row.get("build_number"),
        )
        if not (
            isinstance(md5, str)
            and re.fullmatch(r"[0-9a-f]{32}", md5)
            and isinstance(sha256, str)
            and re.fullmatch(r"[0-9a-f]{64}", sha256)
            and type(size) is int
            and type(number) is int
            and re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z._+!-]{0,63}", version)
            and re.fullmatch(r"[0-9A-Za-z_.+]{1,100}", build)
            and str(basename).startswith(f"{name}-{version}-")
        ):
            return None
        depends = [d for d in row.get("depends") or [] if isinstance(d, str)]
        return {
            "basename": str(basename),
            "build": build,
            "build_number": number,
            "depends": depends,
            "md5": md5,
            "sha256": sha256,
            "size": size,
            "subdir": subdir,
            "url": f"{self.registry.base.rstrip('/')}/{subdir}/{basename}",
        }

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        files = found[target]
        if len(files) > MOST_FILES:
            raise BuildRefused("the channel lists more files for this version than a fix carries")
        return {
            "channel": self.channel(),
            "files": sorted(files, key=lambda f: (f["subdir"], -f["build_number"], f["basename"])),
            "current_builds": sorted({f["build"] for f in found.get(current) or []}),
        }
