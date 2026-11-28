"""The release asked for when none is named, from the registry's own listing: no code host's API is asked, so no token is needed and
no per-address limit is met.

* a repository (an Action, a Swift package): the tags the host's git smart-HTTP answer lists (`info/refs`, the same answer `git ls-remote`
  reads), the newest version-shaped one;
* Terraform: the registry's `versions` listing (a provider's, with a build for the platform the archive is fetched for; a module's);
* CocoaPods: the pod's own document on the Trunk server;
* Cargo: the sparse index of crates.io (`index.crates.io`, a static file per crate, one JSON line per version, yanked ones marked);
* Julia: the General registry's raw `Versions.toml`, minus the versions it marks yanked;
* Homebrew: the formula document of `formulae.brew.sh` (its stable version and revision), the tag the bottle is published under.

Every parser here is pure; the fetching functions only name the address and read the answer."""

from __future__ import annotations

import json
import re
import urllib.parse
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.intel.registries.registry_http import RegistryHttp
from cordon_scanner.intel.registries.registry_request import RegistryError

if TYPE_CHECKING:
    from collections.abc import Iterable


class Newest:
    """The newest of some versions by an ecosystem's order, a pre-release only when there is nothing else."""

    @staticmethod
    def plain(version: str) -> bool:
        """Dotted numbers only (`1.2.3`, `v10.0`): no pre-release or build part."""
        parts = version.removeprefix("v").split(".")
        return len(parts) <= 4 and all(p.isascii() and p.isdigit() for p in parts)

    @classmethod
    def of(cls, ecosystem: str, versions: Iterable[str]) -> str | None:
        from cordon_scanner.intel.advisories.versions import Versions

        found = [v for v in dict.fromkeys(versions) if v]
        stable = [v for v in found if cls.plain(v)]
        best: str | None = None
        for candidate in stable or found:
            if (
                best is None
                or Versions.compare(ecosystem, candidate.removeprefix("v"), best.removeprefix("v"))
                > 0
            ):
                best = candidate
        return best


class GitTags:
    """The tags of a repository, from the host's smart-HTTP `info/refs` answer (pkt-lines: four hex digits of length, then the line)."""

    HOST: ClassVar[str] = "https://github.com"
    PREFIX: ClassVar[bytes] = b"refs/tags/"
    MAX_LINES: ClassVar[int] = 20_000

    @classmethod
    def parse(cls, body: bytes) -> list[str]:
        """Every tag name the answer lists (a peeled `^{}` entry is the same tag, listed once)."""
        tags: dict[str, None] = {}
        at, lines = 0, 0
        while at + 4 <= len(body) and lines < cls.MAX_LINES:
            lines += 1
            try:
                size = int(body[at : at + 4], 16)
            except ValueError:
                break
            if size == 0:
                at += 4
                continue
            if size < 4 or at + size > len(body):
                break
            line = body[at + 4 : at + size].split(b"\x00", 1)[0].rstrip(b"\n")
            at += size
            _, _, ref = line.partition(b" ")
            if not ref.startswith(cls.PREFIX):
                continue
            name = ref[len(cls.PREFIX) :].decode("utf-8", "replace")
            tags[name.removesuffix("^{}")] = None
        return list(tags)

    @classmethod
    def newest(cls, ecosystem: str, owner: str, repo: str) -> str:
        url = (
            f"{cls.HOST}/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(repo, safe='')}"
            ".git/info/refs?service=git-upload-pack"
        )
        body = RegistryHttp.get(url, accept="application/x-git-upload-pack-advertisement")
        found = Newest.of(ecosystem, cls.parse(body))
        if found is None:
            raise RegistryError(f"{owner}/{repo} has no tags")
        return found


class Listing:
    """The parsers of the registries' own version listings."""

    @staticmethod
    def terraform(document: Any, platform: str | None) -> list[str]:
        """A provider's listing (`versions[].version` with `platforms`: only builds for `platform`) or a module's
        (`modules[0].versions[].version`)."""
        if not isinstance(document, dict):
            return []
        entries = document.get("versions")
        if entries is None:
            modules = document.get("modules")
            first = modules[0] if isinstance(modules, list) and modules else None
            entries = first.get("versions") if isinstance(first, dict) else None
        found: list[str] = []
        for entry in entries if isinstance(entries, list) else ():
            if not isinstance(entry, dict) or not isinstance(entry.get("version"), str):
                continue
            platforms = entry.get("platforms")
            if platform is not None and isinstance(platforms, list):
                wanted = platform.split("/")
                if not any(
                    isinstance(p, dict) and [p.get("os"), p.get("arch")] == wanted
                    for p in platforms
                ):
                    continue
            found.append(entry["version"])
        return found

    @staticmethod
    def cargo(text: str) -> list[str]:
        """The versions a crate's sparse-index file lists (one JSON object per line) that are not yanked."""
        found: list[str] = []
        for line in text.splitlines():
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if (
                isinstance(entry, dict)
                and isinstance(entry.get("vers"), str)
                and not entry.get("yanked")
            ):
                found.append(entry["vers"])
        return found

    @staticmethod
    def pod(document: Any) -> list[str]:
        entries = document.get("versions") if isinstance(document, dict) else None
        return [
            e["name"]
            for e in entries or ()
            if isinstance(e, dict) and isinstance(e.get("name"), str)
        ]

    @staticmethod
    def julia(text: str) -> list[str]:
        """The versions of a General registry `Versions.toml` that are not yanked."""
        found: list[str] = []
        current: str | None = None
        yanked: set[str] = set()
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("["):
                current = stripped.strip("[]").strip('"')
                found.append(current)
            elif current is not None and re.fullmatch(r"yanked\s*=\s*true", stripped):
                yanked.add(current)
        return [v for v in found if v not in yanked]

    @staticmethod
    def formula(document: Any) -> str | None:
        """The tag a Homebrew bottle of the formula's current version is published under: `stable`, then `_revision` when there is one."""
        if not isinstance(document, dict):
            return None
        versions = document.get("versions")
        stable = versions.get("stable") if isinstance(versions, dict) else None
        if not isinstance(stable, str) or not stable:
            return None
        revision = document.get("revision")
        return f"{stable}_{revision}" if isinstance(revision, int) and revision else stable


class Current:
    """Asking each registry for its newest release."""

    TERRAFORM: ClassVar[str] = "https://registry.terraform.io/v1"
    TRUNK: ClassVar[str] = "https://trunk.cocoapods.org/api/v1/pods"
    GENERAL: ClassVar[str] = "https://raw.githubusercontent.com/JuliaRegistries/General/master"
    FORMULAE: ClassVar[str] = "https://formulae.brew.sh/api/formula"

    SPARSE: ClassVar[str] = "https://index.crates.io"

    @classmethod
    def cargo(cls, name: str) -> str:
        lowered = name.lower()
        if len(lowered) < 3:
            prefix = str(len(lowered))
        elif len(lowered) == 3:
            prefix = f"3/{lowered[0]}"
        else:
            prefix = f"{lowered[:2]}/{lowered[2:4]}"
        text = RegistryHttp.text(f"{cls.SPARSE}/{prefix}/{cls.quoted(lowered)}")
        found = Newest.of("cargo", Listing.cargo(text))
        if found is None:
            raise RegistryError(f"cargo names no current version of {name}")
        return found

    @staticmethod
    def quoted(name: str) -> str:
        return urllib.parse.quote(name, safe="")

    @classmethod
    def terraform(cls, name: str, platform: str) -> str:
        parts = name.split("/")
        if len(parts) not in (2, 3):
            raise RegistryError(f"{name} is not a Terraform provider or module")
        kind = "modules" if len(parts) == 3 else "providers"
        path = "/".join(cls.quoted(p) for p in parts)
        document = RegistryHttp.json(f"{cls.TERRAFORM}/{kind}/{path}/versions")
        found = Newest.of(
            "terraform",
            Listing.terraform(document, platform if kind == "providers" else None),
        )
        if found is None:
            raise RegistryError(f"terraform names no current version of {name}")
        return found

    @classmethod
    def pod(cls, name: str) -> str:
        found = Newest.of(
            "cocoapods",
            Listing.pod(RegistryHttp.json(f"{cls.TRUNK}/{cls.quoted(name)}")),
        )
        if found is None:
            raise RegistryError(f"cocoapods names no current version of {name}")
        return found

    @classmethod
    def julia(cls, name: str) -> str:
        text = RegistryHttp.text(
            f"{cls.GENERAL}/{name[:1].upper()}/{cls.quoted(name)}/Versions.toml"
        )
        found = Newest.of("julia", Listing.julia(text))
        if found is None:
            raise RegistryError(f"julia names no current version of {name}")
        return found

    @classmethod
    def formula(cls, name: str) -> str:
        found = Listing.formula(RegistryHttp.json(f"{cls.FORMULAE}/{cls.quoted(name)}.json"))
        if found is None:
            raise RegistryError(f"homebrew names no current version of {name}")
        return found
