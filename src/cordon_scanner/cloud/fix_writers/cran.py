"""CRAN: `renv.lock` (the package's entry, when it is a CRAN one at the old version, gets the new version and the `Hash` renv
records for the DESCRIPTION CRAN serves, which the fix carries) and a package `DESCRIPTION` whose dependency field names the
package at exactly the old version (`pkg (== old)`). A range admits the new version and is left as it is. An entry from
anywhere but CRAN (Bioconductor, a git host) is not touched."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

HASH = re.compile(r"^[0-9a-f]{32}$")
USER = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
REPO = re.compile(r"^(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}$")
REF = re.compile(r"^(?!/)(?!.*\.\.)(?!.*//)(?!.*/$)[A-Za-z0-9._/+-]{1,200}$")
SUBDIR = re.compile(
    r"^$|^(?!(?:[^/]*+/)*\.{1,2}(?:/|$))(?:[A-Za-z0-9._-]{1,100}+/)*+[A-Za-z0-9._-]{1,100}+$"
)
SHA = re.compile(r"^[0-9a-f]{40}$")
PACKAGE = re.compile(r"^[A-Za-z][A-Za-z0-9.]{0,99}$")


class CranWriter(FixWriter):
    ecosystem = "cran"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z][A-Za-z0-9.]{0,99}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if not isinstance(payload.get("hash"), str) or not HASH.match(payload["hash"]):
            raise FixRefused("the fix's hash is not an MD5 digest")
        required = payload.get("requirements")
        if not (
            isinstance(required, list)
            and len(required) <= 200
            and all(isinstance(r, str) and PACKAGE.match(r) for r in required)
        ):
            raise FixRefused("the fix's requirements are not a list of package names")
        remote = payload.get("remote")
        if remote is None:
            return
        if (
            not isinstance(remote, dict)
            or remote.get("type") != "github"
            or remote.get("host") != "api.github.com"
        ):
            raise FixRefused("the fix's remote is not a GitHub one on api.github.com")
        checks = (
            ("username", USER),
            ("repo", REPO),
            ("subdir", SUBDIR),
            ("ref", REF),
            ("sha", SHA),
        )
        if not all(
            isinstance(remote.get(key), str) and pattern.match(remote[key])
            for key, pattern in checks
        ):
            raise FixRefused(
                "the fix's remote names a user, repository, subdirectory, ref or commit that is not valid"
            )

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for lock in RepoFiles.find(repo, ("renv.lock",)):
            if self._lock(lock, spec):
                changed.append(lock)
        for description in RepoFiles.find(repo, ("DESCRIPTION",)):
            if self._description(description, spec):
                changed.append(description)
        if not changed:
            raise FixRefused(
                f"no renv.lock or DESCRIPTION here pins {spec.name} {spec.from_version}"
            )
        return changed

    @staticmethod
    def _lock(path: Path, spec: FixSpec) -> bool:
        original = path.read_text(encoding="utf-8")
        document = json.loads(original)
        packages = document.get("Packages") if isinstance(document.get("Packages"), dict) else {}
        entry = packages.get(spec.name)
        if not (isinstance(entry, dict) and entry.get("Version") == spec.from_version):
            return False
        remote = spec.payload.get("remote")
        if remote is None:
            if not (entry.get("Source") == "Repository" and entry.get("Repository") == "CRAN"):
                return False
        else:
            same = (
                entry.get("Source") == "GitHub"
                and entry.get("RemoteType") == "github"
                and entry.get("RemoteHost", "api.github.com") == remote["host"]
                and entry.get("RemoteUsername") == remote["username"]
                and entry.get("RemoteRepo") == remote["repo"]
                and entry.get("RemoteSubdir", "") == remote["subdir"]
            )
            if not same:
                return False
            entry["RemoteRef"] = remote["ref"]
            entry["RemoteSha"] = remote["sha"]
        entry["Version"] = spec.to_version
        entry["Hash"] = spec.payload["hash"]
        if spec.payload["requirements"]:
            entry["Requirements"] = sorted(spec.payload["requirements"])
        else:
            entry.pop("Requirements", None)
        RepoFiles.put(path, RepoFiles.dump_json(original, document))
        return True

    @staticmethod
    def _description(path: Path, spec: FixSpec) -> bool:
        pin = re.compile(
            rf"(?P<head>(?<![\w.]){re.escape(spec.name)}\s*\(\s*==\s*){re.escape(spec.from_version)}(?P<tail>\s*\))"
        )
        lines = RepoFiles.read(path)
        touched = False
        for index, line in enumerate(lines):
            swapped = pin.sub(rf"\g<head>{spec.to_version}\g<tail>", line)
            if swapped != line:
                lines[index] = swapped
                touched = True
        if touched:
            RepoFiles.write(path, lines)
        return touched
