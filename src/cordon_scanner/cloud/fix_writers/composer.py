"""Composer: `composer.lock` (the package's entry at the old version gets the new version, the repository reference and the
dist address and checksum the fix carries). `composer.json` is never edited: its `content-hash` is recorded in the lock, so
a changed manifest would leave the lock out of date. A constraint there that admits the new version needs no edit; one that
pins exactly the old version is refused, with the command a person runs."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar
from urllib.parse import urlsplit

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

REFERENCE = re.compile(r"^[0-9a-f]{40}$")
DIST_HOSTS = frozenset({"api.github.com", "codeload.github.com", "gitlab.com", "bitbucket.org"})


class ComposerWriter(FixWriter):
    ecosystem = "composer"
    NAME: ClassVar[re.Pattern[str]] = re.compile(
        r"^[a-z0-9]++(?:[_.-][a-z0-9]++)*+/[a-z0-9]++(?:(?:[_.]|-{1,2})[a-z0-9]++)*+$"
    )

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if not isinstance(payload.get("reference"), str) or not REFERENCE.match(
            payload["reference"]
        ):
            raise FixRefused("the fix's reference is not a commit hash")
        shasum = payload.get("shasum", "")
        if not isinstance(shasum, str) or (shasum and not re.fullmatch(r"[0-9a-f]{40}", shasum)):
            raise FixRefused("the fix's shasum is not a sha1 digest")
        url = urlsplit(str(payload.get("dist_url", "")))
        if (
            url.scheme != "https"
            or not (url.hostname in DIST_HOSTS or url.netloc.lower() in self.private_hosts)
            or url.query
            or url.fragment
            or url.username
        ):
            raise FixRefused("the fix's dist address is not a code host's archive address")
        before, after = payload.get("requires_from"), payload.get("requires_to")
        for value in (before, after):
            if value is not None and not (
                isinstance(value, dict) and all(isinstance(v, str) for v in value.values())
            ):
                raise FixRefused("the fix's dependency lists are malformed")
        if before is not None and after is not None and before != after:
            raise FixRefused(
                f"the new version requires different packages: run `composer update {name}`"
            )

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        for manifest in RepoFiles.find(repo, ("composer.json",)):
            self._exact_pin(manifest, spec)
        changed: list[Path] = []
        for lock in RepoFiles.find(repo, ("composer.lock",)):
            if self._lock(lock, spec):
                changed.append(lock)
        if not changed:
            raise FixRefused(f"no composer.lock here holds {spec.name} {spec.from_version}")
        return changed

    @staticmethod
    def _exact_pin(path: Path, spec: FixSpec) -> None:
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        for section in ("require", "require-dev"):
            wanted = (
                document.get(section, {}).get(spec.name)
                if isinstance(document.get(section), dict)
                else None
            )
            if (
                isinstance(wanted, str)
                and wanted.lstrip("=v ") == spec.from_version.lstrip("v")
                and not re.search(r"[\^~<>|*, ]", wanted)
            ):
                raise FixRefused(
                    f"{path.name} pins {spec.name} exactly at {spec.from_version}, and its content hash is in the lock: "
                    f"run `composer require {spec.name}:{spec.to_version}` and commit both"
                )

    @staticmethod
    def _lock(path: Path, spec: FixSpec) -> bool:
        original = path.read_text(encoding="utf-8")
        document = json.loads(original)
        touched = False
        for section in ("packages", "packages-dev"):
            for entry in document.get(section) or []:
                if not (
                    isinstance(entry, dict)
                    and entry.get("name") == spec.name
                    and entry.get("version") == spec.from_version
                ):
                    continue
                payload = spec.payload
                entry["version"] = spec.to_version
                if isinstance(entry.get("source"), dict):
                    entry["source"]["reference"] = payload["reference"]
                dist = entry.get("dist") if isinstance(entry.get("dist"), dict) else {}
                dist.update(
                    {
                        "url": payload["dist_url"],
                        "reference": payload["reference"],
                        "shasum": payload.get("shasum", ""),
                    }
                )
                entry["dist"] = dist
                touched = True
        if touched:
            path.write_text(RepoFiles.dump_json(original, document), encoding="utf-8", newline="")
        return touched
