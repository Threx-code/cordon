"""Conan: a reference to the recipe at the old version, `name/old`, in `conanfile.txt`, `conanfile.py` or a lock file
(`name/old#revision%timestamp` in its `requires`, `build_requires`, `python_requires` and `config_requires`). It becomes
`name/new`; a lock entry, and a reference in a recipe that named a revision, take the new version's recipe revision (and a
lock entry its timestamp), which the fix carries as the remote reports them. A version range is not an exact reference and
stays."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

REVISION = re.compile(r"^[0-9a-f]{32}$")
TIMESTAMP = re.compile(r"^[0-9]{9,11}(?:\.[0-9]{1,6})?$")
LOCK = re.compile(r"^(?:conan\.lock|.+\.conan\.lock|conan[-_].+\.lock)$")
SECTIONS = ("requires", "build_requires", "python_requires", "config_requires")


class ConanWriter(FixWriter):
    ecosystem = "conan"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9_+.-]{1,99}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if not (isinstance(payload.get("revision"), str) and REVISION.match(payload["revision"])):
            raise FixRefused("the fix's recipe revision is not a 32-character hash")
        if not (
            isinstance(payload.get("timestamp"), str) and TIMESTAMP.match(payload["timestamp"])
        ):
            raise FixRefused("the fix's revision timestamp is not seconds since the epoch")

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for path in RepoFiles.find(repo, ("conanfile.txt", "conanfile.py"), LOCK):
            original = path.read_text(encoding="utf-8")
            moved = (
                self._lock(original, spec)
                if LOCK.match(path.name)
                else self._recipe(original, spec)
            )
            if moved is not None and moved != original:
                RepoFiles.put(path, moved)
                changed.append(path)
        if not changed:
            raise FixRefused(
                f"no conanfile or lock file here pins {spec.name}/{spec.from_version} exactly"
            )
        return changed

    @staticmethod
    def _lock(text: str, spec: FixSpec) -> str | None:
        try:
            document = json.loads(text)
        except ValueError:
            return None
        if not isinstance(document, dict):
            return None
        old = re.compile(
            rf"^{re.escape(spec.name)}/{re.escape(spec.from_version)}(?:#[0-9a-f]{{32}})?(?:%[0-9.]+)?$"
        )
        new = (
            f"{spec.name}/{spec.to_version}#{spec.payload['revision']}%{spec.payload['timestamp']}"
        )
        matched = False
        for section in SECTIONS:
            entries = document.get(section)
            if isinstance(entries, list):
                moved = [new if isinstance(e, str) and old.match(e) else e for e in entries]
                matched = matched or moved != entries
                document[section] = moved
        return RepoFiles.dump_json(text, document) if matched else None

    @staticmethod
    def _recipe(text: str, spec: FixSpec) -> str:
        pattern = re.compile(
            rf"(?<![A-Za-z0-9_+./-]){re.escape(spec.name)}/{re.escape(spec.from_version)}(?![0-9A-Za-z_.+-])"
            r"(?P<revision>#[0-9a-f]{32})?"
        )
        return pattern.sub(
            lambda m: (
                f"{spec.name}/{spec.to_version}"
                + (f"#{spec.payload['revision']}" if m["revision"] else "")
            ),
            text,
        )
