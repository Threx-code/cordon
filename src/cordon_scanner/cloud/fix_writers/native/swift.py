"""Swift packages: a package's pin in `Package.resolved` (its `state.version` and `state.revision`, the commit the fix
carries, in the file's own layout; the v1 file's `repositoryURL` and the v2/v3 `location` are both read) and an exact
requirement in `Package.swift` (`exact: "1.2.3"`, `.exact("1.2.3")`) on that package. A range (`from:`, `upToNextMajor`) admits
the new version and is left as it is. The package is named by its repository's `owner/repo`, as the registry's advisories are."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

SHA1 = re.compile(r"^[0-9a-f]{40}$")


class SwiftWriter(FixWriter):
    ecosystem = "swift"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if not (isinstance(payload.get("revision"), str) and SHA1.match(payload["revision"])):
            raise FixRefused("the fix's revision is not a 40-character commit")
        if not isinstance(payload.get("tag"), str) or payload["tag"].removeprefix("v") != new:
            raise FixRefused("the fix's tag is not the version it moves to")

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        """Judged before anything is written. A version 3 file's `originHash` is a hash of the manifest's requirements, so
        moving an exact requirement makes it stale; only SwiftPM can write the new one, and the fix is refused with its
        command."""
        resolved = {
            path: self._resolved(path, spec) for path in RepoFiles.find(repo, ("Package.resolved",))
        }
        manifests = {
            path: self._manifest(path, spec) for path in RepoFiles.find(repo, ("Package.swift",))
        }
        if any(text is not None for text in manifests.values()) and any(
            '"originHash"' in path.read_text(encoding="utf-8") for path in resolved
        ):
            raise FixRefused(
                "Package.resolved records an originHash of the manifest's requirements, and the exact requirement on "
                f"{spec.name} is one of them: run `swift package resolve` after changing it, and commit both"
            )
        changed: list[Path] = []
        for path, text in {**resolved, **manifests}.items():
            if text is not None:
                RepoFiles.put(path, text)
                changed.append(path)
        if not changed:
            raise FixRefused(
                f"no Package.resolved or Package.swift here pins {spec.name} {spec.from_version}"
            )
        return changed

    @staticmethod
    def _repository(spec: FixSpec) -> str:
        return rf"(?:[a-z]+://[^\"/]+/|git@[^\"/:]+:)(?i:{re.escape(spec.name)})(?:\.git)?"

    @classmethod
    def _resolved(cls, path: Path, spec: FixSpec) -> str | None:
        """The file's new text, or None when no pin is this package at the old version. A version 1 file names a pin by
        `package` and its address `repositoryURL`; version 2 and 3 by `identity` and `location`."""
        text = path.read_text(encoding="utf-8")
        pin = re.compile(
            r'(\{\s*"(?:identity|package)"[^{}]*?"(?:location|repositoryURL)"\s*:\s*"'
            + cls._repository(spec)
            + r'"[^{}]*?"state"\s*:\s*\{)([^{}]*)(\})'
        )
        moved = False

        def swap(found: re.Match[str]) -> str:
            nonlocal moved
            state = found.group(2)
            version = re.search(r'("version"\s*:\s*")' + re.escape(spec.from_version) + '"', state)
            if version is None:
                return found.group(0)
            state = state.replace(version.group(0), f'{version.group(1)}{spec.to_version}"', 1)
            state = re.sub(
                r'("revision"\s*:\s*")[0-9a-f]{40}(")',
                rf"\g<1>{spec.payload['revision']}\g<2>",
                state,
                count=1,
            )
            moved = True
            return found.group(1) + state + found.group(3)

        updated = pin.sub(swap, text)
        return updated if moved else None

    @classmethod
    def _manifest(cls, path: Path, spec: FixSpec) -> str | None:
        text = path.read_text(encoding="utf-8")
        exact = re.compile(
            r'(\.package\(\s*(?:name:\s*"[^"]*",\s*)?url:\s*"'
            + cls._repository(spec)
            + r'"\s*,\s*(?:exact:\s*|\.exact\(\s*))"'
            + re.escape(spec.from_version)
            + '"'
        )
        updated = exact.sub(
            lambda m: m.group(0)[: -len(spec.from_version) - 1] + spec.to_version + '"', text
        )
        return updated if updated != text else None
