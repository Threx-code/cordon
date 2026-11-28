"""Go modules: `go.mod` (the `require` of the module at the old version, alone or inside a block) and `go.sum` (the old
version's two lines, the module's own hash and its `go.mod` hash, replaced by the new version's, which the fix carries).
Nothing else moves: `replace` and `exclude` directives are left as they are."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

H1 = re.compile(r"^h1:[A-Za-z0-9+/]{43}=$")


class GoWriter(FixWriter):
    ecosystem = "gomod"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~/-]{0,200}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        for key in ("h1", "go_mod_h1"):
            if not isinstance(payload.get(key), str) or not H1.match(payload[key]):
                raise FixRefused("the fix's hashes are not the Go checksum database's h1 digests")

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for manifest in RepoFiles.find(repo, ("go.mod",)):
            if self._require(manifest, spec):
                changed.append(manifest)
                total = manifest.parent / "go.sum"
                if total.is_file() and not total.is_symlink() and self._sum(total, spec):
                    changed.append(total)
        if not changed:
            raise FixRefused(f"no go.mod here requires {spec.name} {spec.from_version}")
        return changed

    @staticmethod
    def _require(path: Path, spec: FixSpec) -> bool:
        module, old = re.escape(spec.name), re.escape(spec.from_version)
        single = re.compile(rf"^(?P<head>\s*require\s+{module}\s+){old}(?P<tail>(?:\s.*)?)$")
        member = re.compile(rf"^(?P<head>\s+{module}\s+){old}(?P<tail>(?:\s.*)?)$")
        lines = RepoFiles.read(path)
        inside = False
        touched = False
        for index, line in enumerate(lines):
            text = line.rstrip("\r\n")
            if re.match(r"^\s*require\s*\(\s*(//.*)?$", text):
                inside = True
                continue
            if inside and text.strip().startswith(")"):
                inside = False
                continue
            found = (member if inside else single).match(text)
            if found:
                lines[index] = (
                    f"{found.group('head')}{spec.to_version}{found.group('tail')}{RepoFiles.ending(line)}"
                )
                touched = True
        if touched:
            RepoFiles.write(path, lines)
        return touched

    @staticmethod
    def _sum(path: Path, spec: FixSpec) -> bool:
        lines = RepoFiles.read(path)
        old_module = f"{spec.name} {spec.from_version} "
        old_mod = f"{spec.name} {spec.from_version}/go.mod "
        at = [i for i, line in enumerate(lines) if line.startswith((old_module, old_mod))]
        if not at:
            return False
        # The new version's two lines go in beside the old version's, which stay: another module in the graph may still need
        # the old `/go.mod` hash, and `go mod tidy` is what removes lines nothing needs.
        ending = RepoFiles.ending(lines[at[-1]])
        new_lines = [
            f"{spec.name} {spec.to_version} {spec.payload['h1']}{ending}",
            f"{spec.name} {spec.to_version}/go.mod {spec.payload['go_mod_h1']}{ending}",
        ]
        held = {line.rstrip("\r\n") for line in lines}
        added = [line for line in new_lines if line.rstrip("\r\n") not in held]
        if not added:
            return False
        lines[at[-1] + 1 : at[-1] + 1] = added
        RepoFiles.write(path, lines)
        return True
