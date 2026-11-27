"""Julia: a registered package's entry in `Manifest.toml` (its `version` and `git-tree-sha1`, the latter carried by the fix),
for a package whose dependency names do not change. A package the project asks for in `Project.toml`'s `[compat]` must still be
admitted by that range; an exact pin there (`=1.2.3`) would change Pkg's `project_hash`, which only Pkg computes, so it is
refused with the command to run. A package from a path, a repository or a registry the fix was not built from has no
`git-tree-sha1` to move and is refused."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

SHA1 = re.compile(r"^[0-9a-f]{40}$")


class JuliaCompat:
    """Pkg's `[compat]` entries: caret by default, `~` tilde, `=` exact, `a - b` hyphen ranges, joined by commas."""

    @staticmethod
    def numbers(text: str) -> tuple[int, ...] | None:
        found = re.fullmatch(r"v?(\d+(?:\.\d+){0,2})", text.strip())
        return tuple(int(p) for p in found.group(1).split(".")) if found else None

    @classmethod
    def admits(cls, compat: str, version: str) -> bool:
        target = cls.numbers(version)
        if target is None or len(target) != 3:
            return False
        return any(cls._one(part.strip(), target) for part in compat.split(","))

    @classmethod
    def _one(cls, part: str, target: tuple[int, ...]) -> bool:
        pad = lambda t: t + (0,) * (3 - len(t))  # noqa: E731
        hyphen = re.fullmatch(r"(\S+)\s+-\s+(\S+)", part)
        if hyphen:
            low, high = cls.numbers(hyphen.group(1)), cls.numbers(hyphen.group(2))
            return bool(low and high) and pad(low) <= target and target[: len(high)] <= high  # type: ignore[arg-type]
        found = re.fullmatch(r"([\^~=]?)\s*(v?\d+(?:\.\d+){0,2})", part)
        base = cls.numbers(found.group(2)) if found else None
        if not found or base is None:
            return False
        low = pad(base)
        operator = found.group(1)
        if operator == "=":
            return target == low
        if operator == "~":
            top = (base[0], base[1] + 1, 0) if len(base) >= 2 else (base[0] + 1, 0, 0)
        elif base[0] > 0 or len(base) == 1:
            top = (base[0] + 1, 0, 0)
        elif base[1] > 0 or len(base) == 2:
            top = (0, base[1] + 1, 0)
        else:
            top = (0, 0, base[2] + 1)
        return low <= target < top


class JuliaWriter(FixWriter):
    ecosystem = "julia"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,99}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if not isinstance(payload.get("git_tree_sha1"), str) or not SHA1.match(
            payload["git_tree_sha1"]
        ):
            raise FixRefused("the fix's git-tree-sha1 is not a SHA-1 digest")
        before, after = payload.get("dependencies_from"), payload.get("dependencies_to")
        for value in (before, after):
            if value is not None and not (
                isinstance(value, list) and all(isinstance(v, str) for v in value)
            ):
                raise FixRefused("the fix's dependency lists are malformed")
        if after is None:
            raise FixRefused("the fix names no dependencies for the new version")
        if before is not None and sorted(before) != sorted(after):
            raise FixRefused(
                f"the new version depends on other packages than the old one: run `julia -e 'using Pkg; Pkg.update(\"{name}\")'`"
            )

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for manifest in RepoFiles.find(repo, ("Manifest.toml",)):
            project = manifest.parent / "Project.toml"
            if self._manifest(manifest, project, spec):
                changed.append(manifest)
        if not changed:
            raise FixRefused(f"no Manifest.toml here holds {spec.name} {spec.from_version}")
        return changed

    @classmethod
    def _manifest(cls, manifest: Path, project: Path, spec: FixSpec) -> bool:
        lines = RepoFiles.read(manifest)
        header = re.compile(rf"^\[\[(?:deps\.)?{re.escape(spec.name)}\]\]\s*$")
        starts = [i for i, line in enumerate(lines) if line.startswith("[[")]
        touched = False
        for begin, end in zip(starts, [*starts[1:], len(lines)], strict=True):
            if not header.match(lines[begin].rstrip("\r\n")):
                continue
            block = {
                key: index
                for index in range(begin + 1, end)
                for key in ("version", "git-tree-sha1", "deps")
                if re.match(rf"^{key}\s*=", lines[index])
            }
            version = block.get("version")
            if version is None or not re.search(
                rf'"{re.escape(spec.from_version)}"', lines[version]
            ):
                continue
            if "git-tree-sha1" not in block:
                raise FixRefused(
                    f"{spec.name} is not a registered package here (no git-tree-sha1): run Pkg.update"
                )
            held = re.findall(r'"([^"]+)"', lines[block["deps"]]) if "deps" in block else []
            if sorted(held) != sorted(spec.payload["dependencies_to"]):
                raise FixRefused(
                    f"the new version of {spec.name} depends on other packages than the locked one: run Pkg.update"
                )
            cls._compat(project, spec)
            ending = RepoFiles.ending(lines[version])
            lines[version] = f'version = "{spec.to_version}"{ending}'
            tree = block["git-tree-sha1"]
            lines[tree] = (
                f'git-tree-sha1 = "{spec.payload["git_tree_sha1"]}"{RepoFiles.ending(lines[tree])}'
            )
            touched = True
        if touched:
            RepoFiles.write(manifest, lines)
        return touched

    @staticmethod
    def _compat(project: Path, spec: FixSpec) -> None:
        if not project.is_file():
            return
        text = project.read_text(encoding="utf-8")
        section = re.search(r"(?ms)^\[compat\]\s*\n(.*?)(?=^\[|\Z)", text)
        held = (
            re.search(rf'(?m)^{re.escape(spec.name)}\s*=\s*"([^"]*)"', section.group(1))
            if section
            else None
        )
        if held is None:
            return
        if "=" in held.group(1).replace("==", "="):
            raise FixRefused(
                f"Project.toml pins {spec.name} exactly ({held.group(1)}): moving it changes Pkg's project_hash, which only "
                "Pkg computes: run Pkg.update"
            )
        if not JuliaCompat.admits(held.group(1), spec.to_version):
            raise FixRefused(
                f"{spec.name} {spec.to_version} is outside Project.toml's [compat] ({held.group(1)}): change it, then "
                "run Pkg.update"
            )
