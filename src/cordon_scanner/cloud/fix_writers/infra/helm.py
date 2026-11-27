"""Helm: a dependency's locked version in `Chart.lock` (or `requirements.lock`) and the lock's `digest`, and an exact pin in
`Chart.yaml` (or `requirements.yaml`). The digest is Helm's own: the SHA-256 of the JSON of the chart's dependencies and the
locked ones (`resolver.HashReq`), recomputed here from the files as they are after the change, so `helm dependency build`
finds the lock in step. A range in `Chart.yaml` stays as it is, and the new version must satisfy it: otherwise the fix is
refused with the command to run. A chart vendored as `charts/<name>-<version>.tgz` is a binary this does not rewrite: refused
with the command to run. The fix carries no values: nothing in a lock names the chart's own digest."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles
from cordon_scanner.foundation.formats.datayaml import DataYaml, DataYamlError

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

CHART_FILES = ("Chart.yaml", "requirements.yaml")
LOCK_FILES = ("Chart.lock", "requirements.lock")


class SemverConstraints:
    """Helm's version constraints (Masterminds semver): comparators joined by spaces or commas, groups by `||`, wildcards
    (`7.x.x`, `1.*`), caret and tilde ranges and hyphen ranges."""

    PART = r"[0-9xX*]+"
    VERSION = re.compile(
        rf"^v?({PART})(?:\.({PART}))?(?:\.({PART}))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
    )

    @classmethod
    def parse(cls, text: str) -> tuple[tuple[int, int, int], bool, str] | None:
        """`(numbers with wildcards as -1, whether it holds a pre-release, the pre-release)` or None."""
        found = cls.VERSION.match(text.strip())
        if not found:
            return None
        parts = [found.group(i) for i in (1, 2, 3)]
        numbers = tuple(-1 if p is None or p in ("x", "X", "*") else int(p) for p in parts)
        return numbers, found.group(4) is not None, found.group(4) or ""  # type: ignore[return-value]

    @classmethod
    def admits(cls, constraint: str, version: str) -> bool:
        target = cls.parse(version)
        if target is None or -1 in target[0]:
            return False
        return any(cls._group(group, target) for group in constraint.split("||"))

    @classmethod
    def _group(cls, group: str, target: tuple[tuple[int, int, int], bool, str]) -> bool:
        text = re.sub(r"\s+-\s+", " - ", group.strip())
        hyphen = re.fullmatch(r"(\S+) - (\S+)", text)
        clauses = (
            [f">={hyphen.group(1)}", f"<={hyphen.group(2)}"]
            if hyphen
            else re.findall(
                r"(?:~>|\^|~|>=|<=|!=|=|>|<)?\s*v?[0-9xX*][0-9A-Za-z.*+-]*", text.replace(",", " ")
            )
        )
        if not clauses or (text.strip() == "" and not hyphen):
            return text.strip() in ("", "*")
        anything_pre = any("-" in re.sub(r"^[~>=<!^]+\s*", "", c) for c in clauses)
        if target[1] and not anything_pre:
            return False
        return all(cls._clause(c.replace(" ", ""), target[0]) for c in clauses)

    @classmethod
    def _clause(cls, clause: str, version: tuple[int, int, int]) -> bool:
        found = re.fullmatch(r"(~>|\^|~|>=|<=|!=|=|>|<)?(.+)", clause)
        parsed = cls.parse(found.group(2)) if found else None
        if not found or parsed is None:
            return False
        operator, (major, minor, patch) = found.group(1) or "=", parsed[0]
        if major == -1:
            return (
                operator not in ("!=",)
                and operator in ("=", ">=", "~", "^", "~>", "<=", ">", "<")
                and (operator in ("=", ">=", "<=", "~", "^", "~>"))
            )
        low = (major, max(minor, 0), max(patch, 0))
        if operator in ("~", "~>"):
            high = (major, minor + 1, 0) if minor != -1 else (major + 1, 0, 0)
            return low <= version < high
        if operator == "^":
            if major > 0 or minor == -1:
                high = (major + 1, 0, 0)
            elif minor > 0 or patch == -1:
                high = (0, minor + 1, 0)
            else:
                high = (0, 0, patch + 1)
            return low <= version < high
        if operator == "=":
            if minor == -1:
                return low <= version < (major + 1, 0, 0)
            if patch == -1:
                return low <= version < (major, minor + 1, 0)
            return version == low
        if operator == "!=":
            return not cls._clause(f"={found.group(2)}", version)
        if operator == ">=":
            return version >= low
        if operator == "<=":
            top = (
                (major + 1, 0, 0) if minor == -1 else (major, minor + 1, 0) if patch == -1 else None
            )
            return version < top if top else version <= low
        if operator == ">":
            top = (
                (major + 1, 0, 0) if minor == -1 else (major, minor + 1, 0) if patch == -1 else None
            )
            return version >= top if top else version > low
        return version < low


class ChartDigest:
    """Helm's `HashReq`: `sha256:` of the JSON of `[chart dependencies, locked dependencies]`, each dependency as Go's
    `chart.Dependency` marshals (field order, empty fields left out, `<`, `>` and `&` escaped)."""

    FIELDS: ClassVar[tuple[str, ...]] = (
        "name",
        "version",
        "repository",
        "condition",
        "tags",
        "enabled",
        "import-values",
        "alias",
    )
    ALWAYS: ClassVar[frozenset[str]] = frozenset({"name", "repository"})

    @classmethod
    def dependency(cls, entry: Any) -> dict[str, Any]:
        entry = entry if isinstance(entry, dict) else {}
        out: dict[str, Any] = {}
        for key in cls.FIELDS:
            value = entry.get(key)
            if key in cls.ALWAYS:
                out[key] = "" if value is None else value
            elif value not in (None, "", [], False):
                out[key] = value
        return out

    @classmethod
    def of(cls, chart: list[Any], lock: list[Any]) -> str:
        text = json.dumps(
            [[cls.dependency(d) for d in chart], [cls.dependency(d) for d in lock]],
            separators=(",", ":"),
            ensure_ascii=False,
        )
        text = text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
        text = text.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
        return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


class HelmWriter(FixWriter):
    ecosystem = "helm"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if payload:
            raise FixRefused("a Chart.lock records no value this fix carries: it carries none")

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for lock in RepoFiles.find(repo, LOCK_FILES):
            chart = next(
                (lock.parent / n for n in CHART_FILES if (lock.parent / n).is_file()), None
            )
            if chart is None:
                raise FixRefused("a lock file here has no Chart.yaml beside it")
            moved = self._lock(lock, chart, spec)
            changed.extend(moved)
        if not changed:
            raise FixRefused(f"no Chart.lock here locks {spec.name} {spec.from_version}")
        return changed

    @staticmethod
    def _items(lines: list[str], name: str) -> tuple[int, int] | None:
        """The line range of the dependency item named `name` under `dependencies:`."""
        starts = [i for i, line in enumerate(lines) if re.match(r"^-\s", line)]
        for begin, end in zip(starts, [*starts[1:], len(lines)], strict=True):
            block = "".join(lines[begin:end])
            if re.search(
                rf"(?m)^(?:-\s+|\s+)name:\s*[\"']?{re.escape(name)}[\"']?\s*(?:#.*)?$", block
            ):
                return begin, end
        return None

    @classmethod
    def _swap(cls, lines: list[str], name: str, old: str, new: str) -> bool:
        found = cls._items(lines, name)
        if found is None:
            return False
        pattern = re.compile(
            rf"^(?P<head>(?:-\s+|\s+)version:\s*)(?P<q>[\"']?){re.escape(old)}(?P=q)(?P<tail>\s*(?:#.*)?)$"
        )
        for index in range(*found):
            hit = pattern.match(lines[index].rstrip("\r\n"))
            if hit:
                lines[index] = (
                    f"{hit['head']}{hit['q']}{new}{hit['q']}{hit['tail']}{RepoFiles.ending(lines[index])}"
                )
                return True
        return False

    @classmethod
    def _lock(cls, lock: Path, chart: Path, spec: FixSpec) -> list[Path]:
        lock_lines, chart_lines = RepoFiles.read(lock), RepoFiles.read(chart)
        if not cls._swap(lock_lines, spec.name, spec.from_version, spec.to_version):
            return []
        for vendored in (lock.parent / "charts").glob(f"{spec.name}-{spec.from_version}.tgz"):
            raise FixRefused(
                f"{vendored.name} is committed beside the chart: run helm dependency update to replace it with "
                f"{spec.to_version}"
            )
        try:
            chart_document = DataYaml.load("".join(chart_lines), source=chart.name)
        except DataYamlError:
            raise FixRefused("Chart.yaml could not be read") from None
        wanted = [
            d
            for d in (chart_document.get("dependencies") or [])
            if isinstance(d, dict) and d.get("name") == spec.name
        ]
        if not wanted:
            raise FixRefused(f"Chart.yaml lists no dependency named {spec.name}")
        changed = [lock]
        for dependency in wanted:
            held = str(dependency.get("version", ""))
            if held == spec.from_version:
                cls._swap(chart_lines, spec.name, spec.from_version, spec.to_version)
                changed.append(chart)
            elif not SemverConstraints.admits(held, spec.to_version):
                raise FixRefused(
                    f"{spec.name} {spec.to_version} is outside Chart.yaml's constraint ({held}): change the constraint, "
                    "then run helm dependency update"
                )
        try:
            chart_document = DataYaml.load("".join(chart_lines), source=chart.name)
            lock_document = DataYaml.load("".join(lock_lines), source=lock.name)
        except DataYamlError:
            raise FixRefused("a chart file could not be read after the change") from None
        digest = ChartDigest.of(
            chart_document.get("dependencies") or [], lock_document.get("dependencies") or []
        )
        for index, line in enumerate(lock_lines):
            if re.match(r"^digest:\s*", line):
                lock_lines[index] = f"digest: {digest}{RepoFiles.ending(line)}"
                break
        else:
            raise FixRefused("the lock file has no digest to move")
        RepoFiles.write(lock, lock_lines)
        if chart in changed:
            RepoFiles.write(chart, chart_lines)
        return list(dict.fromkeys(changed))
