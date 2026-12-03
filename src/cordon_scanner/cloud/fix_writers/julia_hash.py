"""Pkg's `project_hash`, ported from Pkg.jl (release-1.12, `Types.jl: workspace_resolve_hash` and `Versions.jl`): the SHA-1 of
the project's `[deps]` as `name=uuid` lines, a blank line, its `[weakdeps]` the same way, a blank line, and `name=compat` for
every dependency of either kind (a dependency with no `[compat]` entry prints as `*`), the compat being the normalised version
spec Pkg parses the Project.toml string into and prints. A `Manifest.toml` records it, so a change to a `[compat]` entry changes
it and the manifest must say so."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from functools import cmp_to_key
from typing import TYPE_CHECKING, Any, ClassVar

if TYPE_CHECKING:
    from collections.abc import Sequence


@dataclass(frozen=True)
class Bound:
    """Pkg's `VersionBound`: up to three numbers; `n` says how many are given."""

    t: tuple[int, int, int] = (0, 0, 0)
    n: int = 0

    @classmethod
    def of(cls, *parts: int) -> Bound:
        return cls((*parts, 0, 0, 0)[:3], len(parts))  # type: ignore[arg-type]


class Kit:
    @staticmethod
    def less_lower(a: Bound, b: Bound) -> bool:
        for i in range(min(a.n, b.n)):
            if a.t[i] < b.t[i]:
                return True
            if a.t[i] > b.t[i]:
                return False
        return a.n < b.n

    @staticmethod
    def less_upper(a: Bound, b: Bound) -> bool:
        for i in range(min(a.n, b.n)):
            if a.t[i] < b.t[i]:
                return True
            if a.t[i] > b.t[i]:
                return False
        return a.n > b.n

    @staticmethod
    def joinable(up: Bound, lo: Bound) -> bool:
        if up.n == 0 and lo.n == 0:
            return True
        if up.n == lo.n:
            n = up.n
            for i in range(n - 1):
                if up.t[i] > lo.t[i]:
                    return True
                if up.t[i] < lo.t[i]:
                    return False
            return not (up.t[n - 1] < lo.t[n - 1] - 1)
        for i in range(min(up.n, lo.n)):
            if up.t[i] > lo.t[i]:
                return True
            if up.t[i] < lo.t[i]:
                return False
        return True

    @staticmethod
    def union(ranges: list[Range]) -> list[Range]:
        """Pkg's `union!`: sorted, empty ranges dropped, joinable ranges merged."""

        def compare(a: Range, b: Range) -> int:
            if Kit.less_lower(a.lower, b.lower) or (
                a.lower == b.lower and Kit.less_upper(a.upper, b.upper)
            ):
                return -1
            if Kit.less_lower(b.lower, a.lower) or (
                a.lower == b.lower and Kit.less_upper(b.upper, a.upper)
            ):
                return 1
            return 0

        ordered = sorted(ranges, key=cmp_to_key(compare))
        live = [r for r in ordered if not r.empty()]
        if not live:
            return []
        out: list[Range] = []
        lo, up = live[0].lower, live[0].upper
        for r in live[1:]:
            if Kit.joinable(up, r.lower):
                if Kit.less_upper(up, r.upper):
                    up = r.upper
                continue
            out.append(Range.of(lo, up))
            lo, up = r.lower, r.upper
        final = Range.of(lo, up)
        assert not final.empty()  # noqa: S101 - the merged range starts at a live range's lower bound and ends at no lower an upper bound
        out.append(final)
        return out


@dataclass(frozen=True)
class Range:
    lower: Bound
    upper: Bound

    @classmethod
    def of(cls, lower: Bound, upper: Bound) -> Range:
        return cls(upper if lower.t == upper.t else lower, upper)

    def empty(self) -> bool:
        for i in range(min(self.lower.n, self.upper.n)):
            if self.lower.t[i] > self.upper.t[i]:
                return True
            if self.lower.t[i] < self.upper.t[i]:
                return False
        return False

    @staticmethod
    def _dotted(parts: Sequence[int]) -> str:
        return ".".join(str(p) for p in parts)

    def text(self) -> str:
        m, n = self.lower.n, self.upper.n
        if (m, n) == (0, 0):
            return "*"
        if m == 0:
            return "0 -" + self._dotted(self.upper.t)
        if n == 0:
            return self._dotted(self.lower.t) + " - *"
        out = self._dotted(self.lower.t[:m])
        if self.lower != self.upper:
            out += " - " + self._dotted(self.upper.t[:n])
        return out


class CompatSpec:
    """`Types.semver_spec`: a `[compat]` string as the normalised spec Pkg prints."""

    VERSION: ClassVar[str] = r"v?([0-9]+?)(?:\.([0-9]+?))?(?:\.([0-9]+?))?"

    @classmethod
    def text(cls, compat: str | None) -> str:
        if compat is None:
            return "*"
        ranges = [cls._range(part.strip()) for part in compat.strip().split(",")]
        spec = Kit.union(ranges)
        if not spec:
            return "∅"
        if len(spec) == 1:
            return spec[0].text()
        return "[" + ", ".join(r.text() for r in spec) + "]"

    @classmethod
    def _range(cls, text: str) -> Range:
        found = re.match(rf"^([~^]?)?{cls.VERSION}$", text)
        if found:
            return cls._semver(found)
        found = re.match(
            rf"^((?:≥\s*)|(?:>=\s*)|(?:=\s*)|(?:<\s*)|(?:=\s*))v?{cls.VERSION[2:]}$", text
        )
        if found:
            return cls._inequality(found)
        found = re.match(rf"^[\s]*{cls.VERSION}[\s]*?\s-\s[\s]*?{cls.VERSION}[\s]*$", text)
        if found:
            return cls._hyphen(found)
        raise ValueError(f"invalid version specifier: {text!r}")

    @staticmethod
    def _numbers(captures: tuple[Any, ...]) -> tuple[int, int, int, int]:
        significant = sum(c is not None for c in captures)
        major = int(captures[0])
        minor = int(captures[1]) if significant >= 2 else 0
        patch = int(captures[2]) if significant >= 3 else 0
        return major, minor, patch, significant

    @classmethod
    def _semver(cls, found: re.Match[str]) -> Range:
        typ = found.group(1) or ""
        major, minor, patch, n = cls._numbers(found.groups()[1:])
        if n == 3 and major == minor == patch == 0:
            raise ValueError("invalid version: 0.0.0")
        v0 = Bound.of(major, minor, patch)
        if typ in ("", "^"):
            if major != 0:
                return Range.of(v0, Bound.of(major))
            if minor != 0:
                return Range.of(v0, Bound.of(major, minor))
            if n == 1:
                return Range.of(v0, Bound.of(0))
            if n == 2:
                return Range.of(v0, Bound.of(0, 0))
            return Range.of(v0, Bound.of(0, 0, patch))
        if n in (2, 3):
            return Range.of(v0, Bound.of(major, minor))
        return Range.of(v0, Bound.of(major))

    @classmethod
    def _inequality(cls, found: re.Match[str]) -> Range:
        typ = found.group(1)
        major, minor, patch, n = cls._numbers(found.groups()[1:])
        if n == 3 and major == minor == patch == 0:
            raise ValueError("invalid version: 0.0.0")
        v = Bound.of(major, minor, patch)
        if re.match(r"^<\s*$", typ):
            if patch == 0:
                upper = Bound.of(major - 1) if minor == 0 else Bound.of(major, minor - 1)
            else:
                upper = Bound.of(major, minor, patch - 1)
            return Range.of(Bound.of(0, 0, 0), upper)
        if re.match(r"^=\s*$", typ):
            return Range.of(v, v)
        return Range.of(v, Bound())

    @classmethod
    def _hyphen(cls, found: re.Match[str]) -> Range:
        groups = found.groups()

        def bound(parts: tuple[Any, ...]) -> Bound:
            return Bound.of(*(int(p) for p in parts if p is not None))

        return Range.of(bound(groups[:3]), bound(groups[3:]))


class ProjectHash:
    @staticmethod
    def of(project: dict[str, Any]) -> str:
        """The `project_hash` of a parsed Project.toml (without a workspace)."""
        deps = {str(k): str(v) for k, v in (project.get("deps") or {}).items()}
        weak = {str(k): str(v) for k, v in (project.get("weakdeps") or {}).items()}
        compat = project.get("compat") or {}
        lines = [f"{name}={uuid}" for name, uuid in sorted(deps.items())] + [""]
        lines += [f"{name}={uuid}" for name, uuid in sorted(weak.items())] + [""]
        everything = {**deps, **weak}
        lines += [f"{name}={CompatSpec.text(compat.get(name))}" for name in sorted(everything)]
        return hashlib.sha1(("\n".join(lines) + "\n").encode()).hexdigest()  # noqa: S324 - Pkg's own hash
