"""Terraform: a provider's entry in `.terraform.lock.hcl` (its version and its `hashes`, which the fix carries) and an exact
pin in a `.tf` file: a provider's `version` in `required_providers`, a registry module's `version`. A range admits the new
version and is left as it is, except in the lock file, which holds the version `terraform init` chose: its entry moves only when
the entry's own `constraints` admit the new version, and is refused (naming the constraint) when they do not."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

TF = re.compile(r"^.+\.tf$")
SEGMENT = r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}"
HASH = re.compile(r"^(?:h1:[A-Za-z0-9+/]{43}=|zh:[0-9a-f]{64})$")
REGISTRY_PREFIX = "registry.terraform.io/"


class Constraints:
    """The version constraints of a lock entry (`~> 3.2`, `>= 1.0, < 2.0`, `3.2.1`), read as Terraform reads them."""

    @staticmethod
    def numbers(version: str) -> tuple[int, ...] | None:
        found = re.fullmatch(r"v?(\d+(?:\.\d+)*)", version.strip())
        return tuple(int(part) for part in found.group(1).split(".")) if found else None

    @classmethod
    def admits(cls, constraints: str, version: str) -> bool:
        target = cls.numbers(version)
        if target is None:
            return False
        for clause in (c.strip() for c in constraints.split(",")):
            found = re.fullmatch(r"(=|!=|>=|<=|>|<|~>)?\s*(v?\d+(?:\.\d+)*)", clause)
            bound = cls.numbers(found.group(2)) if found else None
            if not found or bound is None:
                return False
            size = max(len(target), len(bound))
            a, b = target + (0,) * (size - len(target)), bound + (0,) * (size - len(bound))
            operator = found.group(1) or "="
            if operator == "~>":
                keep = max(len(bound) - 1, 1)
                if not (a >= b and a[:keep] == b[:keep]):
                    return False
            elif not {
                "=": a == b,
                "!=": a != b,
                ">": a > b,
                ">=": a >= b,
                "<": a < b,
                "<=": a <= b,
            }[operator]:
                return False
        return True


class TerraformWriter(FixWriter):
    ecosystem = "terraform"
    NAME: ClassVar[re.Pattern[str]] = re.compile(rf"^{SEGMENT}/{SEGMENT}(?:/{SEGMENT})?$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        hashes = payload.get("hashes")
        if name.count("/") == 2:
            if payload:
                raise FixRefused("a module pin carries no values: this fix does")
            return
        if not (
            isinstance(hashes, list)
            and 1 <= len(hashes) <= 60
            and all(isinstance(h, str) and HASH.match(h) for h in hashes)
        ):
            raise FixRefused("the fix's hashes are not h1: or zh: hashes of a provider")
        if len(set(payload)) != 1:
            raise FixRefused("a provider fix carries its hashes and nothing else")

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        """Every file is read and every refusal made before the first is written: a lock whose constraint cannot take the
        new version refuses the fix whole, and one whose constraint is the very exact pin the `.tf` files hold moves with them."""
        pins = {
            path: self._pin_lines(RepoFiles.read(path), spec)
            for path in RepoFiles.find(repo, (), TF)
        }
        pins = {path: found for path, found in pins.items() if found}
        locks: dict[Path, list[str]] = {}
        if spec.name.count("/") == 1:
            for path in RepoFiles.find(repo, (".terraform.lock.hcl",)):
                moved = self._lock(path, spec, exact_moves=bool(pins))
                if moved is not None:
                    locks[path] = moved
        changed: list[Path] = []
        for path, lines in locks.items():
            RepoFiles.write(path, lines)
            changed.append(path)
        for path, found in pins.items():
            lines = RepoFiles.read(path)
            for number, held in found:
                lines[number] = lines[number].replace(f'"{held}"', f'"{spec.to_version}"', 1)
            RepoFiles.write(path, lines)
            changed.append(path)
        if not changed:
            raise FixRefused(f"no Terraform file here pins {spec.name} {spec.from_version}")
        return changed

    @staticmethod
    def _address(source: str) -> str:
        """`namespace/name[/provider]` of a registry source: the registry's own host removed, a module's subdirectory too."""
        return source.strip().removeprefix(REGISTRY_PREFIX).partition("//")[0]

    @classmethod
    def _lock(cls, path: Path, spec: FixSpec, exact_moves: bool = False) -> list[str] | None:
        """The lock file's lines with the entry moved, or None when no entry is this provider at the old version."""
        lines = RepoFiles.read(path)
        touched = False
        index = 0
        while index < len(lines):
            head = re.match(r'^provider\s+"([^"]+)"\s*\{\s*$', lines[index].rstrip("\r\n"))
            if not head:
                index += 1
                continue
            end = next(
                (i for i in range(index + 1, len(lines)) if re.match(r"^\}\s*$", lines[i])), None
            )
            if end is None:
                raise FixRefused("a provider block in the lock file is not closed")
            if cls._address(head.group(1)) != spec.name:
                index = end + 1
                continue
            block = range(index + 1, end)
            version = next((i for i in block if re.match(r"^\s*version\s*=", lines[i])), None)
            if version is None or not re.search(
                rf'"{re.escape(spec.from_version)}"', lines[version]
            ):
                index = end + 1
                continue
            constraint = next(
                (i for i in block if re.match(r"^\s*constraints\s*=", lines[i])), None
            )
            if constraint is not None:
                held = re.search(r'"([^"]*)"', lines[constraint])
                if held and exact_moves and cls._exact(held.group(1), spec.from_version):
                    # the constraint is the exact pin the .tf files move too: it moves with them, in its own spelling
                    lines[constraint] = lines[constraint].replace(
                        f'"{held.group(1)}"',
                        f'"{held.group(1).replace(spec.from_version, spec.to_version)}"',
                        1,
                    )
                elif not held or not Constraints.admits(held.group(1), spec.to_version):
                    raise FixRefused(
                        f"the lock entry's constraints ({held.group(1) if held else '?'}) do not admit "
                        f"{spec.to_version}: change the constraint, then run terraform init -upgrade"
                    )
            opening = next(
                (i for i in block if re.match(r"^\s*hashes\s*=\s*\[\s*$", lines[i])), None
            )
            closing = (
                next(
                    (i for i in range(opening + 1, end) if re.match(r"^\s*\]\s*$", lines[i])), None
                )
                if opening is not None
                else None
            )
            if opening is None or closing is None:
                raise FixRefused("the lock entry has no hashes list to move")
            ending = RepoFiles.ending(lines[opening])
            inner = (
                re.match(r"^(\s*)", lines[opening + 1]).group(1)
                if closing > opening + 1
                else "    "
            )
            replacement = [f'{inner}"{h}",{ending}' for h in sorted(spec.payload["hashes"])]
            lines[opening + 1 : closing] = replacement
            lines[version] = lines[version].replace(
                f'"{spec.from_version}"', f'"{spec.to_version}"', 1
            )
            touched = True
            index = opening + len(replacement) + 2
        return lines if touched else None

    @staticmethod
    def _exact(constraint: str, version: str) -> bool:
        return constraint in (version, f"= {version}", f"={version}")

    @staticmethod
    def _blank_strings(line: str) -> str:
        """The line with each double-quoted string emptied (`"a\\"b"` becomes `""`), read once from left to right."""
        out: list[str] = []
        index = 0
        while index < len(line):
            if line[index] != '"':
                out.append(line[index])
                index += 1
                continue
            end = index + 1
            while end < len(line) and line[end] != '"':
                end += 2 if line[end] == "\\" else 1
            if end >= len(line):
                out.append(line[index:])
                break
            out.append('""')
            index = end + 1
        return "".join(out)

    @classmethod
    def _pin_lines(cls, lines: list[str], spec: FixSpec) -> list[tuple[int, str]]:
        """The lines holding an exact `version` next to a `source` that is this provider or module, in the same block."""
        depth = 0
        stack: list[dict[str, Any]] = []
        found: list[tuple[int, str]] = []
        for number, line in enumerate(lines):
            bare = cls._blank_strings(line.split("#")[0].split("//")[0])
            for _ in range(bare.count("{")):
                stack.append({"source": None, "version": None, "depth": depth})
                depth += 1
            if stack:
                block = stack[-1]
                source = re.search(r'(?:^|[\s{,])source\s*=\s*"([^"]+)"', line)
                version = re.search(r'(?:^|[\s{,])version\s*=\s*"([^"]*)"', line)
                if source:
                    block["source"] = cls._address(source.group(1))
                if version:
                    block["version"] = (number, version.group(1))
            for _ in range(bare.count("}")):
                depth -= 1
                if stack:
                    done = stack.pop()
                    if (
                        done["source"] == spec.name
                        and done["version"]
                        and done["version"][1]
                        in (
                            spec.from_version,
                            f"= {spec.from_version}",
                            f"={spec.from_version}",
                        )
                    ):
                        found.append(done["version"])
        return found
