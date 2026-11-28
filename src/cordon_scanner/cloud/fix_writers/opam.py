"""opam: a package's exact constraint (`"name" {= "1.2.3" …}`) in an opam file or a lock (`*.opam`, `*.opam.locked`), and, in a
lock, the package's source: its `pin-depends` entry (`"name.1.2.3"` and its address) and the `x-opam-monorepo-duniverse-dirs`
entry of that address (the address and the checksums, which the fix carries, written as the repository's own opam file
lists them). A range stays as it is. A move whose opam file mentions other packages than the old one's needs opam to solve
again and is refused with the command to run."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

FILES = re.compile(r"^(?:.+\.opam(?:\.locked)?|opam)$")
CHECKSUM = re.compile(r"^(?:sha256|sha512|md5)=[0-9a-f]+$")


class OpamWriter(FixWriter):
    ecosystem = "opam"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$")

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        src, checksums = payload.get("src"), payload.get("checksums")
        if not (isinstance(src, str) and re.fullmatch(r"https://[^\s\"']+", src)):
            raise FixRefused("the fix's source is not an https address")
        if not (
            isinstance(checksums, list)
            and 1 <= len(checksums) <= 8
            and all(isinstance(c, str) and CHECKSUM.match(c) for c in checksums)
        ):
            raise FixRefused("the fix's checksums are not sha256, sha512 or md5 digests")
        before, after = payload.get("dependencies_from"), payload.get("dependencies_to")
        for value in (before, after):
            if value is not None and not (
                isinstance(value, list) and all(isinstance(v, str) for v in value)
            ):
                raise FixRefused("the fix's dependency lists are malformed")
        if before is not None and after is not None and sorted(before) != sorted(after):
            raise FixRefused(
                f"the new opam file mentions other packages than the old one: run `opam install {name}.{new}` "
                "to solve them"
            )

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        changed: list[Path] = []
        for path in RepoFiles.find(repo, (), FILES):
            text = path.read_text(encoding="utf-8")
            updated = self._text(text, spec)
            if updated != text:
                RepoFiles.put(path, updated)
                changed.append(path)
        if not changed:
            raise FixRefused(f"no opam file here pins {spec.name} {spec.from_version}")
        return changed

    @staticmethod
    def _text(text: str, spec: FixSpec) -> str:
        name, old = re.escape(spec.name), re.escape(spec.from_version)
        text = re.sub(
            rf'("{name}"\s*\{{[^}}]*?(?<![<>!])=\s*"){old}(")',
            lambda m: f"{m.group(1)}{spec.to_version}{m.group(2)}",
            text,
        )
        pin = re.search(rf'"{name}\.{old}"(\s+)"([^"]+)"', text)
        if pin is None:
            return text
        old_url = pin.group(2)
        sharing = [
            other
            for other in re.findall(rf'"([^"\s]+)"\s+"{re.escape(old_url)}"', text)
            if other != f"{spec.name}.{spec.from_version}"
        ]
        if sharing:
            raise FixRefused(
                f"{spec.name}.{spec.from_version} shares its archive with {sharing[0]}: moving one would change the "
                "source and checksums the other is pinned to; move them together with `opam lock`"
            )
        text = text.replace(
            pin.group(0), f'"{spec.name}.{spec.to_version}"{pin.group(1)}"{spec.payload["src"]}"', 1
        )
        entry = re.search(rf'("{re.escape(old_url)}"\s+"[^"]+"\s+\[)([^\]]*)(\])', text)
        if entry is not None:
            first = re.search(r"\n([ \t]+)\"", entry.group(2))
            indent = first.group(1) if first else "      "
            body = "".join(f'\n{indent}"{c}"' for c in spec.payload["checksums"])
            closing = re.search(r"\n([ \t]*)$", entry.group(2))
            text = text.replace(
                entry.group(0),
                f'"{spec.payload["src"]}"'
                + entry.group(0)[len(f'"{old_url}"') : len(entry.group(1))]
                + body
                + "\n"
                + (closing.group(1) if closing else "    ")
                + "]",
                1,
            )
        return text
