"""Container images: a reference to the image at the old tag, `name:old` or `name:old@sha256:…`, in a Dockerfile (`FROM`), a
Compose file or a Kubernetes manifest (`image:`). It becomes `name:new`, and carries the digest of the new tag's index (which the
fix carries) only where it carried one. The name is read as the registry reads it (`nginx` is `docker.io/library/nginx`), so a
reference by any spelling of the name moves. A reference by digest alone, with no tag, names no version to move and stays."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from cordon_scanner.cloud.fix_writers.base import FixRefused, FixWriter, RepoFiles

if TYPE_CHECKING:
    from cordon_scanner.cloud.fixer import FixSpec

DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
FILES = re.compile(r"^(?:Dockerfile(?:\.[A-Za-z0-9_.-]+)?|[A-Za-z0-9_.-]+\.dockerfile|.+\.ya?ml)$")
DEFAULT = "docker.io"


class ImageWriter(FixWriter):
    ecosystem = "image"
    NAME: ClassVar[re.Pattern[str]] = re.compile(r"^[a-z0-9]++(?:[._:/-][a-z0-9]++)*+$")
    REFERENCE: ClassVar[re.Pattern[str]] = re.compile(
        r"(?<![A-Za-z0-9._/:-])(?P<name>[A-Za-z0-9._-]++(?::[0-9]{1,5}(?=/))?(?:/[A-Za-z0-9._-]++)*+):(?P<tag>[A-Za-z0-9_][A-Za-z0-9._-]{0,127})(?P<digest>@sha256:[0-9a-f]{64})?(?=[\s\"'#]|$)"
    )

    def check(self, name: str, new: str, payload: dict[str, Any]) -> None:
        if not (isinstance(payload.get("digest"), str) and DIGEST.match(payload["digest"])):
            raise FixRefused("the fix's digest is not a sha256 digest")
        if payload.get("tag") != new:
            raise FixRefused("the fix's tag is not the version it moves to")

    @staticmethod
    def canonical(name: str) -> str:
        """The name as the registry reads it: the default registry's host and `library/` namespace made explicit."""
        head, _, rest = name.partition("/")
        if rest and ("." in head or ":" in head or head == "localhost"):
            host, repository = head.lower(), rest
        else:
            host, repository = DEFAULT, name
        if host in ("index.docker.io", "registry-1.docker.io"):
            host = DEFAULT
        if host == DEFAULT and "/" not in repository:
            repository = f"library/{repository}"
        return f"{host}/{repository}"

    def write(self, repo: Path, spec: FixSpec) -> list[Path]:
        wanted = self.canonical(spec.name)
        changed: list[Path] = []
        for path in RepoFiles.find(repo, (), FILES):
            lines = RepoFiles.read(path)
            touched = False
            for index, line in enumerate(lines):
                carries = re.match(r"^\s*FROM\s", line, re.IGNORECASE) or re.match(
                    r"^\s*(?:-\s+)?image:\s", line
                )
                if re.match(r"^\s*COPY\s", line, re.IGNORECASE):
                    # only the image a COPY takes files `--from`: its paths and other arguments are not references
                    swapped = re.sub(
                        r"(--from=)(\S+)",
                        lambda m: (
                            m.group(1)
                            + self.REFERENCE.sub(lambda r: self._swap(r, wanted, spec), m.group(2))
                        ),
                        line,
                        flags=re.IGNORECASE,
                    )
                    if swapped != line:
                        lines[index] = swapped
                        touched = True
                    continue
                if not carries:
                    continue
                swapped = self.REFERENCE.sub(lambda m: self._swap(m, wanted, spec), line)
                if swapped != line:
                    lines[index] = swapped
                    touched = True
            if touched:
                RepoFiles.write(path, lines)
                changed.append(path)
        if not changed:
            raise FixRefused(
                f"no Dockerfile, Compose file or manifest here references {spec.name}:{spec.from_version}"
            )
        return changed

    def _swap(self, found: re.Match[str], wanted: str, spec: FixSpec) -> str:
        if self.canonical(found["name"]) != wanted or found["tag"] != spec.from_version:
            return found.group(0)
        digest = f"@{spec.payload['digest']}" if found["digest"] else ""
        return f"{found['name']}:{spec.to_version}{digest}"
