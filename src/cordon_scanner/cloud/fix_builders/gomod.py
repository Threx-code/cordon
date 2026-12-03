"""Go: the versions a module proxy lists for a module and, for a move, the two `go.sum` hashes of the version, computed
from the module's archive and its `go.mod` as the proxy serves them (a private module is in no checksum database): the
`h1:` hash is Go's dirhash of the archive's files, and the `go.mod` one is the same hash of the single file `go.mod`."""

from __future__ import annotations

import base64
import hashlib
import io
import re
import zipfile
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused, RunnerBuilder

MODULE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~/-]{0,199}$")
VERSION = re.compile(r"^v[0-9][0-9A-Za-z.+_-]{0,63}$")
MOST_FILES = 20000


class GomodBuilder(RunnerBuilder):
    ecosystem = "gomod"

    def __init__(self, registry: Any) -> None:
        super().__init__(registry)
        self.module = ""

    @staticmethod
    def escape(module: str) -> str:
        """The proxy's spelling of a module path: each capital letter is `!` and its lower-case letter."""
        return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), module)

    @staticmethod
    def dirhash(files: list[tuple[str, bytes]]) -> str:
        summary = hashlib.sha256()
        for name, data in sorted(files):
            if "\n" in name:
                raise BuildRefused("a file name in the module archive holds a line break")
            summary.update(f"{hashlib.sha256(data).hexdigest()}  {name}\n".encode())
        return "h1:" + base64.b64encode(summary.digest()).decode()

    def versions(self, name: str) -> dict[str, Any]:
        if not MODULE.match(name) or ".." in name:
            raise BuildRefused("not a Go module path")
        self.module = name
        text = self.read(f"{self.registry.base}/{self.escape(name)}/@v/list", "text/plain").decode(
            "utf-8", "replace"
        )
        return {v.strip(): None for v in text.splitlines() if VERSION.match(v.strip())}

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        prefix = f"{self.registry.base}/{self.escape(self.module)}/@v/{target}"
        archive = self.read(f"{prefix}.zip", "application/zip")
        gomod = self.read(f"{prefix}.mod", "text/plain")
        try:
            with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
                members = [i for i in bundle.infolist() if not i.is_dir()]
                if len(members) > MOST_FILES:
                    raise BuildRefused("the module archive holds too many files")
                files = [(i.filename, bundle.read(i)) for i in members]
        except (zipfile.BadZipFile, ValueError):
            raise BuildRefused("the module archive is not a zip file") from None
        return {"h1": self.dirhash(files), "go_mod_h1": self.dirhash([("go.mod", gomod)])}
