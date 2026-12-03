"""vcpkg on an organisation's own registry (a git repository the operator names): the versions a port has in the registry's
versions database AS OF the baseline commit the project names, and for a move the scheme and port version the database writes it
with. The baseline is the repository's own fact, reported by an earlier stage; without it no version is offered."""

from __future__ import annotations

import json
import re
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused
from cordon_scanner.cloud.fix_builders.hosts.git_builder import GitBuilder


class VcpkgBuilder(GitBuilder):
    ecosystem = "vcpkg"
    PORT = re.compile(r"^[a-z0-9][a-z0-9-]{0,99}$")
    KEYS = ("version", "version-semver", "version-date", "version-string")
    VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_~-]{0,63}$")

    def versions(self, name: str) -> dict[str, Any]:
        baseline = str(self.facts.get("baseline", ""))
        if not re.fullmatch(r"[0-9a-f]{40}", baseline):
            raise BuildRefused("the project's baseline is not known: vcpkg versions are read at it")
        if not self.PORT.match(name):
            raise BuildRefused("not a vcpkg port")
        with self.git.bare(self.registry.base) as clone:
            clone.fetch(baseline)
            raw = clone.read(f"versions/{name[0]}-/{name}.json", baseline)
        try:
            document = json.loads(raw)
        except ValueError:
            raise BuildRefused("the registry's versions file could not be read") from None
        out: dict[str, Any] = {}
        for entry in (document.get("versions") if isinstance(document, dict) else None) or []:
            if not isinstance(entry, dict):
                continue
            scheme = next((k for k in self.KEYS if k in entry), None)
            version, port = (str(entry[scheme]) if scheme else ""), entry.get("port-version", 0)
            if not (scheme and self.VERSION.match(version) and type(port) is int):
                continue
            if version not in out or port > out[version]["port_version"]:
                out[version] = {"scheme": scheme, "port_version": port}
        return out

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        entry = found[target]
        return {"scheme": entry["scheme"], "version": target, "port_version": entry["port_version"]}
