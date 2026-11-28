"""opam on an organisation's own repository (a git repository the operator names): the versions a package has under `packages/`
and, for a move, the source address and checksums its opam file names, and the packages it depends on, as in the old one."""

from __future__ import annotations

import re
from typing import Any

from cordon_scanner.cloud.fix_builders.base import BuildRefused
from cordon_scanner.cloud.fix_builders.hosts.git_builder import GitBuilder


class OpamBuilder(GitBuilder):
    ecosystem = "opam"
    NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$")
    VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+~_-]{0,63}$")

    def __init__(self, *arguments: Any, **keywords: Any) -> None:
        super().__init__(*arguments, **keywords)
        self.package = ""

    def versions(self, name: str) -> dict[str, Any]:
        if not self.NAME.match(name):
            raise BuildRefused("not an opam package name")
        self.package = name
        with self.git.bare(self.registry.base) as clone:
            names = clone.names(f"packages/{name}")
        prefix = f"{name}."
        found = [
            n.removeprefix(prefix)
            for n in names
            if n.startswith(prefix) and self.VERSION.match(n.removeprefix(prefix))
        ]
        if not found:
            raise BuildRefused("the repository does not know this package")
        return dict.fromkeys(found)

    def file(self, clone: Any, version: str) -> str:
        if not self.VERSION.match(version):
            raise BuildRefused("not an opam version")
        raw: bytes = clone.read(f"packages/{self.package}/{self.package}.{version}/opam")
        return raw.decode("utf-8", "replace")

    @staticmethod
    def source_of(text: str) -> tuple[str, list[str]]:
        block = re.search(r"(?ms)^url\s*\{(.*?)^\}", text)
        if not block:
            raise BuildRefused("the opam file has no url section")
        src = re.search(r'src:\s*"([^"]+)"', block.group(1))
        sums = re.search(r"checksum:\s*\[(.*?)\]", block.group(1), re.DOTALL)
        if not src or not sums:
            raise BuildRefused("the opam file's url section has no source or checksums")
        return src.group(1), re.findall(r'"((?:sha256|sha512|md5)=[0-9a-f]+)"', sums.group(1))

    @staticmethod
    def dependencies(text: str) -> list[str]:
        """The package names the `depends` field mentions, without comments, versions or conditions."""
        field = re.search(r"(?ms)^depends:\s*\[(.*?)^\]", re.sub(r"(?m)^\s*#.*$", "", text))
        if not field:
            return []
        body = field.group(1)
        while (bare := re.sub(r"\{[^{}]*\}", "", body)) != body:
            body = bare
        return sorted(set(re.findall(r'"([A-Za-z0-9][A-Za-z0-9._+-]*)"', body)))

    def payload(self, found: dict[str, Any], current: str, target: str) -> dict[str, Any]:
        with self.git.bare(self.registry.base) as clone:
            new = self.file(clone, target)
            try:
                before: list[str] | None = self.dependencies(self.file(clone, current))
            except BuildRefused:
                before = None
        src, checksums = self.source_of(new)
        return {
            "src": src,
            "checksums": checksums,
            "dependencies_from": before,
            "dependencies_to": self.dependencies(new),
        }
